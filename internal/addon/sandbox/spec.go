// Package sandbox describes the box an addon runs in, as data, and on Linux applies it. The data
// is what tests check: which mounts it sees, which cgroup files are written, which Landlock rules
// and which seccomp filter. fw-addon-run applies a Spec and starts the addon (stage 5 of the M9
// plan).
package sandbox

import (
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
)

// FirstUID is where addon uids start, above users' 2000 (A-144). One per addon name, kept for the
// box's life and never reused (audit: "uid range").
const FirstUID = 3000

// Limits are an addon's resource settings, from /system/addon over the manifest's defaults.
type Limits struct {
	MemoryMax  int64  // bytes, 0 for max
	MemoryHigh int64  // bytes, 0 for max
	PidsMax    int    // default 64
	CPUWeight  int    // 1-10000, default 100
	CPUMax     string // "<quota> <period>" or "max <period>"; empty for max
	IOWeight   int    // 1-10000, default 100
	NoFile     int    // RLIMIT_NOFILE, default 1024
	TmpSize    int64  // the private /tmp's size, default 16 MiB
}

// Defaults fills what's unset.
func (l Limits) Defaults() Limits {
	if l.PidsMax == 0 {
		l.PidsMax = 64
	}
	if l.CPUWeight == 0 {
		l.CPUWeight = 100
	}
	if l.IOWeight == 0 {
		l.IOWeight = 100
	}
	if l.NoFile == 0 {
		l.NoFile = 1024
	}
	if l.TmpSize == 0 {
		l.TmpSize = 16 << 20
	}
	return l
}

// Mount is one entry of the addon's root, applied in order inside its mount namespace before
// pivot_root.
type Mount struct {
	Source, Target, FSType string
	Bind, ReadOnly         bool
	NoExec                 bool
	Data                   string // tmpfs options
}

// PortRule is a Landlock TCP rule: a port the addon may bind or connect to.
type PortRule struct {
	Port uint16
	Bind bool // else connect
}

// PathRule is a Landlock filesystem rule, for paths inside the addon's root.
type PathRule struct {
	Path   string
	Access string // r, rw, rx, or w for a device
}

// Spec is everything fw-addon-run needs.
type Spec struct {
	Name     string
	UID, GID int
	// Groups are supplementary groups: a ping group if the addon may ping. Otherwise none.
	Groups []int
	// Argv is the process, a path inside the root.
	Argv []string
	Env  []string
	// Root is where fw-addon-run builds the new root inside the namespace, on a tmpfs.
	Root   string
	Mounts []Mount
	// Masks are paths under /sys made empty, as they say more about the box than an addon needs.
	Masks         []string
	Cgroup        string            // the cgroup directory, under /sys/fs/cgroup
	Files         map[string]string // cgroup files and their values, written before the start
	Paths         []PathRule
	Ports         []PortRule
	AnyTCPConnect bool // the manifest asks for tcp/any outbound, so connect isn't limited by port
	// Sockopts are the options that pick an interface the seccomp filter lets through (A-780).
	Sockopts Sockopts
	NoFile   int
	Hostname string
}

// Input is what Build needs about one process of one addon.
type Input struct {
	Name     string
	UID      int
	PingGID  int // 0 if the addon may not ping
	PkgDir   string
	DataDir  string
	Socket   string // the addon's own API socket on the host
	Process  string // the binary, relative to the package
	Args     []string
	Limits   Limits
	Listen   []PortRule
	Outbound []string // manifest ports such as tcp/443, tcp/any
	Sockopts Sockopts // from the manifest's bind-to-device and multicast listens
	// HostMetrics is the manifest's host-metrics grant: HostMetricsFiles, read-only, at their own
	// paths. Without it the addon has no /proc at all (A-815).
	HostMetrics bool
}

// HostMetricsFiles are what host-metrics shows an addon of the box, each bound read-only from the
// host's procfs to the same path in the addon's root, and nothing else of /proc: the box's CPU,
// memory, load, uptime, disk and interface counters (A-815). Never the connection tables, routes,
// the neighbour table, the interfaces' addresses or other processes: those stay out of host-metrics
// for good (owner, 2026-11-13), and per-process data would be a grant of its own. /proc/net/dev is
// the network namespace fw-addon-run is in when it mounts it, which the addon shares: on the box,
// the box's interfaces.
var HostMetricsFiles = []string{"/proc/stat", "/proc/meminfo", "/proc/loadavg", "/proc/uptime", "/proc/diskstats", "/proc/net/dev"}

// SocketPath is where the addon finds its API socket, inside its root.
const SocketPath = "/run/flintwall/api.sock"

// Build makes the Spec. The root holds only what the audit lists: the package, the resolver's
// file, CA certificates, time zones, four devices, a read-only /sys with masks, /data, a private
// /tmp and its own socket. There's no /proc: procfs shows every reader the sockets, neighbours and
// routes of its own network namespace, the box's, through /proc/net and each /proc/<pid>/net, and no
// mount can hide those for processes not yet started (A-815). With host-metrics,
// /proc holds HostMetricsFiles alone, each a read-only bind of the host's file, not a procfs.
func Build(in Input) (Spec, error) {
	if in.UID < FirstUID {
		return Spec{}, fmt.Errorf("addon uid %d is below %d", in.UID, FirstUID)
	}
	if in.Process == "" || strings.Contains(in.Process, "..") {
		return Spec{}, fmt.Errorf("process %q", in.Process)
	}
	l := in.Limits.Defaults()
	root := "/run/flintwall/addon/" + in.Name + "/root"
	s := Spec{
		Name: in.Name, UID: in.UID, GID: in.UID,
		Argv:     append([]string{path.Join("/pkg", in.Process)}, in.Args...),
		Env:      []string{"PATH=/pkg/bin", "HOME=/data", "TMPDIR=/tmp", "FLINTWALL_API=unix:" + SocketPath, "FLINTWALL_ADDON=" + in.Name},
		Root:     root,
		Cgroup:   "/sys/fs/cgroup/flintwall.addon/" + in.Name,
		NoFile:   l.NoFile,
		Hostname: "addon-" + in.Name,
		Sockopts: in.Sockopts,
	}
	if in.PingGID != 0 {
		s.Groups = []int{in.PingGID}
	}
	s.Mounts = []Mount{
		{Source: "tmpfs", Target: "/", FSType: "tmpfs", Data: "size=1m,mode=0755"},
		{Source: in.PkgDir, Target: "/pkg", Bind: true, ReadOnly: true},
		{Source: in.DataDir, Target: "/data", Bind: true, NoExec: true},
		{Source: "tmpfs", Target: "/tmp", FSType: "tmpfs", NoExec: true, Data: "size=" + strconv.FormatInt(l.TmpSize, 10) + ",mode=1777"},
		{Source: "/etc/resolv.conf", Target: "/etc/resolv.conf", Bind: true, ReadOnly: true},
		{Source: "/etc/ssl/certs", Target: "/etc/ssl/certs", Bind: true, ReadOnly: true},
		{Source: "/usr/share/zoneinfo", Target: "/usr/share/zoneinfo", Bind: true, ReadOnly: true},
		{Source: "tmpfs", Target: "/dev", FSType: "tmpfs", NoExec: true, Data: "size=64k,mode=0755"},
		{Source: "/dev/null", Target: "/dev/null", Bind: true},
		{Source: "/dev/zero", Target: "/dev/zero", Bind: true, ReadOnly: true},
		{Source: "/dev/urandom", Target: "/dev/urandom", Bind: true, ReadOnly: true},
		{Source: "/dev/random", Target: "/dev/random", Bind: true, ReadOnly: true},
		{Source: "/sys", Target: "/sys", Bind: true, ReadOnly: true, NoExec: true},
		{Source: in.Socket, Target: SocketPath, Bind: true},
	}
	// The box's interfaces, their addresses and counters, are the interface events' to give, which
	// the operator approves: /sys/class/net, and /sys/devices, where every interface's directory is
	// (A-798). /proc isn't there to mask (A-815). The seccomp filter does let every
	// addon ask for an interface's index, name, flags, address and MTU by ioctl (needed for IPv6 zone
	// names); that is a decision, not a gap (A-1258).
	s.Masks = []string{"/sys/firmware", "/sys/kernel", "/sys/fs", "/sys/module", "/sys/power", "/sys/bus", "/sys/devices/virtual/dmi",
		"/sys/class/net", "/sys/devices"}
	s.Paths = []PathRule{
		{Path: "/pkg", Access: "rx"},
		{Path: "/data", Access: "rw"},
		{Path: "/tmp", Access: "rw"},
		{Path: "/etc/resolv.conf", Access: "r"},
		{Path: "/etc/ssl/certs", Access: "r"},
		{Path: "/usr/share/zoneinfo", Access: "r"},
		{Path: "/dev/null", Access: "w"},
		{Path: "/dev/zero", Access: "r"},
		{Path: "/dev/urandom", Access: "r"},
		{Path: "/dev/random", Access: "r"},
		{Path: "/sys", Access: "r"},
		{Path: SocketPath, Access: "w"},
	}
	if in.HostMetrics {
		// Bound from fw-addon-run's own view before pivot_root: /proc/net/dev is /proc/self/net/dev,
		// so the bind holds the network namespace fw-addon-run, and so the addon, is in.
		for _, f := range HostMetricsFiles {
			s.Mounts = append(s.Mounts, Mount{Source: f, Target: f, Bind: true, ReadOnly: true, NoExec: true})
			s.Paths = append(s.Paths, PathRule{Path: f, Access: "r"})
		}
	}
	for _, p := range in.Listen {
		s.Ports = append(s.Ports, p)
	}
	// An ephemeral port: what a client socket bound to a source address takes, as an addon reaching a
	// server through a tunnel from the tunnel's address does (A-787). It opens nothing: the firewall
	// admits only the listen ports, from the listen zones.
	s.Ports = append(s.Ports, PortRule{Port: 0, Bind: true})
	for _, o := range in.Outbound {
		proto, port, _ := strings.Cut(o, "/")
		if proto != "tcp" {
			continue // Landlock limits TCP only before ABI 10, which 6.18 hasn't (unverified)
		}
		if port == "any" {
			s.AnyTCPConnect = true
			continue
		}
		lo, hi, _ := strings.Cut(port, "-")
		a, err := strconv.Atoi(lo)
		if err != nil {
			return Spec{}, fmt.Errorf("outbound %q", o)
		}
		b := a
		if hi != "" {
			if b, err = strconv.Atoi(hi); err != nil || b < a {
				return Spec{}, fmt.Errorf("outbound %q", o)
			}
		}
		if b-a > 1024 {
			s.AnyTCPConnect = true // a rule per port past this many is unreasonable; the firewall still limits it
			continue
		}
		for p := a; p <= b; p++ {
			s.Ports = append(s.Ports, PortRule{Port: uint16(p)})
		}
	}
	s.Files = CgroupFiles(l)
	return s, nil
}

// CgroupFiles is what each setting writes (audit: "cgroup limits"). Swap is always 0, and an OOM
// kills the whole group, so no process is left half-running. Each is mandatory: a file that can't
// be written refuses the start. The io weight isn't here: see IOWeightFile.
func CgroupFiles(l Limits) map[string]string {
	l = l.Defaults()
	size := func(n int64) string {
		if n <= 0 {
			return "max"
		}
		return strconv.FormatInt(n, 10)
	}
	cpuMax := l.CPUMax
	if cpuMax == "" {
		cpuMax = "max 100000"
	}
	return map[string]string{
		"memory.max":       size(l.MemoryMax),
		"memory.high":      size(l.MemoryHigh),
		"memory.swap.max":  "0",
		"memory.oom.group": "1",
		"pids.max":         strconv.Itoa(l.PidsMax),
		"cpu.weight":       strconv.Itoa(l.CPUWeight),
		"cpu.max":          cpuMax,
	}
}

// BFQMaxWeight is the most io.bfq.weight takes (the kernel's BFQ_MAX_WEIGHT).
const BFQMaxWeight = 1000

// IOWeightFile is where io-weight goes in a cgroup whose files exist where has says. io.weight is
// the io cost controller's, which a kernel built without CONFIG_BLK_CGROUP_IOCOST doesn't offer:
// Alpine's linux-lts 6.18 is one, read on the lab VM, whose io controller has io.bfq.weight, io.max
// and io.latency only. So the weight goes to io.bfq.weight there, capped at BFQ's 1000, and the
// warning says it only counts on disks the bfq scheduler runs. With neither file, nothing is
// written and the warning says the weight isn't enforced. The start goes on either way: a share of
// disk time is a fairness setting, not a safety limit, unlike memory, pids and cpu. The warning is
// shown in the addon's status and logged, so nothing is dropped quietly.
func IOWeightFile(l Limits, has func(file string) bool) (file, value, warning string) {
	l = l.Defaults()
	w := l.IOWeight
	switch {
	case has("io.weight"):
		return "io.weight", "default " + strconv.Itoa(w), ""
	case has("io.bfq.weight"):
		warning = "io-weight " + strconv.Itoa(w) + " is set as io.bfq.weight, as the kernel has no io.weight (no io cost controller): only disks using the bfq scheduler honour it"
		if w > BFQMaxWeight {
			warning += ", and it is capped at " + strconv.Itoa(BFQMaxWeight)
			w = BFQMaxWeight
		}
		return "io.bfq.weight", "default " + strconv.Itoa(w), warning
	default:
		return "", "", "io-weight " + strconv.Itoa(w) + " isn't enforced: the kernel's io controller has neither io.weight nor io.bfq.weight"
	}
}

// CgroupOrder is the order the files are written in, so a limit lowered below current use fails
// on its own file.
func CgroupOrder(files map[string]string) []string {
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// ExitReason reads memory.events' oom_kill count before and after, so the last exit says it was
// the OOM killer rather than a crash.
func ExitReason(code int, signaled bool, oomBefore, oomAfter int) string {
	switch {
	case oomAfter > oomBefore:
		return "killed by the OOM killer at memory-max"
	case signaled:
		return "killed by signal " + strconv.Itoa(code)
	case code == 0:
		return "exited"
	}
	return "exited with status " + strconv.Itoa(code)
}

// ParseMemoryEvents reads oom_kill from memory.events.
func ParseMemoryEvents(text string) int {
	for _, line := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), " "); ok && k == "oom_kill" {
			n, _ := strconv.Atoi(strings.TrimSpace(v))
			return n
		}
	}
	return 0
}

// The Landlock ABI each of the sandbox's rules needs: the TCP bind and connect rules from 4, the
// abstract-socket and signal scoping from 6. Below LandlockMinABI the kernel would skip a rule, so an
// addon is not started at all (ADDON-LL-1, A-1331).
const (
	LandlockNetABI   = 4
	LandlockScopeABI = 6
	// LandlockMinABI is the lowest ABI an addon starts on. The box image always ships its own recent
	// kernel (6.18, ABI 7), so there is no deployment below it, and nothing else replaces the
	// scoping: an addon shares the box's network namespace.
	LandlockMinABI = LandlockScopeABI
)

// LandlockRefusal is the error that stops an addon starting on a kernel below LandlockMinABI, naming
// the ABI found and the one needed, or nil. It becomes the addon's "not started" alarm.
func LandlockRefusal(abi int) error {
	if abi >= LandlockMinABI {
		return nil
	}
	return fmt.Errorf("this kernel's Landlock is ABI %d and an addon needs ABI %d: %s, so it is not started", abi, LandlockMinABI, LandlockWarning(abi))
}

// LandlockWarning says which of the sandbox's Landlock rules a kernel of this ABI cannot enforce, or
// "" if it can enforce them all. The runner puts it in the addon's limit-warnings, so a kernel
// that gives less than the spec relies on is said so, not found out.
func LandlockWarning(abi int) string {
	var gone []string
	if abi < LandlockNetABI {
		gone = append(gone, fmt.Sprintf("the TCP bind and connect rules (need Landlock ABI %d)", LandlockNetABI))
	}
	if abi < LandlockScopeABI {
		gone = append(gone, fmt.Sprintf("the abstract-socket and signal scoping (need ABI %d)", LandlockScopeABI))
	}
	if len(gone) == 0 {
		return ""
	}
	return fmt.Sprintf("this kernel's Landlock is ABI %d, which does not enforce %s", abi, strings.Join(gone, " or "))
}

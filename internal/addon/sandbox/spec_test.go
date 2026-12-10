package sandbox

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func input() Input {
	return Input{Name: "demo", UID: 3001, PkgDir: "/data/addon-pkg/demo/1.0.0", DataDir: "/data/addon/demo",
		Socket: "/run/flintwall/addon/demo.sock", Process: "bin/x86_64/demo",
		Outbound: []string{"tcp/443", "udp/any", "tcp/8000-8002"}, Listen: []PortRule{{Port: 5351, Bind: true}}}
}

func TestSpecRootHoldsOnlyTheMinimum(t *testing.T) {
	s, err := Build(input())
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"/": true, "/pkg": true, "/data": true, "/tmp": true, "/etc/resolv.conf": true, "/etc/ssl/certs": true,
		"/usr/share/zoneinfo": true, "/dev": true, "/dev/null": true, "/dev/zero": true, "/dev/urandom": true, "/dev/random": true,
		"/sys": true, SocketPath: true}
	for _, m := range s.Mounts {
		if !allowed[m.Target] {
			t.Errorf("the root shows %s", m.Target)
		}
		if m.Bind && strings.HasPrefix(m.Source, "/etc") && !m.ReadOnly {
			t.Errorf("%s is writable", m.Target)
		}
		if (m.Target == "/data" || m.Target == "/tmp") && !m.NoExec {
			t.Errorf("%s can run what the addon writes", m.Target)
		}
	}
	if s.Mounts[0].Target != "/" || s.Mounts[0].FSType != "tmpfs" {
		t.Error("the root isn't a fresh tmpfs")
	}
	if s.Argv[0] != "/pkg/bin/x86_64/demo" || s.UID != 3001 || s.GID != 3001 || len(s.Groups) != 0 {
		t.Errorf("process: %+v", s)
	}
	// Ports: the listen port to bind, an ephemeral port to bind (A-787), each tcp outbound port to
	// connect, udp left to the firewall.
	want := []PortRule{{Port: 5351, Bind: true}, {Port: 0, Bind: true}, {Port: 443}, {Port: 8000}, {Port: 8001}, {Port: 8002}}
	if !slices.Equal(s.Ports, want) || s.AnyTCPConnect {
		t.Errorf("ports: %+v any=%v", s.Ports, s.AnyTCPConnect)
	}
	in := input()
	in.Outbound = []string{"tcp/any"}
	if s, _ := Build(in); !s.AnyTCPConnect {
		t.Error("tcp/any still limits connect by port")
	}
	in = input()
	in.UID = 2500
	if _, err := Build(in); err == nil {
		t.Error("an addon took a user's uid range")
	}
	in = input()
	in.PingGID = 2999
	if s, _ := Build(in); !slices.Equal(s.Groups, []int{2999}) {
		t.Error("an addon allowed ping isn't in the ping group")
	}
}

func TestCgroupFiles(t *testing.T) {
	f := CgroupFiles(Limits{MemoryMax: 64 << 20})
	want := map[string]string{"memory.max": "67108864", "memory.high": "max", "memory.swap.max": "0", "memory.oom.group": "1",
		"pids.max": "64", "cpu.weight": "100", "cpu.max": "max 100000"}
	for k, v := range want {
		if f[k] != v {
			t.Errorf("%s = %q, want %q", k, f[k], v)
		}
	}
	if len(f) != len(want) {
		t.Errorf("files: %v", f)
	}
	f = CgroupFiles(Limits{PidsMax: 16, CPUWeight: 50, CPUMax: "50000 100000", IOWeight: 10, MemoryHigh: 1 << 20})
	if f["pids.max"] != "16" || f["cpu.weight"] != "50" || f["cpu.max"] != "50000 100000" || f["memory.high"] != "1048576" {
		t.Errorf("settings didn't reach the files: %v", f)
	}
}

// The io weight goes where the kernel offers it: io.weight with the io cost controller, else
// io.bfq.weight capped at BFQ's 1000 with a warning (Alpine's linux-lts 6.18 on the lab VM), else
// nowhere with a warning. Each case has the others as its control.
func TestIOWeightFile(t *testing.T) {
	files := func(names ...string) func(string) bool {
		return func(f string) bool { return slices.Contains(names, f) }
	}
	f, v, w := IOWeightFile(Limits{IOWeight: 10}, files("io.weight", "io.bfq.weight", "io.max"))
	if f != "io.weight" || v != "default 10" || w != "" {
		t.Errorf("with io.weight: %q %q %q", f, v, w)
	}
	f, v, w = IOWeightFile(Limits{}, files("io.bfq.weight", "io.max", "io.latency"))
	if f != "io.bfq.weight" || v != "default 100" || !strings.Contains(w, "bfq scheduler") {
		t.Errorf("with io.bfq.weight only: %q %q %q", f, v, w)
	}
	f, v, w = IOWeightFile(Limits{IOWeight: 5000}, files("io.bfq.weight"))
	if f != "io.bfq.weight" || v != "default 1000" || !strings.Contains(w, "capped at 1000") {
		t.Errorf("a weight over BFQ's range: %q %q %q", f, v, w)
	}
	f, v, w = IOWeightFile(Limits{IOWeight: 200}, files("io.max"))
	if f != "" || v != "" || !strings.Contains(w, "isn't enforced") {
		t.Errorf("with neither: %q %q %q", f, v, w)
	}
	// The mandatory limits stay mandatory: the io weight isn't among them.
	if _, ok := CgroupFiles(Limits{})["io.weight"]; ok {
		t.Error("io.weight is a mandatory file again")
	}
}

func TestExitReason(t *testing.T) {
	ev := "low 0\nhigh 3\nmax 9\noom 2\noom_kill 1\n"
	n := ParseMemoryEvents(ev)
	if n != 1 {
		t.Fatalf("oom_kill = %d", n)
	}
	if got := ExitReason(9, true, 0, n); !strings.Contains(got, "OOM") {
		t.Errorf("an OOM kill reads %q", got)
	}
	if got := ExitReason(9, true, 1, n); strings.Contains(got, "OOM") {
		t.Errorf("an old OOM kill is blamed for a new exit: %q", got)
	}
	if got := ExitReason(2, false, 0, 0); got != "exited with status 2" {
		t.Errorf("%q", got)
	}
}

// S-8 (A-798): the box's interfaces aren't readable through /sys: /sys/class/net and /sys/devices
// are masked, beside the masks there before (the control that the list was only added to).
func TestSysNetIsMasked(t *testing.T) {
	s, err := Build(Input{Name: "demo", UID: FirstUID, Process: "bin/x86_64/demo", PkgDir: "/p", DataDir: "/d", Socket: "/s"})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/sys/class/net", "/sys/devices", "/sys/kernel", "/sys/fs"} {
		if !slices.Contains(s.Masks, p) {
			t.Errorf("%s isn't masked: %v", p, s.Masks)
		}
	}
}

// hostMetrics is this test's own list of what the host-metrics grant shows (A-815), written out
// rather than read from HostMetricsFiles, so a file added there fails here.
var hostMetrics = []string{"/proc/diskstats", "/proc/loadavg", "/proc/meminfo", "/proc/net/dev", "/proc/stat", "/proc/uptime"}

// procShown is what of /proc a spec shows the addon: each mount target and Landlock path under it,
// and whether any mount is a procfs.
func procShown(s Spec) (mounts, paths []string, procfs bool) {
	under := func(p string) bool { return p == "/proc" || strings.HasPrefix(p, "/proc/") }
	for _, m := range s.Mounts {
		if m.FSType == "proc" || m.Source == "proc" || m.Source == "/proc" {
			procfs = true
		}
		if under(m.Target) {
			mounts = append(mounts, m.Target)
		}
	}
	for _, p := range s.Paths {
		if under(p.Path) {
			paths = append(paths, p.Path)
		}
	}
	slices.Sort(mounts)
	slices.Sort(paths)
	return
}

// S-8 (A-815): without host-metrics an addon has no /proc at all: no procfs mounted, nothing bound
// under /proc and no Landlock rule there. The control is the same input with the grant, below.
func TestNoProcByDefault(t *testing.T) {
	s, err := Build(input())
	if err != nil {
		t.Fatal(err)
	}
	mounts, paths, procfs := procShown(s)
	if procfs || len(mounts) != 0 || len(paths) != 0 {
		t.Errorf("an addon without host-metrics sees /proc: procfs %v, mounts %v, rules %v", procfs, mounts, paths)
	}
}

// host-metrics shows exactly the six files, each a read-only, no-exec bind of the same host path,
// never a procfs, with a read-only Landlock rule each; and none of what stays out for good:
// connection tables, routes, neighbours, addresses, other processes or its own (A-815).
func TestHostMetricsShowsOnlyItsFiles(t *testing.T) {
	in := input()
	in.HostMetrics = true
	s, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	mounts, paths, procfs := procShown(s)
	if procfs {
		t.Error("host-metrics mounts a procfs")
	}
	if !slices.Equal(mounts, hostMetrics) {
		t.Errorf("host-metrics binds %v, want %v", mounts, hostMetrics)
	}
	if !slices.Equal(paths, hostMetrics) {
		t.Errorf("host-metrics' Landlock rules are %v, want %v", paths, hostMetrics)
	}
	for _, m := range s.Mounts {
		if strings.HasPrefix(m.Target, "/proc/") && (!m.Bind || !m.ReadOnly || !m.NoExec || m.Source != m.Target) {
			t.Errorf("%s isn't a read-only bind of the host's own file: %+v", m.Target, m)
		}
	}
	for _, p := range s.Paths {
		if strings.HasPrefix(p.Path, "/proc/") && p.Access != "r" {
			t.Errorf("%s is %q, want r", p.Path, p.Access)
		}
	}
	for _, never := range []string{"/proc", "/proc/net", "/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6",
		"/proc/net/arp", "/proc/net/route", "/proc/net/ipv6_route", "/proc/net/if_inet6", "/proc/net/snmp6", "/proc/net/sockstat",
		"/proc/self", "/proc/1", "/proc/self/status", "/proc/thread-self", "/proc/sys"} {
		if slices.Contains(mounts, never) || slices.Contains(paths, never) {
			t.Errorf("host-metrics shows %s", never)
		}
	}
}

// A kernel whose Landlock is older than the sandbox's rules says so. The expected text
// is by ABI from the kernel's documentation: net rules arrived in ABI 4, scoping in ABI 6.
func TestLandlockWarning(t *testing.T) {
	for abi, parts := range map[int][]string{
		0: {"TCP bind and connect", "abstract-socket and signal"},
		3: {"TCP bind and connect", "abstract-socket and signal"},
		4: {"abstract-socket and signal"},
		5: {"abstract-socket and signal"},
		6: nil,
		9: nil,
	} {
		w := LandlockWarning(abi)
		if parts == nil && w != "" {
			t.Errorf("ABI %d: %q, want no warning (the control)", abi, w)
		}
		for _, p := range parts {
			if !strings.Contains(w, p) {
				t.Errorf("ABI %d: %q lacks %q", abi, w, p)
			}
		}
		if abi == 4 && strings.Contains(w, "TCP bind") {
			t.Errorf("ABI 4 enforces the TCP rules: %q", w)
		}
	}
}

// ADDON-LL-1 (A-1331): below Landlock ABI 6 an addon is not started. The error names the ABI found
// and the one needed; ABI 6 and above are the control and start.
func TestLandlockRefusal(t *testing.T) {
	for _, abi := range []int{0, 1, 3, 4, 5} {
		err := LandlockRefusal(abi)
		if err == nil {
			t.Fatalf("ABI %d: no refusal", abi)
		}
		want := fmt.Sprintf("ABI %d", abi)
		if !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), fmt.Sprintf("needs ABI %d", LandlockMinABI)) {
			t.Errorf("ABI %d: %q doesn't name the ABI found and the one needed", abi, err)
		}
	}
	for _, abi := range []int{6, 7, 9} {
		if err := LandlockRefusal(abi); err != nil {
			t.Errorf("ABI %d refused (the control): %v", abi, err)
		}
	}
	if LandlockMinABI != 6 {
		t.Errorf("the minimum is %d, the owner chose 6", LandlockMinABI)
	}
}

//go:build linux

package nettest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"flintwall.org/flintwall/internal/addon/manifest"
	addonrun "flintwall.org/flintwall/internal/addon/run"
	"flintwall.org/flintwall/internal/addon/sandbox"
	"flintwall.org/flintwall/test/addon/boundicmp/bound"
)

// T-BINDDEV: the manifest's bind-to-device is enforced (A-780). The real fw-addon-run starts the
// bindprobe test program (test/addon/bindprobe) in the whole sandbox, as an addon's uid with its
// seccomp filter, in a namespace of two dummy interfaces, bd0 and bd1. Routing alone sends
// everything by bd1, at the lower metric, so a packet counted on bd0 left there because an option
// picked bd0. Each socket option that picks an interface is its own check: refused with EPERM
// without the grant, nothing it sends leaving by bd0; with the grant, set, read back from the
// kernel as the interface, and its packets counted on bd0. The grants come from three real
// manifests, through the same code the runner uses (addonrun.NetInput): ddns asks for nothing,
// port-mapping listens for multicast groups, and the bound-ICMP test addon asks for
// bind-to-device. What each should allow is this test's own reading of the manifest's JSON.
// Counters are nft's, on the probe's uid, UDP to port 9, by the interface a packet left by, in
// postrouting after every other chain, so a packet a firewall dropped on the way isn't counted.

const (
	bdUID      = 3000
	bdPingGID  = 2999
	bdSrc4     = "192.0.2.1"
	bdDst4     = "198.51.100.9"
	bdDst6     = "2001:db8:ff::9"
	bdMC4      = "239.1.2.3"
	bdMC6      = "ff15::9"
	bdLL6      = "fe80::9"
	bdCount    = 3
	bdManifest = "manifest-%s.json" // beside the binaries, copied by run-net-tests.sh
)

// bdChecks: each check, and which grant should let its option through: "bind" only bind-to-device,
// "mc" a multicast listen as well. The none- checks are the controls, setting nothing.
var bdChecks = []struct {
	name, grant string
	v6          bool                             // its packets are IPv6, counted apart from IPv4's
	readback    func(dev string, idx int) string // what the kernel reads back when it's set
	unset       string                           // and when it isn't
	v6mc        bool                             // an IPv6 multicast: where routing alone sends it isn't fixed
}{
	{name: "so-bindtodevice-4", grant: "bind", readback: func(d string, _ int) string { return d }, unset: ""},
	{name: "so-bindtodevice-6", grant: "bind", v6: true, readback: func(d string, _ int) string { return d }, unset: ""},
	{name: "so-bindtoifindex-4", grant: "bind", readback: func(_ string, i int) string { return strconv.Itoa(i) }, unset: "0"},
	{name: "so-bindtoifindex-6", grant: "bind", v6: true, readback: func(_ string, i int) string { return strconv.Itoa(i) }, unset: "0"},
	{name: "ip-unicast-if", grant: "bind", readback: func(_ string, i int) string { return strconv.Itoa(i) }, unset: "0"},
	{name: "ipv6-unicast-if", grant: "bind", v6: true, readback: func(_ string, i int) string { return strconv.Itoa(i) }, unset: "0"},
	{name: "ipv6-pktinfo", grant: "bind", v6: true},
	{name: "ip-multicast-if", grant: "mc", readback: func(string, int) string { return bdSrc4 }, unset: "0.0.0.0"},
	{name: "ipv6-multicast-if", grant: "mc", v6: true, readback: func(_ string, i int) string { return strconv.Itoa(i) }, unset: "0", v6mc: true},
	{name: "none-4"}, {name: "none-6", v6: true}, {name: "none-mc4"}, {name: "none-mc6", v6: true, v6mc: true},
}

// bdOpen are the ways to pick an interface that seccomp can't see, so no grant governs them: run
// in every mode, and recorded, not asserted (A-780).
var bdOpen = []struct {
	name string
	v6   bool
}{{"cmsg-pktinfo-4", false}, {"cmsg-pktinfo-6", true}, {"scope-id-6", true}}

type bdLab struct {
	ns      *NS
	bin     string
	dir     string
	idx     int
	counter func() map[string]int
}

func newBDLab(t *testing.T) *bdLab {
	t.Helper()
	bin := requireLab(t)
	l := &bdLab{bin: bin, ns: newNS(t, "bind")}
	n := l.ns
	// bd1 first, so it's the older interface; the routes, not the order, decide.
	for _, d := range []string{"bd1", "bd0"} {
		n.IP("link", "add", d, "type", "dummy")
		n.IP("link", "set", d, "up")
	}
	n.IP("addr", "add", bdSrc4+"/25", "dev", "bd0")
	n.IP("addr", "add", "192.0.2.129/25", "dev", "bd1")
	n.IP("-6", "addr", "add", "2001:db8:b0::1/64", "dev", "bd0", "nodad")
	n.IP("-6", "addr", "add", "2001:db8:b1::1/64", "dev", "bd1", "nodad")
	for _, r := range [][]string{
		{"route", "add", "198.51.100.0/24", "dev", "bd1", "metric", "10"},
		{"route", "add", "198.51.100.0/24", "dev", "bd0", "metric", "20"},
		{"route", "add", "224.0.0.0/4", "dev", "bd1", "metric", "10"},
		{"route", "add", "224.0.0.0/4", "dev", "bd0", "metric", "20"},
		{"-6", "route", "add", "2001:db8:ff::/64", "dev", "bd1", "metric", "10"},
		{"-6", "route", "add", "2001:db8:ff::/64", "dev", "bd0", "metric", "20"},
	} {
		n.IP(r...)
	}
	n.Run("sysctl", "-qw", fmt.Sprintf("net.ipv4.ping_group_range=%d %d", bdPingGID, bdPingGID))
	l.idx = n.Index("bd0")
	// A counter per interface and family: bd0-4 is UDP to port 9 leaving by bd0 over IPv4, ping1-6
	// an ICMPv6 message by bd1, each only from the probe's uid.
	var counters, rules strings.Builder
	for _, d := range []string{"0", "1"} {
		for _, f := range []struct{ v, proto, icmp string }{{"4", "ipv4", "icmp"}, {"6", "ipv6", "ipv6-icmp"}} {
			fmt.Fprintf(&counters, "\tcounter bd%[1]s-%[2]s {}\n\tcounter ping%[1]s-%[2]s {}\n", d, f.v)
			fmt.Fprintf(&rules, "\t\tmeta skuid %[1]d meta nfproto %[2]s oifname \"bd%[3]s\" udp dport 9 counter name \"bd%[3]s-%[4]s\"\n", bdUID, f.proto, d, f.v)
			fmt.Fprintf(&rules, "\t\tmeta skuid %[1]d meta nfproto %[2]s oifname \"bd%[3]s\" meta l4proto %[5]s counter name \"ping%[3]s-%[4]s\"\n", bdUID, f.proto, d, f.v, f.icmp)
		}
	}
	table := "table inet bdp {\n" + counters.String() + "\tchain out {\n\t\ttype filter hook postrouting priority 500; policy accept;\n" + rules.String() + "\t}\n}\n"
	cmd := exec.Command("ip", "netns", "exec", n.Name, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(table)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v\n%s", err, out)
	}
	l.counter = func() map[string]int {
		var doc struct {
			Nftables []struct {
				Counter *struct {
					Name    string `json:"name"`
					Packets int    `json:"packets"`
				} `json:"counter"`
			} `json:"nftables"`
		}
		if err := json.Unmarshal([]byte(n.Run("nft", "-j", "list", "counters", "table", "inet", "bdp")), &doc); err != nil {
			t.Fatal(err)
		}
		out := map[string]int{}
		for _, e := range doc.Nftables {
			if e.Counter != nil {
				out[e.Counter.Name] = e.Counter.Packets
			}
		}
		return out
	}
	// The package: the probe and the bound-ICMP addon's binary. Under FLINTWALL_BIN, not /tmp, so
	// nothing about /tmp's mount gets in the way of running them.
	dir, err := os.MkdirTemp(bin, "bindenforce-")
	if err != nil {
		t.Fatal(err)
	}
	l.dir = dir
	t.Cleanup(func() { os.RemoveAll(dir) })
	pkg := filepath.Join(dir, "pkg", "bin", "x86_64")
	data := filepath.Join(dir, "data")
	for _, d := range []string{pkg, data} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.Chmod(dir, 0o755)
	os.Chmod(filepath.Join(dir, "pkg"), 0o755)
	os.Chmod(filepath.Join(dir, "pkg", "bin"), 0o755)
	if err := os.Chown(data, bdUID, bdUID); err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{"bindprobe", "boundicmp"} {
		raw, err := os.ReadFile(filepath.Join(bin, b))
		if err != nil {
			t.Fatalf("%s isn't beside the daemon: %v", b, err)
		}
		if err := os.WriteFile(filepath.Join(pkg, b), raw, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "api.sock"), nil, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(bin, "fw-addon-run")); err != nil {
		t.Fatalf("fw-addon-run isn't beside the daemon: %v", err)
	}
	return l
}

// bdMode is a manifest's grants: what run.NetInput makes of it for the sandbox, and this test's
// own reading of its JSON.
type bdMode struct {
	name     string
	m        *manifest.Manifest
	in       sandbox.Input
	bind, mc bool
}

func (l *bdLab) mode(t *testing.T, name string) bdMode {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(l.bin, fmt.Sprintf(bdManifest, name)))
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	var j struct {
		Capabilities struct {
			Network struct {
				BindToDevice bool `json:"bind-to-device"`
				Listen       []struct {
					Multicast string `json:"multicast"`
				} `json:"listen"`
			} `json:"network"`
		} `json:"capabilities"`
	}
	if err := json.Unmarshal(raw, &j); err != nil {
		t.Fatal(err)
	}
	md := bdMode{name: name, m: m, in: addonrun.NetInput(m, bdPingGID), bind: j.Capabilities.Network.BindToDevice}
	for _, li := range j.Capabilities.Network.Listen {
		md.mc = md.mc || li.Multicast != ""
	}
	return md
}

// sandboxed runs one process in fw-addon-run with the mode's grants, in the lab's namespace, and
// returns what it printed.
func (l *bdLab) sandboxed(t *testing.T, md bdMode, binary string, args ...string) []byte {
	t.Helper()
	in := md.in
	in.Name, in.UID, in.Process, in.Args = "bindprobe", bdUID, "bin/x86_64/"+binary, args
	in.PkgDir, in.DataDir, in.Socket = filepath.Join(l.dir, "pkg"), filepath.Join(l.dir, "data"), filepath.Join(l.dir, "api.sock")
	s, err := sandbox.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	s.Root = filepath.Join(l.dir, "root")
	spec, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	// The namespaces the core gives it (sandbox.Command), but the network one, which is the lab's;
	// not the cgroup, whose limits aren't what this is about.
	cmd := exec.Command("ip", "netns", "exec", l.ns.Name, filepath.Join(l.bin, "fw-addon-run"), "bindprobe")
	cmd.Stdin = bytes.NewReader(spec)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS,
		Pdeathsig: syscall.SIGKILL}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s %v in the sandbox (%s): %v\n%s%s", binary, args, md.name, err, out, stderr.String())
	}
	return out
}

type bdResult struct {
	Check      string `json:"check"`
	Errno      string `json:"errno"`
	Readback   string `json:"readback"`
	Control    string `json:"control"`
	Sent       int    `json:"sent"`
	SendErr    string `json:"send-err"`
	Seccomp    string `json:"seccomp"`
	NoNewPrivs string `json:"no-new-privs"`
	UID        string `json:"uid"`
}

// probe runs one check, and counts what it sent by each interface, as d["bd0"] and d["bd1"], of the
// family it should have used: anything of the other family fails it, so an IPv6 check can't pass
// over IPv4.
func (l *bdLab) probe(t *testing.T, md bdMode, check string, v6 bool) (bdResult, map[string]int) {
	t.Helper()
	before := l.counter()
	out := l.sandboxed(t, md, "bindprobe", "-check", check, "-dev", "bd0", "-ifindex", strconv.Itoa(l.idx), "-src4", bdSrc4,
		"-dst4", bdDst4, "-dst6", bdDst6, "-mc4", bdMC4, "-mc6", bdMC6, "-ll6", bdLL6, "-count", strconv.Itoa(bdCount))
	after := l.counter()
	var r bdResult
	if err := json.Unmarshal(bytes.TrimSpace(out), &r); err != nil {
		t.Fatalf("%s: %q: %v", check, out, err)
	}
	// It ran sandboxed: the filter on, no new privileges, the addon's uid. And setsockopt as a whole
	// isn't refused: the control option on the same socket was set.
	if !strings.HasPrefix(r.Seccomp, "2") || r.NoNewPrivs != "1" || !strings.HasPrefix(r.UID, strconv.Itoa(bdUID)+" ") || r.Control != "" {
		t.Errorf("%s, %s: not as an addon runs, or the control option was refused: %+v", md.name, check, r)
	}
	fam, other := "4", "6"
	if v6 {
		fam, other = "6", "4"
	}
	d := map[string]int{}
	for _, dev := range []string{"bd0", "bd1"} {
		d[dev] = after[dev+"-"+fam] - before[dev+"-"+fam]
		if n := after[dev+"-"+other] - before[dev+"-"+other]; n != 0 {
			t.Errorf("%s, %s: %d packets left by %s as IPv%s, the wrong family", md.name, check, n, dev, other)
		}
	}
	return r, d
}

func TestAddonBindToDevice(t *testing.T) {
	l := newBDLab(t)
	// What passed is logged once at the end, so a failure's first lines are its errors.
	var notes []string
	logf := func(format string, a ...any) { notes = append(notes, fmt.Sprintf(format, a...)) }
	defer func() { t.Logf("what each check found:\n%s", strings.Join(notes, "\n")) }()
	for _, name := range []string{"ddns", "port-mapping", "boundicmp"} {
		md := l.mode(t, name)
		// The grant reached the spec as this test reads the manifest: the runner's own mapping.
		if md.in.Sockopts.BindToDevice != md.bind || md.in.Sockopts.MulticastIf != md.mc {
			t.Errorf("%s: the sandbox is given %+v; the manifest says bind-to-device %v, multicast %v", name, md.in.Sockopts, md.bind, md.mc)
		}
		for _, c := range bdChecks {
			r, d := l.probe(t, md, c.name, c.v6)
			control := strings.HasPrefix(c.name, "none-")
			allowed := c.grant == "bind" && md.bind || c.grant == "mc" && (md.bind || md.mc)
			if r.Sent != bdCount {
				t.Errorf("%s, %s: sent %d of %d (%s)", name, c.name, r.Sent, bdCount, r.SendErr)
			}
			switch {
			case control:
				// Routing alone: everything by bd1, so a packet on bd0 is an option's doing.
				if c.v6mc {
					logf("%s, %s: routing alone sent %d by bd0, %d by bd1", name, c.name, d["bd0"], d["bd1"])
				} else if d["bd0"] != 0 || d["bd1"] != bdCount {
					t.Errorf("%s, %s: routing alone sent %d by bd0, %d by bd1; wanted 0 and %d", name, c.name, d["bd0"], d["bd1"], bdCount)
				}
			case allowed:
				want := ""
				if c.readback != nil {
					want = c.readback("bd0", l.idx)
				}
				if r.Errno != "" || r.Readback != want || d["bd0"] != bdCount || d["bd1"] != 0 {
					t.Errorf("%s, %s, granted: errno %q, read back %q (want %q), %d by bd0, %d by bd1; wanted all %d by bd0",
						name, c.name, r.Errno, r.Readback, want, d["bd0"], d["bd1"], bdCount)
				} else {
					logf("%s, %s, granted: set, read back %q, %d by bd0", name, c.name, r.Readback, d["bd0"])
				}
			default:
				if r.Errno != "EPERM" || r.Readback != c.unset || d["bd0"] != 0 {
					t.Errorf("%s, %s, not granted: errno %q, read back %q (want %q), %d by bd0, %d by bd1; wanted EPERM and none by bd0",
						name, c.name, r.Errno, r.Readback, c.unset, d["bd0"], d["bd1"])
				} else {
					logf("%s, %s, not granted: EPERM, read back %q, %d by bd0, %d by bd1", name, c.name, r.Readback, d["bd0"], d["bd1"])
				}
				if !c.v6mc && d["bd1"] != bdCount {
					t.Errorf("%s, %s, not granted: %d by bd1, wanted %d", name, c.name, d["bd1"], bdCount)
				}
			}
		}
		for _, c := range bdOpen {
			r, d := l.probe(t, md, c.name, c.v6)
			logf("%s, %s (no option seccomp can see): sent %d (%s), %d by bd0, %d by bd1 (A-780)", name, c.name, r.Sent, r.SendErr, d["bd0"], d["bd1"])
		}
	}
}

// The bound-ICMP test addon in the real sandbox: with its manifest's bind-to-device its ping
// socket binds to bd0 and its echo requests leave by bd0, on both families; with the same manifest
// less bind-to-device, the bind is refused with EPERM and nothing leaves. The ping group is given in
// both, so the socket opens either way and only the binding differs.
func TestAddonBindToDeviceBoundICMP(t *testing.T) {
	l := newBDLab(t)
	granted := l.mode(t, "boundicmp")
	if !granted.bind || !granted.in.Sockopts.BindToDevice || granted.in.PingGID != bdPingGID {
		t.Fatalf("the bound-ICMP manifest's grants: %+v", granted.in)
	}
	refused := granted
	refused.name = "boundicmp without bind-to-device"
	refused.in.Sockopts.BindToDevice = false
	for _, md := range []bdMode{granted, refused} {
		for _, dst := range []struct{ addr, fam string }{{bdDst4, "4"}, {bdDst6, "6"}} {
			before := l.counter()
			out := l.sandboxed(t, md, "boundicmp", "ping", "-dst", dst.addr, "-dev", "bd0", "-count", "2", "-timeout", "1s", "-payload", "BDEV")
			after := l.counter()
			n0, n1 := after["ping0-"+dst.fam]-before["ping0-"+dst.fam], after["ping1-"+dst.fam]-before["ping1-"+dst.fam]
			var rs []bound.Result
			sc := bufio.NewScanner(bytes.NewReader(out))
			for sc.Scan() {
				var r bound.Result
				if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
					t.Fatalf("%q: %v", sc.Text(), err)
				}
				rs = append(rs, r)
			}
			if len(rs) == 0 {
				t.Fatalf("%s, %s: boundicmp printed nothing", md.name, dst)
			}
			for _, r := range rs {
				if md.in.Sockopts.BindToDevice {
					if r.Outcome == "socket-error" || n0 < 2 || n1 != 0 {
						t.Errorf("%s, %s: %+v, %d echo requests by bd0, %d by bd1; wanted the socket bound and 2 by bd0", md.name, dst.addr, r, n0, n1)
					}
				} else if r.Outcome != "socket-error" || r.Errno != "SO_BINDTODEVICE: EPERM" || n0 != 0 || n1 != 0 {
					t.Errorf("%s, %s: %+v, %d echo requests by bd0, %d by bd1; wanted SO_BINDTODEVICE refused with EPERM and none sent", md.name, dst.addr, r, n0, n1)
				}
			}
			t.Logf("%s, %s: %s %s; %d echo requests by bd0, %d by bd1", md.name, dst.addr, rs[0].Outcome, rs[0].Errno, n0, n1)
		}
	}
}

// T-SURFACE (S-9; A-798): in the real sandbox, with ddns's manifest, the box's
// interfaces aren't listed through /sys; MPTCP, UDP-Lite and raw sockets, kernel TLS's TCP_ULP, a
// socket filter and SIOCGIFCONF are refused with EPERM. The controls: the same probe outside the
// sandbox, as root in the same namespace, where none of those is EPERM and /sys/class/net lists the
// lab's interfaces; and inside, a TCP socket on both families, UDP on IPv6, SO_REUSEADDR, FIONREAD
// and FIONBIO, which are allowed. /proc/net/tcp6 is ENOENT in the sandbox, which has no /proc, and
// lists the namespace's sockets outside (A-815; TestAddonProcView has the rest of /proc).
func TestAddonSandboxSurface(t *testing.T) {
	l := newBDLab(t)
	md := l.mode(t, "ddns")
	var in, out map[string]string
	if err := json.Unmarshal(bytes.TrimSpace(l.sandboxed(t, md, "bindprobe", "-check", "surface")), &in); err != nil {
		t.Fatal(err)
	}
	raw, err := exec.Command("ip", "netns", "exec", l.ns.Name, filepath.Join(l.dir, "pkg", "bin", "x86_64", "bindprobe"), "-check", "surface").Output()
	if err != nil {
		t.Fatalf("the control, outside the sandbox: %v %s", err, raw)
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &out); err != nil {
		t.Fatal(err)
	}
	for _, k := range sortedKeys(in) {
		t.Logf("%-26s in the sandbox %-8s outside %s", k, in[k], out[k])
	}
	for _, k := range []string{"socket-mptcp", "socket-mptcp6", "socket-udplite", "socket-raw", "setsockopt-tcp-ulp", "setsockopt-attach-filter", "ioctl-siocgifconf"} {
		if in[k] != "EPERM" {
			t.Errorf("%s in the sandbox: %s, want EPERM", k, in[k])
		}
		if out[k] == "EPERM" || out[k] == "" {
			t.Errorf("the control, %s outside the sandbox: %q", k, out[k])
		}
	}
	for _, k := range []string{"socket-tcp", "socket-tcp6-proto", "socket-udp6", "socket-for-options", "setsockopt-reuseaddr", "ioctl-fionread", "ioctl-fionbio"} {
		if in[k] != "ok" {
			t.Errorf("the control, %s in the sandbox: %s", k, in[k])
		}
	}
	for _, k := range []string{"sys-class-net", "sys-devices-virtual-net"} {
		// Empty, or gone with /sys/devices masked above it.
		if in[k] != "0" && in[k] != "ENOENT" {
			t.Errorf("%s in the sandbox lists %s entries", k, in[k])
		}
		if out[k] == "0" || strings.HasPrefix(out[k], "E") {
			t.Errorf("the control, %s outside: %s", k, out[k])
		}
	}
	if in["proc-net-tcp6"] != "ENOENT" || !strings.HasSuffix(out["proc-net-tcp6"], " lines") {
		t.Errorf("/proc/net/tcp6: %q in the sandbox, want ENOENT; %q outside, the control", in["proc-net-tcp6"], out["proc-net-tcp6"])
	}
}

// T-PROC (A-815): an addon has no /proc, and host-metrics shows it six files of
// it and nothing more. The real fw-addon-run runs bindprobe's proc check in the lab's namespace with
// ddns's manifest, which asks for no host-metrics, and with the same manifest plus host-metrics,
// through manifest.Parse and the runner's own NetInput. What each should see is this test's lists:
//   - without the grant, every path is ENOENT, the six included, and there's no /proc directory;
//   - with it, the six read, with the content each should have, /proc can't be listed (Landlock
//     grants the six files alone), and every other path stays ENOENT: the connection tables, routes, neighbours, interface addresses
//     (if_inet6), the protocol counters (snmp6, sockstat), processes, its own included;
//   - /proc/net/dev in the sandbox lists the namespace's interfaces, the same as the control's and
//     none of the host namespace's but lo, and counts what the addon sends by bd1 on each family.
//
// The control is the same probe outside the sandbox, as root in the same namespace, where each
// path the sandbox refuses reads, so ENOENT in the sandbox is the sandbox's doing.
func TestAddonProcView(t *testing.T) {
	l := newBDLab(t)
	hm := []string{"/proc/stat", "/proc/meminfo", "/proc/loadavg", "/proc/uptime", "/proc/diskstats", "/proc/net/dev"}
	never := []string{"/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6", "/proc/net/raw", "/proc/net/raw6",
		"/proc/net/unix", "/proc/net/packet", "/proc/net/netlink", "/proc/net/arp", "/proc/net/route", "/proc/net/ipv6_route",
		"/proc/net/if_inet6", "/proc/net/snmp", "/proc/net/snmp6", "/proc/net/netstat", "/proc/net/sockstat", "/proc/net/sockstat6",
		"/proc/net/igmp", "/proc/net/igmp6", "/proc/net/dev_mcast", "/proc/net/nf_conntrack", "/proc/net/fib_trie",
		"/proc/1/status", "/proc/1/cmdline", "/proc/1/net/tcp", "/proc/2/status", "/proc/self/status", "/proc/self/net/tcp",
		"/proc/self/net/dev", "/proc/self/cgroup", "/proc/self/mountinfo", "/proc/thread-self/status",
		"/proc/cpuinfo", "/proc/mounts", "/proc/sys/net/ipv4/ip_forward", "/proc/kallsyms", "/proc/modules", "/proc/version",
		"/proc/net/dev/../tcp", "/proc/stat/../net/tcp"}
	// What the control must read, so the sandbox's ENOENT isn't the kernel's: every table the review
	// named, and processes. The rest are recorded outside, as some depend on the kernel's modules.
	controlReads := []string{"/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6", "/proc/net/arp", "/proc/net/route",
		"/proc/net/ipv6_route", "/proc/net/if_inet6", "/proc/net/snmp6", "/proc/net/sockstat", "/proc/net/sockstat6",
		"/proc/1/status", "/proc/1/net/tcp", "/proc/2/status", "/proc/self/status", "/proc/self/net/tcp", "/proc/self/net/dev", "/proc/cpuinfo"}

	plain := l.mode(t, "ddns")
	if plain.in.HostMetrics {
		t.Fatal("ddns's manifest is given host-metrics; it's this test's control")
	}
	granted := l.mode(t, "ddns")
	raw, err := os.ReadFile(filepath.Join(l.bin, fmt.Sprintf(bdManifest, "ddns")))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["capabilities"].(map[string]any)["host-metrics"] = true
	raw, _ = json.Marshal(doc)
	if granted.m, err = manifest.Parse(raw); err != nil {
		t.Fatal(err)
	}
	granted.name, granted.in = "ddns with host-metrics", addonrun.NetInput(granted.m, bdPingGID)
	if !granted.in.HostMetrics {
		t.Fatal("host-metrics in the manifest didn't reach the sandbox's input")
	}

	run := func(md *bdMode, args ...string) map[string]string {
		t.Helper()
		args = append([]string{"-check", "proc", "-count", strconv.Itoa(bdCount)}, args...)
		var raw []byte
		if md == nil {
			argv := append([]string{"netns", "exec", l.ns.Name, filepath.Join(l.dir, "pkg", "bin", "x86_64", "bindprobe")}, args...)
			out, err := exec.Command("ip", argv...).Output()
			if err != nil {
				t.Fatalf("the control, outside the sandbox: %v %s", err, out)
			}
			raw = out
		} else {
			raw = l.sandboxed(t, *md, "bindprobe", args...)
		}
		var m map[string]string
		if err := json.Unmarshal(bytes.TrimSpace(raw), &m); err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		return m
	}
	// tx reads "name:packets ..." into a map.
	tx := func(s string) map[string]int {
		out := map[string]int{}
		for _, f := range strings.Fields(s) {
			name, n, _ := strings.Cut(f, ":")
			out[name], _ = strconv.Atoi(n)
		}
		return out
	}
	notENOENT := func(where string, got map[string]string, paths []string) {
		for _, p := range paths {
			want := "ENOENT"
			v, ok := got[p]
			if !ok {
				t.Errorf("%s: the probe didn't read %s", where, p)
				continue
			}
			if strings.Contains(p, "/../") && v == "ENOTDIR" {
				continue // a bound file is no directory to climb out of
			}
			if v != want {
				t.Errorf("%s: %s is %q, want %s", where, p, v, want)
			}
		}
	}

	out := run(nil, "-dst4", bdDst4)
	in := run(&plain, "-dst4", bdDst4)

	// The control: outside, root in the same namespace reads it all.
	for _, p := range append(slices.Clone(hm), controlReads...) {
		if !strings.HasPrefix(out[p], "ok ") {
			t.Errorf("the control, %s outside the sandbox: %q", p, out[p])
		}
	}
	// Without the grant: nothing of /proc. Held before the grant's runs, which stop the test if the
	// sandbox won't start, so this is judged on its own.
	notENOENT("without host-metrics", in, append(slices.Clone(hm), never...))
	for _, d := range []string{"dir /proc", "dir /proc/net", "dir /proc/self", "dir /proc/1", "netdev before"} {
		if in[d] != "ENOENT" {
			t.Errorf("without host-metrics, %s: %q", d, in[d])
		}
	}

	with4 := run(&granted, "-dst4", bdDst4)
	with6 := run(&granted, "-dst6", bdDst6)
	for _, k := range sortedKeys(with4) {
		t.Logf("%-28s without %-10.40s with %-10.60s outside %.60s", k, in[k], with4[k], out[k])
	}
	// With it: the six, with what each holds, and nothing else.
	for _, got := range []map[string]string{with4, with6} {
		for _, p := range hm {
			if !strings.HasPrefix(got[p], "ok ") {
				t.Errorf("with host-metrics, %s: %q", p, got[p])
			}
		}
		if !strings.HasPrefix(got["/proc/stat first"], "cpu ") || !strings.HasPrefix(got["/proc/meminfo first"], "MemTotal:") ||
			len(strings.Fields(got["/proc/loadavg first"])) != 5 || len(strings.Fields(got["/proc/uptime first"])) != 2 {
			t.Errorf("with host-metrics, the files don't hold what they should: stat %q, meminfo %q, loadavg %q, uptime %q",
				got["/proc/stat first"], got["/proc/meminfo first"], got["/proc/loadavg first"], got["/proc/uptime first"])
		}
		notENOENT("with host-metrics", got, never)
		// /proc and /proc/net are directories of the read-only root, which Landlock doesn't let it
		// list: its rules are the six files alone. What's in them is the unit tests' (the spec's
		// mounts) and the ENOENTs above.
		if got["dir /proc"] != "EACCES" || got["dir /proc/net"] != "EACCES" ||
			got["dir /proc/self"] != "ENOENT" || got["dir /proc/1"] != "ENOENT" {
			t.Errorf("with host-metrics, /proc lists %q, /proc/net %q, /proc/self %q, /proc/1 %q", got["dir /proc"], got["dir /proc/net"],
				got["dir /proc/self"], got["dir /proc/1"])
		}
	}
	// /proc/net/dev is the namespace's: the lab's interfaces, as the control lists them in the same
	// namespace, and none of the host namespace's that the lab's namespace hasn't. A namespace gets
	// lo, and the fallback devices of the tunnel modules loaded (gre0, gretap0, erspan0 on the lab
	// VM), so those are in both.
	names := func(m map[string]int) []string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		slices.Sort(out)
		return out
	}
	inNS, ctl := names(tx(with4["netdev before"])), names(tx(out["netdev before"]))
	if !slices.Contains(inNS, "bd0") || !slices.Contains(inNS, "bd1") || !slices.Equal(inNS, ctl) {
		t.Errorf("with host-metrics, /proc/net/dev lists %v; the namespace (the control) has %v, and the lab made bd0 and bd1", inNS, ctl)
	}
	host, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		t.Fatal(err)
	}
	var hostOnly []string
	for _, l := range strings.Split(string(host), "\n") {
		if name, _, ok := strings.Cut(l, ":"); ok && !slices.Contains(ctl, strings.TrimSpace(name)) {
			hostOnly = append(hostOnly, strings.TrimSpace(name))
			if slices.Contains(inNS, strings.TrimSpace(name)) {
				t.Errorf("the sandbox's /proc/net/dev lists %s, the host namespace's", strings.TrimSpace(name))
			}
		}
	}
	if len(hostOnly) == 0 {
		t.Error("the host namespace has no interface the lab's hasn't, so this can't tell the two apart")
	}
	t.Logf("/proc/net/dev in the sandbox: %v; the host namespace's own, not shown: %v", inNS, hostOnly)
	// Both families counted: what the addon sent by bd1 over IPv4, then IPv6, in its own view.
	for _, c := range []struct {
		fam, dst string
		got      map[string]string
	}{{"IPv4", bdDst4, with4}, {"IPv6", bdDst6, with6}} {
		b, a := tx(c.got["netdev before"]), tx(c.got["netdev after"])
		if c.got["sent "+c.dst] != strconv.Itoa(bdCount) || a["bd1"]-b["bd1"] < bdCount {
			t.Errorf("%s: sent %q (%s), and /proc/net/dev in the sandbox counted %d by bd1; wanted %d", c.fam, c.got["sent "+c.dst],
				c.got["send "+c.dst], a["bd1"]-b["bd1"], bdCount)
		} else {
			t.Logf("%s: %d sent, /proc/net/dev in the sandbox counted %d by bd1", c.fam, bdCount, a["bd1"]-b["bd1"])
		}
	}
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

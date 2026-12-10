//go:build linux

package e2e

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The reference topology (12-testing, 13-roadmap's M6 exit), configured through the CLI alone, as
// an operator would type it: 20 zones on plain ports, a bond, a bridge, five VLANs on one trunk of
// which two are public and stateless, a WireGuard site-to-site tunnel and a road-warrior one, a
// VPN egress with its own table and a kill switch, a loopback, addresses on both families in
// more than one spelling, blackhole and unreachable routes, aliases, services, rules, policies,
// NAT and mangle, users with passwords and keys, lockout, the SSH service and the shell.
// Documentation addresses only. What the matrix in test/net checks with traffic, this checks as
// config: that it all goes in from the CLI, comes out as the same export, and makes the same
// kernel and nft on a fresh box.

func makeWGKeys(t *testing.T) wgKeys {
	t.Helper()
	gen := func() (priv, pub string) {
		p, err := exec.Command("wg", "genkey").Output()
		must(t, err)
		cmd := exec.Command("wg", "pubkey")
		cmd.Stdin = bytes.NewReader(p)
		q, err := cmd.Output()
		must(t, err)
		return strings.TrimSpace(string(p)), strings.TrimSpace(string(q))
	}
	var k wgKeys
	k.WG0, _ = gen()
	k.WG1, _ = gen()
	_, k.SitePub = gen()
	_, k.PhonePub = gen()
	_, k.LaptopPub = gen()
	return k
}

type topoBox struct {
	t    *testing.T
	bin  string
	root string
	ns   string
	cmd  *exec.Cmd
	log  *bytes.Buffer
}

// netnsWithPorts makes the box's namespace, with its ports: each a veth whose peer stays in the
// namespace, so it has carrier, and nothing the box does reaches the machine's.
func netnsWithPorts(t *testing.T, ns string) {
	exec.Command("ip", "netns", "del", ns).Run()
	run(t, "ip", "netns", "add", ns)
	t.Cleanup(func() { exec.Command("ip", "netns", "del", ns).Run() })
	run(t, "ip", "-n", ns, "link", "set", "lo", "up")
	for i, p := range refPorts {
		peer := fmt.Sprintf("x%d", i)
		run(t, "ip", "-n", ns, "link", "add", p, "type", "veth", "peer", "name", peer)
		run(t, "ip", "-n", ns, "link", "set", peer, "up")
		run(t, "ip", "-n", ns, "link", "set", p, "up")
	}
}

func (b *topoBox) start() {
	t := b.t
	b.log = &bytes.Buffer{}
	// The connection log's helper is flintwall-connlog, the suite's own build (the runner puts it
	// in FLINTWALL_BIN), run as on a box: as uid and gid 992 (A-765), so it's copied where that
	// user can reach it. There is no other engine (A-802): a box without it makes no records, and
	// raises the connection-log-helper alert.
	helperDir, err := os.MkdirTemp("", "m6c")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(helperDir) })
	must(t, os.Chmod(helperDir, 0o711))
	helper, err := os.ReadFile(filepath.Join(b.bin, "flintwall-connlog"))
	if err != nil {
		t.Fatalf("this needs flintwall-connlog in FLINTWALL_BIN, as test/lab/run-m6-tests.sh builds it: %v", err)
	}
	must(t, os.WriteFile(filepath.Join(helperDir, "flintwall-connlog"), helper, 0o755))
	b.cmd = exec.Command("ip", "netns", "exec", b.ns, filepath.Join(b.bin, "flintwalld"), "--root", b.root,
		"--socket", filepath.Join(b.root, "api.sock"), "--key-file", filepath.Join(b.root, "keys", "master.key"),
		"--hostname-file", filepath.Join(b.root, "hostname"), "--iproute-dir", filepath.Join(b.root, "iproute2"),
		"--ip-database-dir", filepath.Join(b.root, "ipdb"), "--safe-mode-grace", "10s",
		"--sshd-config", filepath.Join(b.root, "sshd_config"), "--sshd-dir", filepath.Join(b.root, "ssh"), "--sshd", "/usr/sbin/sshd.pam",
		"--auth-helper", filepath.Join(b.bin, "flint-auth"), "--auth-helper-user", "root", "--sshd-pid-file", filepath.Join(b.root, "no-sshd.pid"), "--sshd-start=false",
		"--connection-log-helper", filepath.Join(helperDir, "flintwall-connlog"), "--connection-log-user", "992:992")
	b.cmd.Stderr = b.log
	must(t, b.cmd.Start())
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if out, err := b.flint("/system/identity get name\n"); err == nil && strings.TrimSpace(out) != "" {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("flintwalld didn't come up: %s", b.log)
}

func (b *topoBox) stop() {
	if b.cmd != nil && b.cmd.Process != nil {
		b.cmd.Process.Signal(syscall.SIGTERM)
		b.cmd.Wait()
		b.cmd = nil
	}
}

func (b *topoBox) flint(script string) (string, error) {
	cmd := exec.Command(filepath.Join(b.bin, "flint"), "--socket", filepath.Join(b.root, "api.sock"))
	cmd.Stdin = strings.NewReader(script)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "SSH_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("%v: %s", err, errb.String())
	}
	return out.String(), nil
}

var secretRef = regexp.MustCompile(`secret:[0-9A-Z]{26}`)

// body is an export without its comment lines, which hold the revision and the time, and with
// each secret's reference as the same word: a reference names a box's own store, so a fresh box
// that was given the same secrets has references of its own (A-141).
func body(export string) string {
	var out []string
	for _, l := range strings.Split(export, "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, secretRef.ReplaceAllString(l, "secret:(ref)"))
		}
	}
	return strings.Join(out, "\n")
}

// kernelView is what the kernel has in the box's namespace, read with its own tools, with what
// differs between any two boxes taken out: interface indexes, MAC addresses, handles, counters,
// lifetimes and link-local addresses, which follow the MACs.
func kernelView(t *testing.T, ns string) map[string]string {
	t.Helper()
	in := func(args ...string) string {
		out, err := exec.Command("ip", append([]string{"netns", "exec", ns}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	strip := regexp.MustCompile(`(?m)( link/ether \S+ brd \S+| permaddr \S+|^\d+: | metric \d+ pref \S+|\s+valid_lft.*$|\s+preferred_lft.*$|alias \S+)`)
	ll := regexp.MustCompile(`(?m)^\s*inet6 fe80::\S+ scope link.*$|^fe80::.*$|.* fe80::.*proto kernel.*$`)
	// MAC addresses, in a bridge's id and a bond member's own; timers that are counting; and row
	// ids, which name counters, as a row imported onto a fresh box is a new row there.
	mac := regexp.MustCompile(`([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}`)
	timer := regexp.MustCompile(`(\w+_timer)\s+[0-9.]+`)
	rowID := regexp.MustCompile(`[0-7][0-9A-HJKMNP-TV-Z]{25}`)
	// nft lists counters by name, and a name holds a row's id, so their order is the ids'. They're
	// compared as a sorted list, and the chains, which hold the order that matters, as they are.
	counter := regexp.MustCompile(`(?m)^\s*counter \S+ \{\n\s*\}\n?`)
	nftView := func(s string) string {
		s = rowID.ReplaceAllString(s, "(id)")
		counters := counter.FindAllString(s, -1)
		for i := range counters {
			counters[i] = strings.TrimSpace(strings.SplitN(counters[i], "{", 2)[0])
		}
		sort.Strings(counters)
		return counter.ReplaceAllString(s, "") + "\ncounters: " + strings.Join(counters, ", ")
	}
	clean := func(s string) string {
		s = ll.ReplaceAllString(strip.ReplaceAllString(s, ""), "")
		s = timer.ReplaceAllString(mac.ReplaceAllString(s, "(mac)"), "$1")
		var lines []string
		for _, l := range strings.Split(s, "\n") {
			if l = strings.TrimRight(l, " "); strings.TrimSpace(l) != "" {
				lines = append(lines, l)
			}
		}
		return strings.Join(lines, "\n")
	}
	sorted := func(s string) string {
		lines := strings.Split(clean(s), "\n")
		sort.Strings(lines)
		return strings.Join(lines, "\n")
	}
	// Operational state (carrier, "state UP/DOWN/UNKNOWN") follows the kernel's link watcher and a
	// bridge's or bond's ports a moment after the config is applied, so it's kept out of "links",
	// which is the configuration (flags, mtu, master, kind and its settings), and compared in
	// "oper", which the test waits on until it settles.
	linkOut := in("ip", "-o", "-d", "link", "show")
	operRe := regexp.MustCompile(`(NO-CARRIER,|,LOWER_UP|,NO-CARRIER)`)
	stateRe := regexp.MustCompile(` state \S+ `)
	var oper []string
	for _, l := range strings.Split(linkOut, "\n") {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		st := stateRe.FindString(l)
		fl := operRe.FindAllString(f[2], -1)
		oper = append(oper, f[1]+" "+strings.TrimSpace(st)+" "+strings.Join(fl, ""))
	}
	sort.Strings(oper)
	v := map[string]string{
		"oper":    strings.Join(oper, "\n"),
		"links":   sorted(stateRe.ReplaceAllString(operRe.ReplaceAllString(linkOut, ""), " ")),
		"addrs":   sorted(in("ip", "-o", "addr", "show")),
		"routes4": sorted(in("ip", "route", "show", "table", "all")),
		"routes6": sorted(in("ip", "-6", "route", "show", "table", "all")),
		"rules4":  clean(in("ip", "rule", "show")),
		"rules6":  clean(in("ip", "-6", "rule", "show")),
		"nft":     nftView(clean(in("nft", "-s", "list", "table", "inet", "flintwall"))),
		"wg":      clean(in("wg", "show", "all", "dump")),
		"sysctls": clean(in("sysctl", "net.ipv4.conf.e-wan.log_martians", "net.ipv4.conf.all.log_martians", "net.netfilter.nf_conntrack_tcp_timeout_established")),
	}
	// A WireGuard dump starts with the private key, which is as it was typed, and the peers'
	// latest handshakes and counters, which are traffic.
	var wg []string
	for _, l := range strings.Split(v["wg"], "\n") {
		f := strings.Split(l, "\t")
		if len(f) == 5 { // interface: name, private, public, port, fwmark
			wg = append(wg, f[0]+" "+f[2]+" "+f[3]+" "+f[4])
		} else if len(f) >= 9 { // peer: name, public, preshared, endpoint, allowed, handshake, rx, tx, keepalive
			wg = append(wg, f[0]+" "+f[1]+" "+f[3]+" "+f[4]+" "+f[8])
		}
	}
	v["wg"] = strings.Join(wg, "\n")
	return v
}

// M6's exit: the reference topology configured from the CLI alone, applied with the firewall on,
// exported, and imported onto a fresh box with the secrets typed again, is the same config: the
// same export, no change when it's imported again, and the same kernel and nft.
func TestM6Topology(t *testing.T) {
	bin := os.Getenv("FLINTWALL_BIN")
	if bin == "" {
		prereq(t, "FLINTWALL_BIN isn't set")
	}
	if os.Getuid() != 0 {
		prereq(t, "needs root")
	}
	for _, p := range []string{"/usr/bin/wg", "/usr/sbin/nft"} {
		if _, err := os.Stat(p); err != nil {
			prereq(t, "needs %s", p)
		}
	}
	if os.Getenv("FLINTWALL_IN_M6") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=20m")
		cmd.Env = append(os.Environ(), "FLINTWALL_IN_M6=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS | syscall.CLONE_NEWUTS}
		out, err := cmd.CombinedOutput()
		t.Logf("%s", out)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), "no tests to run") {
			t.Fatal("the inner run didn't run the test")
		}
		t.Skip("DELEGATED: passed in the inner run, in its own namespace")
	}
	must(t, unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
	dir, err := os.MkdirTemp("", "m6t")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	keys := makeWGKeys(t)
	alicePW, bobPW := password(), password()
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "alice", "-f", filepath.Join(dir, "alice"))
	pub, _ := os.ReadFile(filepath.Join(dir, "alice.pub"))
	lines := refTopology(keys, alicePW, bobPW, strings.TrimSpace(string(pub)))

	netnsWithPorts(t, "m6ta")
	a := &topoBox{t: t, bin: bin, root: filepath.Join(dir, "a"), ns: "m6ta"}
	a.start()
	if out, err := a.flint(strings.Join(lines, "\n") + "\n"); err != nil {
		t.Fatalf("configuring the topology through the CLI: %v\n%s\n%s", err, out, tail(a.log.String(), 30))
	}
	export, err := a.flint("/export\n")
	must(t, err)
	t.Logf("the export:\n%s", export)
	for _, secret := range []string{keys.WG0, keys.WG1, alicePW, bobPW} {
		if strings.Contains(export, secret) {
			t.Errorf("a secret is in the export: %s...", secret[:6])
		}
	}
	// It's in the kernel, not only in config, read from the box's namespace with its own tools.
	ka := kernelView(t, "m6ta")
	for what, wants := range map[string][]string{
		"addrs":   {"192.0.2.1/28", "2001:db8:11::1/64", "2001:db8:13::1/64", "203.0.113.129/32", "2001:db8:22::1/64"},
		"links":   {"vlan30@e-trunk", "vlan61@e-trunk", "bond0:", "master bond0", "master br-lab", "wg0:", "wg1:", "lo1:"},
		"routes4": {"blackhole 203.0.113.96/27", "203.0.113.64/27 dev wg0", "default via 192.0.2.177 dev e-vpn table "},
		"routes6": {"unreachable 2001:db8:dead::/48", "2001:db8:121::/48 dev wg0", "default via 2001:db8:ff::1 dev e-wan"},
		"rules4":  {"from 192.0.2.144/28 lookup "},
		"rules6":  {"from 2001:db8:1b::/64 lookup "},
		"nft":     {"tcp dport { 22, 2222 }", `"vlan50" : jump`, `"wg1" : jump`, "masquerade", "dnat ip to 192.0.2.66:443", "maxseg size set rt mtu"},
		"wg":      {"wg0 ", " 51820 ", keys.SitePub + " 203.0.113.200:51820 ", keys.LaptopPub},
		"sysctls": {"e-wan.log_martians = 1", "tcp_timeout_established = 172800"},
	} {
		for _, w := range wants {
			if !strings.Contains(ka[what], w) {
				t.Errorf("the kernel's %s has no %q:\n%s", what, w, tail(ka[what], 40))
			}
		}
	}
	zones := regexp.MustCompile(`"[^"]+" : jump \S+`).FindAllString(ka["nft"], -1)
	seen := map[string]bool{}
	for _, z := range zones {
		seen[z] = true
	}
	if len(seen) < len(refZones)+1 {
		t.Errorf("nft dispatches %d interfaces, and the topology has %d zones on %d: %v", len(seen), len(refZones), len(refZones)+1, zones)
	}
	if out, _ := a.flint("/import\n" + export + ".\n/diff\n"); strings.TrimSpace(out) != "" {
		t.Errorf("re-importing on the same box is a change:\n%s", out)
	}
	a.stop()

	// A fresh box, on fresh ports. The export's secrets are references to the first box's store,
	// so they're typed again, as A-141 has it: text never carries them.
	netnsWithPorts(t, "m6tb")
	b := &topoBox{t: t, bin: bin, root: filepath.Join(dir, "b"), ns: "m6tb"}
	b.start()
	defer b.stop()
	again := "/import\n" + export + ".\n" +
		"/interface/wireguard set wg0 private-key=" + keys.WG0 + "\n" +
		"/interface/wireguard set wg1 private-key=" + keys.WG1 + "\n" +
		"/system/user set alice password=" + alicePW + "\n" +
		"/system/user set bob password=" + bobPW + "\n" +
		"/commit confirm=5m acknowledge=" + refAcks + " message=restore\n/confirm\n"
	if out, err := b.flint(again); err != nil {
		t.Fatalf("importing onto a fresh box: %v\n%s\n%s", err, out, tail(b.log.String(), 30))
	}
	exportB, err := b.flint("/export\n")
	must(t, err)
	if body(exportB) != body(export) {
		t.Errorf("the fresh box's export differs:\n--- first\n%s\n--- fresh\n%s", body(export), body(exportB))
	}
	if out, _ := b.flint("/import\n" + exportB + ".\n/diff\n"); strings.TrimSpace(out) != "" {
		t.Errorf("re-importing on the fresh box is a change:\n%s", out)
	}
	// The operational state of both boxes' links settles on its own: wait, bounded, for it to be
	// the same; the configuration below is compared as read, with no wait.
	kb := kernelView(t, "m6tb")
	for end := time.Now().Add(10 * time.Second); ka["oper"] != kb["oper"] && time.Now().Before(end); {
		time.Sleep(250 * time.Millisecond)
		ka, kb = kernelView(t, "m6ta"), kernelView(t, "m6tb")
	}
	for _, what := range []string{"oper", "links", "addrs", "routes4", "routes6", "rules4", "rules6", "nft", "wg", "sysctls"} {
		if ka[what] != kb[what] {
			t.Errorf("the fresh box's kernel %s differs:\n--- first\n%s\n--- fresh\n%s", what, ka[what], kb[what])
		}
	}
	// The secrets typed again are the same secrets: the tunnels' public keys, from the kernel.
	pubOf := func(ns, dev string) string {
		out, _ := exec.Command("ip", "netns", "exec", ns, "wg", "show", dev, "public-key").Output()
		return strings.TrimSpace(string(out))
	}
	if pubOf("m6ta", "wg0") == "" || pubOf("m6ta", "wg0") != pubOf("m6tb", "wg0") {
		t.Errorf("wg0's public key: %q on the first box and %q on the fresh", pubOf("m6ta", "wg0"), pubOf("m6tb", "wg0"))
	}
	t.Logf("topology: %d lines through the CLI, %d zones, %d lines of export, the same export, kernel and nft on a fresh box",
		len(lines), len(refZones), len(strings.Split(body(export), "\n")))
}

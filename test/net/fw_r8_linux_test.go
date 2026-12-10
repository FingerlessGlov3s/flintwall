//go:build linux

package nettest

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon/fw"
)

// The firewall lab checks (A-4060 to A-4069).

// nftRefuser writes a stand-in for nft into dir: while flag exists, a load (-f) is refused, as a kernel
// that refuses the core's table, except the failsafe's own table (the only load that drops uid 988 by
// itself) and a destroy. Checks (-c) and reads go to the real nft. It returns the program and the flag.
func nftRefuser(t *testing.T, dir string) (prog, flag string) {
	t.Helper()
	real, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	prog, flag = filepath.Join(dir, "nft-refuser"), filepath.Join(dir, "nft-refuse")
	script := fmt.Sprintf(`#!/bin/sh
REAL=%q
FLAG=%q
case " $* " in
*" -c "*) exec "$REAL" "$@" ;;
*" -f "*)
	s=$(cat)
	if [ -e "$FLAG" ]; then
		case "$s" in
		*"skuid 988 drop"*|"destroy table"*) ;;
		*) echo "Error: this test's kernel refuses the table" >&2; exit 1 ;;
		esac
	fi
	printf '%%s\n' "$s" | "$REAL" "$@"
	exit $?
	;;
esac
exec "$REAL" "$@"
`, real, flag)
	if err := os.WriteFile(prog, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return prog, flag
}

// forceFailsafe puts a box into its failsafe state as a kernel that refuses the core's table does: the
// table goes, every load but the failsafe's is refused, and a commit's apply and its revert both fail.
func forceFailsafe(t *testing.T, b *Box, flag string, change func(*Tx)) {
	t.Helper()
	if err := os.WriteFile(flag, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	b.NS.Try("nft", "delete", "table", "inet", "flintwall")
	x := b.Begin()
	change(x)
	r := x.CommitRaw()
	t.Logf("the commit that the kernel refuses: %s", r.Status)
	eventually(t, 60*time.Second, "the failsafe alarm", func() bool {
		for _, k := range b.alarms() {
			if k == "failsafe" {
				return true
			}
		}
		return false
	})
	table, _ := b.NS.Try("nft", "list", "table", "inet", "flintwall")
	if !strings.Contains(table, "skuid 988 drop") || strings.Contains(table, "set ") {
		t.Fatalf("the failsafe's table isn't what is loaded:\n%s", table)
	}
}

// leaveFailsafe lets the kernel take the core's table again and commits, which leaves the state (A-20).
func leaveFailsafe(t *testing.T, b *Box, flag string, change func(*Tx)) {
	t.Helper()
	os.Remove(flag)
	x := b.Begin()
	change(x)
	x.Commit()
	eventually(t, 30*time.Second, "the failsafe alarm cleared", func() bool {
		for _, k := range b.alarms() {
			if k == "failsafe" {
				return false
			}
		}
		return true
	})
}

// TestHelperDialAs connects to an address as a uid and says what answered: the box's own new connection
// from a helper user, which the failsafe must drop (the control).
func TestHelperDialAs(t *testing.T) {
	spec := os.Getenv("FLINTWALL_DIALAS")
	if spec == "" {
		t.Skip("a helper, run by the failsafe tests")
	}
	uid, addr, _ := strings.Cut(spec, ",")
	n, _ := strconv.Atoi(uid)
	if n != 0 {
		if err := syscall.Setgid(n); err != nil {
			fmt.Println("SETUID-FAILED", err)
			return
		}
		if err := syscall.Setuid(n); err != nil {
			fmt.Println("SETUID-FAILED", err)
			return
		}
	}
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		fmt.Println("NOANSWER", err)
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	k, _ := c.Read(buf)
	fmt.Printf("ANSWER:%s\n", strings.TrimSpace(string(buf[:k])))
}

// dialAs runs TestHelperDialAs in a namespace: the word that answered, or "" for none.
func dialAs(t *testing.T, n *NS, uid int, addr string) string {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperDialAs$", "-test.v")
	cmd.Env = append(os.Environ(), fmt.Sprintf("FLINTWALL_DIALAS=%d,%s", uid, addr))
	out, err := cmd.CombinedOutput()
	s := string(out)
	switch {
	case strings.Contains(s, "SETUID-FAILED"):
		t.Fatalf("the helper couldn't become uid %d: %s", uid, s)
	case strings.Contains(s, "ANSWER:"):
		w := s[strings.Index(s, "ANSWER:")+7:]
		w, _, _ = strings.Cut(w, "\n")
		return w
	case strings.Contains(s, "NOANSWER"):
		return ""
	}
	t.Fatalf("the dial helper didn't run: %v\n%s", err, s)
	return ""
}

// T-FW-R8-1 (A-4060): a box managed over the web UI alone, with SSH off, in the
// failsafe state. The web service's HTTPS answers from its zone on both families (the web side's answers
// leave by the failsafe's output chain), and echo over IPv6 to the box answers on the web zone's interface.
// Controls: before the failsafe the same; in it, nothing answers from a zone that manages nothing, a new
// connection the web side's user (988) makes from the box is dropped while root's is answered, and the
// commit that leaves the state brings the core's table back. IPv4 echo is not in the failsafe at all.
func TestR8FailsafeKeepsTheWebUIWorking(t *testing.T) {
	b := newFWBox(t, "fw")
	os.Chmod(b.dir, 0o711)
	prog, err := os.ReadFile(filepath.Join(os.Getenv("FLINTWALL_BIN"), "flintwall-web"))
	if err != nil {
		t.Fatalf("this needs flintwall-web in FLINTWALL_BIN: %v", err)
	}
	progPath := filepath.Join(b.dir, "flintwall-web")
	os.WriteFile(progPath, prog, 0o755)
	nftProg, flag := nftRefuser(t, b.dir)
	b.Args = append(b.Args, "--web-sock", filepath.Join(b.dir, "web.sock"), "--web-dir", filepath.Join(b.dir, "web"), "--web-binary", progPath,
		"--web-user", "988:988", "--reconcile-interval", "2s", "--nft", nftProg)
	mgmt, lan := addHost(t, b, "mgmt0", 2), addHost(t, b, "lan0", 1)
	serveMany(t, mgmt.ns, "mgmt", []string{mgmt.addr4, mgmt.addr6}, []int{8080}, nil)
	b.Start()
	x := b.Begin()
	mgmt.addrRows(x)
	lan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "MGMT", "interfaces": []string{"mgmt0"}, "management": []string{"web"}})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Set("/system/service/ssh", "", obj{"disabled": true})
	x.Add("/system/user", obj{"name": "alice", "group": "full", "password": webPW, "allowed-address": []string{"10.0.0.0/8", "2001:db8::/32"}})
	x.Commit()
	eventually(t, 60*time.Second, "the web service is running", func() bool {
		return b.Status("/system/service/web", "")["state"] == "running"
	})
	for _, f := range fams {
		if c, _ := get(mgmt, webURL(mgmt.gw(f), 443, "/")); c != "200" {
			t.Fatalf("%v: control, before the failsafe: HTTPS from the web zone answered %s", f, c)
		}
	}
	forceFailsafe(t, b, flag, func(x *Tx) { x.Add("/firewall/zone", obj{"name": "DMZ", "interfaces": []string{"dmz0"}}) })
	table, _ := b.NS.Try("nft", "list", "table", "inet", "flintwall")
	t.Logf("the failsafe's table:\n%s", table)
	for _, f := range fams {
		if c, _ := get(mgmt, webURL(mgmt.gw(f), 443, "/")); c != "200" {
			t.Errorf("%v: in the failsafe state, HTTPS from the web zone answered %s, want 200", f, c)
		}
		if c, _ := get(lan, webURL(lan.gw(f), 443, "/")); c != "000" {
			t.Errorf("%v: control: in the failsafe state, HTTPS from a zone that manages nothing answered %s", f, c)
		}
		if w := dialAs(t, b.NS, 988, joinPort(mgmt.addr(f), 8080)); w != "" {
			t.Errorf("%v: a new connection from uid 988 left the failsafe and %q answered", f, w)
		}
		if w := dialAs(t, b.NS, 0, joinPort(mgmt.addr(f), 8080)); w != "mgmt" {
			t.Errorf("%v: control: root's new connection from the box was answered by %q", f, w)
		}
	}
	// The web zone's interface is a management interface in the failsafe, with SSH off.
	if !mgmt.ns.pingFrom(mgmt.addr6, mgmt.gw6) {
		t.Errorf("IPv6 echo to the box on the web zone's interface is not answered in the failsafe state")
	}
	if lan.ns.pingFrom(lan.addr6, lan.gw6) {
		t.Errorf("control: IPv6 echo on an interface that manages nothing is answered in the failsafe state")
	}
	for _, want := range []string{`iifname "mgmt0" udp sport 67 udp dport 68 accept`, `nd-router-advert`} {
		if !strings.Contains(table, want) {
			t.Errorf("the failsafe has no %q for the web zone:\n%s", want, table)
		}
	}
	leaveFailsafe(t, b, flag, func(x *Tx) { x.Add("/firewall/zone", obj{"name": "DMZ2", "interfaces": []string{"dmz1"}}) })
	for _, f := range fams {
		if c, _ := get(mgmt, webURL(mgmt.gw(f), 443, "/")); c != "200" {
			t.Errorf("%v: after the failsafe state, HTTPS from the web zone answered %s", f, c)
		}
	}
}

// bootTable is the image's boot table (image/overlay/etc/flintwall/bootstrap.nft.in) for the management
// port b0, the lines this test needs.
const bootTable = `table inet flintwall_bootstrap {
	chain input {
		type filter hook input priority filter; policy drop;
		iif "lo" accept
		ct state established,related accept
		ct state invalid drop
		iifname "b0" tcp dport 22 accept
		iifname "b0" icmpv6 type { echo-request, destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
		iifname "b0" icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
}
`

// T-FW-R8-2 (A-3949, A-4062): a failsafe entered before anything compiled (a boot whose
// restore failed ahead of the firewall's compile) keeps the boot table's way in: SSH on the management
// port answers on both families, and the boot table stays. Controls: a port the boot table doesn't
// open is not answered, before and after; with no boot table the failsafe loads and says only the
// console reaches the box, and nothing answers.
func TestR8AFailsafeWithNoWayKnownKeepsTheBootTablesWay(t *testing.T) {
	requireLab(t)
	if os.Getenv("FLINTWALL_R8BOOT_INNER") == "" {
		box, cli := newNS(t, "r8box"), newNS(t, "r8cli")
		veth(t, box, "b0", cli, "c0")
		box.IP("addr", "add", "192.0.2.1/24", "dev", "b0")
		box.IP("-6", "addr", "add", "2001:db8:1::1/64", "dev", "b0", "nodad")
		cli.IP("addr", "add", "192.0.2.10/24", "dev", "c0")
		cli.IP("-6", "addr", "add", "2001:db8:1::10/64", "dev", "c0", "nodad")
		serveMany(t, box, "box", []string{"192.0.2.1", "2001:db8:1::1"}, []int{22, 2222}, nil)
		self, _ := os.Executable()
		cmd := exec.Command("ip", "netns", "exec", box.Name, self, "-test.run=^TestR8AFailsafeWithNoWayKnownKeepsTheBootTablesWay$", "-test.v")
		cmd.Env = append(os.Environ(), "FLINTWALL_R8BOOT_INNER="+cli.Name)
		out, err := cmd.CombinedOutput()
		t.Logf("%s", out)
		if err != nil || !strings.Contains(string(out), "--- PASS") {
			t.Fatal("the inner run failed", err)
		}
		return
	}
	cli := &NS{t: t, Name: os.Getenv("FLINTWALL_R8BOOT_INNER")}
	defer exec.Command("nft", "delete", "table", "inet", "flintwall").Run()
	defer exec.Command("nft", "delete", "table", "inet", fw.BootstrapTable).Run()
	file := filepath.Join(t.TempDir(), "boot.nft")
	os.WriteFile(file, []byte(bootTable), 0o644)
	if out, err := exec.Command("nft", "-f", file).CombinedOutput(); err != nil {
		t.Fatalf("loading the boot table: %v %s", err, out)
	}
	probe := func(stage string, port, want string) {
		t.Helper()
		for _, c := range []struct{ src, dst string }{{"192.0.2.10", "192.0.2.1:" + port}, {"2001:db8:1::10", "[2001:db8:1::1]:" + port}} {
			if got := ask(t, cli, "tcp", c.dst, c.src, 0); got != want {
				t.Errorf("%s: %s answered %q, want %q", stage, c.dst, got, want)
			}
		}
	}
	probe("the boot table alone (control)", "22", "box")
	probe("the boot table alone (control)", "2222", "")
	f, err := fw.New(fw.Options{Root: t.TempDir(), Nft: "nft", Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Failsafe(context.Background()); err != nil {
		t.Fatalf("the failsafe with no way known: %v", err)
	}
	table, _ := exec.Command("nft", "list", "ruleset").CombinedOutput()
	t.Logf("the ruleset in the failsafe state:\n%s", table)
	if !strings.Contains(string(table), fw.BootstrapTable) {
		t.Error("the boot table was destroyed")
	}
	if !strings.Contains(string(table), "skuid 988 drop") {
		t.Error("the failsafe's table isn't loaded")
	}
	probe("the failsafe with the boot table's way", "22", "box")
	probe("the failsafe with the boot table's way", "2222", "")
	// No boot table: the failsafe loads, says so, and nothing answers.
	exec.Command("nft", "delete", "table", "inet", fw.BootstrapTable).Run()
	g, _ := fw.New(fw.Options{Root: t.TempDir(), Nft: "nft", Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err := g.Failsafe(context.Background()); err == nil || !strings.Contains(err.Error(), "only the console") {
		t.Errorf("with no way known at all the failsafe said %v", err)
	}
	probe("the failsafe with no way known", "22", "")
}

// T-FW-R8-3 (A-3948, A-4061): the HA pair's active box (A) put into the failsafe state with
// keepalived running faults every instance: the virtual addresses move to B on both families, with and
// without use-vmac, and the LAN host still reaches the server through them. Controls: before, A is active
// and holds them; after the commit that leaves the state, A's hold is gone and one box is active.
func TestR8HAFailsafeFaultsEveryInstance(t *testing.T) {
	for _, vmac := range []bool{false, true} {
		t.Run(fmt.Sprintf("use-vmac=%v", vmac), func(t *testing.T) {
			var flag string
			haPairHook = func(i int, b *Box) {
				if i == 0 {
					var prog string
					prog, flag = nftRefuser(t, b.dir)
					b.Args = append(b.Args, "--nft", prog)
				}
			}
			defer func() { haPairHook = nil }()
			p := newHAPair(t, obj{"conntrack-sync": false})
			if vmac {
				x := p.a.Begin()
				for _, i := range vmacInsts {
					x.Set("/system/ha/vrrp", i.name, obj{"use-vmac": true})
				}
				applied(t, x.commitAcked())
				for _, b := range []*Box{p.a, p.b} {
					eventually(t, 60*time.Second, b.NS.Name+" has the macvlans", func() bool {
						for _, i := range vmacInsts {
							if !b.NS.Has(i.macvlan()) {
								return false
							}
						}
						return true
					})
				}
				p.waitRoles(t, "active", "standby")
			}
			vip := map[string]string{"192.0.2.1": "lan0", "2001:db8:1::1": "lan0"}
			holds := func(b *Box) bool {
				for a, dev := range vip {
					if vmac {
						ok := false
						for _, i := range vmacInsts {
							if i.iface == dev && hasVIP(b, i.macvlan(), a) {
								ok = true
							}
						}
						if !ok {
							return false
						}
					} else if !hasVIP(b, dev, a) {
						return false
					}
				}
				return true
			}
			holdsNone := func(b *Box) bool {
				for a, dev := range vip {
					if hasVIP(b, dev, a) {
						return false
					}
					for _, i := range vmacInsts {
						if vmac && i.iface == dev && b.NS.Has(i.macvlan()) && hasVIP(b, i.macvlan(), a) {
							return false
						}
					}
				}
				return true
			}
			if !holds(p.a) {
				t.Fatalf("control: A, active, doesn't hold the virtual addresses")
			}
			forceFailsafe(t, p.a, flag, func(x *Tx) { x.Add("/firewall/zone", obj{"name": "DMZ", "interfaces": []string{"dmz0"}}) })
			eventually(t, 30*time.Second, "B active and holding the virtual addresses, A holding none", func() bool {
				return p.role(p.b) == "active" && holds(p.b) && holdsNone(p.a)
			})
			st := p.a.Status("/system/ha/status", "")
			if !strings.Contains(fmt.Sprint(st["failover-held"]), "failsafe") {
				t.Errorf("A's failover-held doesn't say the failsafe holds it: %v", st["failover-held"])
			}
			for _, h := range []*NS{p.host} {
				h.Try("ip", "-4", "neigh", "flush", "dev", "e0")
				h.Try("ip", "-6", "neigh", "flush", "dev", "e0")
			}
			for _, f := range fams {
				dst := f.pick("198.51.100.10", "2001:db8:2::10")
				src := f.pick("192.0.2.10", "2001:db8:1::10")
				eventually(t, 15*time.Second, f.name+" from the LAN host to the server through B", func() bool { return p.host.pingFrom(src, dst) })
			}
			leaveFailsafe(t, p.a, flag, func(x *Tx) { x.Add("/firewall/zone", obj{"name": "DMZ2", "interfaces": []string{"dmz1"}}) })
			eventually(t, 30*time.Second, "A's hold is gone and one box is active", func() bool {
				held := fmt.Sprint(p.a.Status("/system/ha/status", "")["failover-held"])
				ra, rb := p.role(p.a), p.role(p.b)
				return !strings.Contains(held, "failsafe") && (ra == "active") != (rb == "active")
			})
		})
	}
}

// T-FW-R8-4 (A-3948, A-4061): a box whose BGP sessions it opened to a peer, both families,
// put into the failsafe state: BIRD stops, the sessions close and the peer no longer has them up.
// Controls: before, both sessions are established at the peer; after the commit that leaves the state,
// BIRD runs again and they come back.
func TestR8FailsafeShutsTheBGPSessions(t *testing.T) {
	requireBIRD(t)
	b := newFWBox(t, "fw")
	isp := newNS(t, "ispa")
	veth(t, b.NS, "wan0", isp, "isp0")
	isp.Run("sysctl", "-w", "net.ipv6.conf.isp0.keep_addr_on_down=1")
	isp.IP("addr", "add", "203.0.113.1/30", "dev", "isp0")
	isp.IP("-6", "addr", "add", "2001:db8:a::1/64", "dev", "isp0", "nodad")
	fr := startFRR(t, isp, map[string]string{"bgpd": ispBGP(64500, "203.0.113.1", "203.0.113.2", "2001:db8:a::2")})
	prog, flag := nftRefuser(t, b.dir)
	b.Args = append(b.Args, "--nft", prog)
	b.Start()
	x := b.Begin()
	x.Add("/ip/address", obj{"address": "203.0.113.2/30", "interface": "wan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:a::2/64", "interface": "wan0", "no-dad": true})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	inst := x.Add("/routing/bgp/instance", obj{"name": "edge", "as": 64512})
	x.Add("/routing/filter", obj{"chain": "in", "action": "accept"})
	for _, pr := range []struct{ name, addr string }{{"a4", "203.0.113.1"}, {"a6", "2001:db8:a::1"}} {
		x.Add("/routing/bgp/peer", obj{"name": pr.name, "instance": inst, "remote-address": pr.addr, "remote-as": 64500,
			"in-filter": "in", "source-interface": "wan0", "hold-time": 9, "keepalive-time": 3})
	}
	x.Commit()
	atPeer := func(addr string) bool {
		out := fr.vtysh("show bgp neighbor " + addr + " json")
		return strings.Contains(out, `"bgpState":"Established"`)
	}
	eventually(t, 60*time.Second, "both sessions established at the peer", func() bool { return atPeer("203.0.113.2") && atPeer("2001:db8:a::2") })
	forceFailsafe(t, b, flag, func(x *Tx) { x.Add("/firewall/zone", obj{"name": "DMZ", "interfaces": []string{"dmz0"}}) })
	eventually(t, 30*time.Second, "the peer no longer has either session up", func() bool { return !atPeer("203.0.113.2") && !atPeer("2001:db8:a::2") })
	// The box's own BIRD, by its command line naming the box's directory: the VM may run others.
	boxBird := func() string {
		ps, _ := filepath.Glob("/proc/[0-9]*/cmdline")
		for _, p := range ps {
			data, _ := os.ReadFile(p)
			args := strings.Split(string(data), string(rune(0)))
			if filepath.Base(args[0]) == "bird" && strings.Contains(string(data), b.dir) {
				return p
			}
		}
		return ""
	}
	eventually(t, 10*time.Second, "the box's BIRD stopped in the failsafe state", func() bool { return boxBird() == "" })
	leaveFailsafe(t, b, flag, func(x *Tx) { x.Add("/firewall/zone", obj{"name": "DMZ2", "interfaces": []string{"dmz1"}}) })
	eventually(t, 90*time.Second, "both sessions back at the peer", func() bool { return atPeer("203.0.113.2") && atPeer("2001:db8:a::2") })
}

// T-FW-R8-5 (A-4069): a purge of connections while the table changes under it. conntrack
// makes and ends connections (both families) as fast as it can beside a kill of the matching ones;
// what this reads is whether the kill said some may be left (the kernel marked a walk interrupted), and
// how many matching entries are left after it. Recorded, not asserted beyond the control: the kill of a
// still table ends every match and says nothing is left.
func TestR8APurgeWhileTheTableChanges(t *testing.T) {
	b := newFWBox(t, "fw")
	lan := addHost(t, b, "lan0", 1)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Commit()
	insert := func(n, base int) {
		for i := 0; i < n; i++ {
			src, dst := fmt.Sprintf("198.18.%d.%d", (base+i)/250%250, (base+i)%250+1), "198.19.0.1"
			if i%2 == 1 {
				src, dst = fmt.Sprintf("2001:db8:77::%x", base+i), "2001:db8:78::1"
			}
			b.NS.Try("conntrack", "-I", "-s", src, "-d", dst, "-p", "udp", "--sport", "4000", "--dport", "9", "-t", "120")
		}
	}
	count := func() int {
		out, _ := b.NS.Try("sh", "-c", "conntrack -L -f ipv4 -p udp --dport 9 2>/dev/null | wc -l; conntrack -L -f ipv6 -p udp --dport 9 2>/dev/null | wc -l")
		n := 0
		for _, l := range strings.Fields(out) {
			k, _ := strconv.Atoi(l)
			n += k
		}
		return n
	}
	// Control: a still table.
	insert(2000, 0)
	before := count()
	out := b.Action("/rest/firewall/connection/action/kill", obj{"dst-port": 9, "confirm": true})
	if before < 1900 {
		t.Fatalf("control: the table holds %d of the 2000 entries made", before)
	}
	t.Logf("kill on a still table of %d: %v", before, out)
	if left := count(); left != 0 {
		t.Errorf("control: a kill on a still table left %d matching entries", left)
	}
	// The table changing under the kill: a churn of inserts (and their ends, by the short timeout).
	insert(4000, 10000)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		i := 20000
		for {
			select {
			case <-stop:
				return
			default:
			}
			insert(50, i)
			i += 50
		}
	}()
	time.Sleep(500 * time.Millisecond)
	code, data := b.do("POST", "/rest/firewall/connection/action/kill", "", obj{"dst-port": 9, "confirm": true})
	close(stop)
	<-done
	t.Logf("kill while the table changes: HTTP %d: %s", code, data)
	t.Logf("matching entries left right after (made since included): %d; interrupted mark said: %v", count(), strings.Contains(string(data), "may be left"))
}

// T-FW-R8-6, an owed check from the firewall section: a port list with one item inside
// another (80 inside 1-100; 80 inside 80-90) commits, and the kernel lets what the list says through and
// nothing else, both families. Controls: a port just past the list is denied.
func TestR8APortListWithAnItemInsideAnother(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	serveAll(t, wan, []int{50, 80, 85, 91, 101}, nil)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"80", "1-100"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"80", "80-90"}, "action": "drop"})
	x.Commit()
	for _, f := range fams {
		for _, p := range []int{50, 80, 85} {
			wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), p), "wan0", fmt.Sprintf("%v port %d, in 80,1-100", f, p))
		}
		wantNoAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), 101), fmt.Sprintf("%v port 101, past the list (control)", f))
	}
}

// vmHWM is a process's peak resident memory, in KiB.
func vmHWM(t *testing.T, pid int) int {
	t.Helper()
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(l, "VmHWM:"); ok {
			n, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(v), " kB"))
			return n
		}
	}
	return 0
}

// T-FW-R8-7 (A-4063): a feed that answers 64 MiB of "a " with no newline, to a url-refresh alias:
// the core reads it as one bad line, the alias keeps no data and the feed's alarm rises, and the core's
// peak memory grows by less than 256 MiB (the body is up to 64 MiB once read; splitting it whole cost 768
// MiB). Control: the same feed with an honest body loads its addresses, both families. The feed is
// fetched over IPv4; what is measured is the parse, which no address family reaches.
func TestR8AFeedWithNoNewlineIsOneBadLine(t *testing.T) {
	l := newAliasLab(t)
	feed := startFeed(t, l.wan.ns, joinPort(l.wan.addr4, 8000))
	feed.set(t, l.lan.addr4+" # the control\n"+l.lan.addr6+"\n")
	x := l.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "feed", "type": "url-refresh", "url": feed.url, "allow-http": true, "refresh-interval": "5m"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "src-alias": "feed", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "action": "drop"})
	x.apply()
	eventually(t, 15*time.Second, "control: the honest feed's addresses loaded, both families", func() bool {
		return strings.Contains(nftSet(t, l.b.NS, "l_feed_v4"), l.lan.addr4) && strings.Contains(nftSet(t, l.b.NS, "l_feed_v6"), l.lan.addr6)
	})
	core := l.b.cmd.Process.Pid
	before := vmHWM(t, core)
	feed.set(t, strings.Repeat("a ", 32<<20))
	l.b.Action("/rest/firewall/alias-list/feed/action/refresh", obj{})
	eventually(t, 60*time.Second, "the one-line feed refused, with its alarm", func() bool {
		for _, k := range l.b.alarms() {
			if strings.HasPrefix(k, "alias-feed") {
				return true
			}
		}
		return false
	})
	after := vmHWM(t, core)
	t.Logf("the core's peak memory: %d MiB before the 64 MiB one-line body, %d MiB after", before>>10, after>>10)
	if grew := (after - before) >> 10; grew >= 256 {
		t.Errorf("the core's peak memory grew by %d MiB reading a 64 MiB body with no newline", grew)
	}
	// The last good data stays: the honest addresses are still in the set.
	if !strings.Contains(nftSet(t, l.b.NS, "l_feed_v4"), l.lan.addr4) {
		t.Errorf("the refused body took the last good data with it")
	}
}

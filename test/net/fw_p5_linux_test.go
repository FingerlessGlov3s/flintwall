//go:build linux

package nettest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// the kernel's side, on both
// families. Each denial has a control that is let through.

// asUID runs a shell command in the box's namespace as a numeric user, with no groups.
func asUID(b *Box, uid int, cmd string) string {
	out, _ := b.NS.Try("setpriv", fmt.Sprintf("--reuid=%d", uid), fmt.Sprintf("--regid=%d", uid), "--clear-groups", "sh", "-c", cmd)
	return out
}

// A-3043: the connection log's, capture's and web side's users reach nothing from the box,
// and the counter on their chain moves; root's own connection, and the bandwidth test's and an
// ordinary uid's, are the controls and are let through. The web side's replies to a connection that
// came in still go out.
func TestHelperUsersReachNothing(t *testing.T) {
	l := newMatchLab(t)
	serveAll(t, l.wan, []int{7000}, nil)
	serveAll(t, l.lan, []int{7001}, nil)
	x := l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"8443"}, "name": "in"})
	x.commitAcked()
	for _, f := range fams {
		target := f.pick(l.wan.addr4, l.wan.addr6)
		dial := fmt.Sprintf("socat -T2 - TCP:%s:7000,connect-timeout=2 </dev/null", joinSocat(target))
		for _, c := range []struct {
			uid     int
			name    string
			allowed bool
		}{
			{0, "root, the control", true}, {1234, "an ordinary user, the control", true}, {987, "the bandwidth test, the control", true},
			{992, "connlog", false}, {989, "capture", false}, {988, "web", false}, {950, "login", false},
		} {
			out := asUID(l.b, c.uid, dial)
			if got := strings.Contains(out, "wan0"); got != c.allowed {
				t.Errorf("%s: %s dialled out: reached %v, want %v (%q)", f.name, c.name, got, c.allowed, out)
			}
		}
		for _, h := range []string{"connlog", "capture", "web", "login"} {
			if nftCounter(t, l.b.NS, "helper_"+h+".deny") == 0 {
				t.Errorf("%s: helper_%s.deny counted nothing", f.name, h)
			}
		}
	}
	// The login helper only talks over local Unix sockets (A-3055): with its chain in, it still
	// connects to one, which is the control for the denied TCP above.
	sock := filepath.Join(os.TempDir(), fmt.Sprintf("p5-login-%d.sock", os.Getpid()))
	t.Cleanup(func() { os.Remove(sock) })
	lis := exec.Command("ip", "netns", "exec", l.b.NS.Name, "socat", "UNIX-LISTEN:"+sock+",fork,mode=666", "SYSTEM:echo pong")
	if err := lis.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lis.Process.Kill(); lis.Wait() })
	time.Sleep(500 * time.Millisecond)
	if out := asUID(l.b, 950, "socat -T2 - UNIX-CONNECT:"+sock+" </dev/null"); !strings.Contains(out, "pong") {
		t.Errorf("the login user's connection to a Unix socket: %q", out)
	}
	// The web side answers a connection that came in: its reply goes out.
	srv := exec.Command("ip", "netns", "exec", l.b.NS.Name, "setpriv", "--reuid=988", "--regid=988", "--clear-groups",
		"socat", "TCP6-LISTEN:8443,reuseaddr,fork", "SYSTEM:echo pong")
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })
	time.Sleep(500 * time.Millisecond)
	for _, f := range fams {
		out, _ := l.lan.ns.Try("sh", "-c", fmt.Sprintf("socat -T3 - TCP:%s:8443,connect-timeout=3 </dev/null", joinSocat(f.pick(l.lan.gw4, l.lan.gw6))))
		if !strings.Contains(out, "pong") {
			t.Errorf("%s: the web user's reply to a connection that came in: %q", f.name, out)
		}
	}
}

func joinSocat(a string) string {
	if strings.Contains(a, ":") {
		return "[" + a + "]"
	}
	return a
}

// A changed dst-limit takes effect for a key already in the set, and a changed key commits.
// A key at 1 a minute lets one packet through; the rule then commits at 1000 a second and the same
// key, still busy, gets them all; the control is the 30 before, of which one arrived.
func TestAChangedDstLimitHoldsTheBusyKey(t *testing.T) {
	l := newMatchLab(t)
	for _, f := range fams {
		var pkts []rawPkt
		src := f.pick(l.lan.addr4, l.lan.addr6)
		for i := 0; i < 30; i++ {
			p := newPkt(src, f.pick(l.wan.addr4, l.wan.addr6))
			p.dport, p.sport = 6000, uint16(42000+i) // a flow each: a reply would make one established
			pkts = append(pkts, p)
		}
		id := l.withRule(t, obj{"protocol": []string{"udp"}, "dst-port": []string{"6000"}, "dst-limit": "1/minute:1,src-address,5m"})
		if n := l.arrives(t, f, pkts...); n < 1 || n > 2 {
			t.Fatalf("%s: 30 packets at 1 a minute: %d arrived, want 1 or 2\n%s", f.name, n, chainText(t, l.b.NS, "pair_LAN.WAN"))
		}
		x := l.b.Begin()
		x.Set("/firewall/rule", id, obj{"dst-limit": "1000/second:1000,src-address,5m"})
		x.commitAcked()
		if n := l.arrives(t, f, pkts...); n < 28 {
			t.Errorf("%s: after the limit was raised to 1000 a second the busy key still got %d of 30", f.name, n)
		}
		// A changed key commits (it failed to apply before: the set kept its type).
		y := l.b.Begin()
		y.Set("/firewall/rule", id, obj{"dst-limit": "1000/second:1000,dst-address-and-port,5m"})
		if r := y.commitAcked(); r.Status != "applied" {
			t.Errorf("%s: a changed key: %s", f.name, r)
		}
		l.dropRule(id)
	}
}

// A rule's connection-limit counts an IPv6 host by its /64, so two addresses of one /64 that
// each open three connections hold two between them, where two IPv4 addresses (each its own count)
// hold two each. The control on each family is the first address alone, which holds the count.
func TestRuleConnectionLimitCountsTheSixtyFour(t *testing.T) {
	l := newMatchLab(t)
	stop := serveStream(t, l.wan.ns, ":6100")
	defer stop()
	x := l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"6100"}, "connection-limit": "2", "action": "drop", "name": "cap"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "ok"})
	x.commitAcked()
	for _, f := range fams {
		l.lan.ns.IP(f.flag, "addr", "add", f.pick("10.1.0.9/24", "2001:db8:1001::9/64"), "dev", "e0", f.pick("noprefixroute", "nodad"))
	}
	other := func(f family) string { return f.pick("10.1.0.9", "2001:db8:1001::9") }
	held := func(f family, src string) int {
		return len(ctEntries(l.b.NS, f, "src="+src+" dst="+l.wan.addr(f)+" sport="))
	}
	for _, f := range fams {
		var stops []func()
		open := func(src string, n int) {
			for i := 0; i < n; i++ {
				stops = append(stops, connectAndWait(t, l.lan.ns, src, joinPort(l.wan.addr(f), 6100)))
				time.Sleep(150 * time.Millisecond)
			}
			time.Sleep(time.Second)
		}
		l.b.NS.Try("conntrack", "-F")
		open(l.lan.addr(f), 3)
		if a := held(f, l.lan.addr(f)); a != 2 {
			t.Errorf("%s: one address opened three and holds %d, want 2 (the control)", f.name, a)
		}
		open(other(f), 3)
		a, b := held(f, l.lan.addr(f)), held(f, other(f))
		want := 2
		if f.name == "ipv6" {
			want = 0
		}
		// another IPv4 address has its own count; an IPv6 one in the /64 shares it
		if a != 2 || b != want {
			t.Errorf("%s: two addresses of one prefix hold %d and %d, want 2 and %d", f.name, a, b, want)
		}
		for _, s := range stops {
			s()
		}
	}
}

// A trace's table left behind by a core that stopped during a trace is removed by the next
// pass. The control: a table of another name is left alone.
func TestAStrayTraceTableIsRemoved(t *testing.T) {
	l := newMatchLab(t)
	l.b.NS.Run("nft", "add table inet flintwall_trace")
	l.b.NS.Run("nft", "add table inet flintwall_other")
	t.Cleanup(func() { l.b.NS.Try("nft", "delete table inet flintwall_other") })
	x := l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "any"})
	x.commitAcked()
	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, err := l.b.NS.Try("nft", "list", "table", "inet", "flintwall_trace"); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the stray trace table is still there")
		}
		time.Sleep(500 * time.Millisecond)
	}
	if _, err := l.b.NS.Try("nft", "list", "table", "inet", "flintwall_other"); err != nil {
		t.Errorf("another table was removed: %v", err)
	}
}

// A source prefix on a concatenated dst-limit key: nft takes the masked source inside the key, a set
// of the right type is made, and a masked key groups two addresses of one prefix (two packets
// between them) where an unmasked key counts each (two each). Both key forms, both families.
func TestDstLimitSourcePrefixGroupsInAConcatenatedKey(t *testing.T) {
	l := newMatchLab(t)
	other := func(f family) string { return f.pick("10.1.0.9", "2001:db8:1001::9") }
	for _, f := range fams {
		l.lan.ns.IP(f.flag, "addr", "add", other(f)+f.pick("/24", "/64"), "dev", "e0", f.pick("noprefixroute", "nodad"))
	}
	flood := func(f family, src string, n, base int) []rawPkt {
		var out []rawPkt
		for i := 0; i < n; i++ {
			p := newPkt(src, l.wan.addr(f))
			p.dport, p.sport = 6000, uint16(base+i)
			out = append(out, p)
		}
		return out
	}
	for _, key := range []string{"addresses-and-dst-port", "src-and-dst-address"} {
		for _, c := range []struct {
			masked bool
			want   int
		}{{true, 2}, {false, 4}} {
			for _, f := range fams {
				pfx := f.pick("32,128", "32,128")
				if c.masked {
					pfx = "24,64"
				}
				id := l.withRule(t, obj{"protocol": []string{"udp"}, "dst-port": []string{"6000"}, "dst-limit": "1/minute:2," + key + ",1m," + pfx})
				sets, _ := l.b.NS.Try("nft", "list", "sets", "table", "inet", "flintwall")
				if !strings.Contains(sets, "dl_"+id+"_") {
					t.Fatalf("%s %s: no dst-limit set for the row:\n%s", key, f.name, sets)
				}
				l.b.NS.Try("conntrack", "-F") // an answered flow is established and bypasses the rule
				got := l.arrives(t, f, flood(f, l.lan.addr(f), 6, 43000)...) + l.arrives(t, f, flood(f, other(f), 6, 44000)...)
				if got != c.want {
					t.Errorf("%s %s masked=%v: %d arrived from two addresses of one prefix, want %d", key, f.name, c.masked, got, c.want)
				}
				l.dropRule(id)
			}
		}
	}
}

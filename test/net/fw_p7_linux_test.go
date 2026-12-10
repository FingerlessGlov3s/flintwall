//go:build linux

package nettest

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// the kernel's side, on both families.

// A track=no rule with a rate or a gate decides tracking once. Packets that fail the gate stay
// tracked and meet the row below (an accept of everything here), and the ones that pass it are untracked
// and accepted by the pair on that state: so every packet arrives and the pair's untracked drop counts
// none. Before the fix a packet that passed at raw and failed the pair's second look was dropped by the
// untracked row, a quarter of the packets for random=50. The control is that the gate ran at raw: about
// half of the flows are tracked and half are not (conntrack entries), and the same rule with no gate
// passes everything too.
func TestATrackRuleAsksItsGateOnce(t *testing.T) {
	l := newMatchLab(t)
	for _, c := range []struct {
		name string
		gate obj
		lo   int // the flows tracked, of 200: those that failed the gate
		hi   int
	}{
		{"random 50", obj{"random": 50}, 50, 150},
		{"no gate (control)", obj{}, 0, 0},
	} {
		x := l.b.Begin()
		row := obj{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"7000"}, "track": "no", "name": "gated"}
		for k, v := range c.gate {
			row[k] = v
		}
		gateID := x.Add("/firewall/rule", row)
		okID := x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "ok"})
		x.commitAcked()
		for _, f := range fams {
			l.b.NS.Try("conntrack", "-F")
			before := nftCounter(t, l.b.NS, "p_LAN.WAN.untracked")
			var pkts []rawPkt
			for i := 0; i < 200; i++ {
				src := f.pick("10.1.0.5", "2001:db8:1001::5")
				p := newPkt(src, f.pick(l.wan.addr4, l.wan.addr6))
				p.dport, p.sport = 7000, uint16(41000+i)
				pkts = append(pkts, p)
			}
			got := l.arrives(t, f, pkts...)
			dropped := nftCounter(t, l.b.NS, "p_LAN.WAN.untracked") - before
			tracked := len(ctEntries(l.b.NS, f, "dport=7000"))
			t.Logf("%s %s: %d of 200 arrived, the untracked drop took %d, %d flows tracked", c.name, f.name, got, dropped, tracked)
			if got != 200 || dropped != 0 {
				t.Errorf("%s %s: %d of 200 arrived and the untracked drop took %d; every packet is accepted by one row or the other\n%s", c.name, f.name, got, dropped, chainText(t, l.b.NS, "pair_LAN.WAN"))
			}
			if tracked < c.lo || tracked > c.hi {
				t.Errorf("%s %s: %d flows were tracked, want %d to %d: the gate did not run where tracking is decided", c.name, f.name, tracked, c.lo, c.hi)
			}
		}
		l.dropRule(gateID)
		l.dropRule(okID)
	}
}

// A row with both a connection limit and a rate set. One host opens eight connections against a
// count of 5 and holds 5, not 2 or 3: a connection is counted once, though the rate set's full-set line
// repeats the count statement. Both families, on the image's kernel. The log lines say what was held and
// what the count set held, for the results note. The control is the count alone, which holds 5.
func TestABothLimitsCountAConnectionOnce(t *testing.T) {
	l := newMatchLab(t)
	stop := serveStream(t, l.wan.ns, ":6200")
	defer stop()
	for _, c := range []struct {
		name  string
		limit obj
	}{
		{"a count alone (control)", obj{"connection-limit": "5"}},
		{"a generous rate and a count", obj{"dst-limit": "1000/second:1000,src-address,1m", "connection-limit": "5"}},
	} {
		cap := obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"6200"}, "action": "drop", "name": "cap"}
		for k, v := range c.limit {
			cap[k] = v
		}
		x := l.b.Begin()
		capID := x.Add("/firewall/rule", cap)
		okID := x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "ok"})
		x.commitAcked()
		for _, f := range fams {
			l.b.NS.Try("conntrack", "-F")
			var stops []func()
			for i := 0; i < 8; i++ {
				stops = append(stops, connectAndWait(t, l.lan.ns, l.lan.addr(f), joinPort(l.wan.addr(f), 6200)))
				time.Sleep(150 * time.Millisecond)
			}
			time.Sleep(time.Second)
			held := len(ctEntries(l.b.NS, f, "src="+l.lan.addr(f)+" dst="+l.wan.addr(f)+" sport="))
			sets, _ := l.b.NS.Try("nft", "list", "sets", "inet", "flintwall")
			t.Logf("%s %s: eight attempts against a count of 5 hold %d\n%s", c.name, f.name, held, sets)
			if held != 5 {
				t.Errorf("%s %s: a host opening eight connections against a count of 5 holds %d, want 5", c.name, f.name, held)
			}
			for _, s := range stops {
				s()
			}
		}
		l.dropRule(capID)
		l.dropRule(okID)
	}
}

// An NPTv6 row's proxy entries are read back from the kernel. The entries are listed before and
// after the out-interface goes down and up (by ip, and by the far end's cable), and a new connection is
// made after each: the entry is there again, and the connection works. The listings are logged for the
// results note (what the kernel does with the entries when the device goes down).
func TestANPTv6ProxyEntriesSurviveTheOutInterfaceFlapping(t *testing.T) {
	l := newNPTLab(t, "fd00:db8:1::100", "fd00:db8:1::101")
	onLink := "2001:db8:1002::/64"
	x := l.b.Begin()
	x.Add("/ipv6/settings/interface", obj{"interface": "wan0", "proxy-ndp": true})
	x.Add("/firewall/nat", obj{"action": "nptv6", "family": "ipv6", "inside-prefix": nptInside, "outside-prefix": onLink, "out-interface": "wan0", "name": "npt", "proxy-ndp": true, "proxy-ndp-hold": "unlimited"})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	mapped := func(i string) string { return "2001:db8:1002::" + strings.TrimPrefix(i, "fd00:db8:1::") }
	proxies := func() string { return l.b.NS.IP("-6", "neigh", "show", "proxy") }
	connect := func(src string) bool {
		return ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr6, 443), src, 0) == "wan0"
	}
	for _, src := range []string{"fd00:db8:1::100", "fd00:db8:1::101"} {
		src := src
		eventually(t, 15*time.Second, "a connection out from "+src, func() bool { return connect(src) })
	}
	t.Logf("before: %s", strings.ReplaceAll(proxies(), "\n", "; "))
	for _, src := range []string{"fd00:db8:1::100", "fd00:db8:1::101"} {
		if !strings.Contains(proxies(), mapped(src)+" dev wan0") {
			t.Fatalf("no proxy entry for %s before anything is done to the interface: %s", mapped(src), proxies())
		}
	}
	for _, how := range []struct {
		name     string
		down, up func()
	}{
		{"by ip", func() { l.b.NS.Run("ip", "link", "set", "wan0", "down") }, func() { l.b.NS.Run("ip", "link", "set", "wan0", "up") }},
		{"by cable", func() { l.wan.ns.Run("ip", "link", "set", "e0", "down") }, func() { l.wan.ns.Run("ip", "link", "set", "e0", "up") }},
	} {
		how.down()
		time.Sleep(2 * time.Second)
		t.Logf("%s, down: %s", how.name, strings.ReplaceAll(proxies(), "\n", "; "))
		how.up()
		time.Sleep(3 * time.Second)
		t.Logf("%s, up again: %s", how.name, strings.ReplaceAll(proxies(), "\n", "; "))
		// The proxy's next tick (30 s) or a new connection puts back what the kernel dropped.
		for _, src := range []string{"fd00:db8:1::100", "fd00:db8:1::101"} {
			src := src
			eventually(t, 45*time.Second, fmt.Sprintf("%s: the proxy entry for %s is there", how.name, mapped(src)), func() bool {
				return strings.Contains(proxies(), mapped(src)+" dev wan0")
			})
			// After the interface itself went down (ip) a new connection works. After a pulled cable the
			// far end's own routes are what its link down took, so only the entries are read.
			if how.name == "by ip" {
				eventually(t, 15*time.Second, "a new connection works from "+src, func() bool { return connect(src) })
			}
		}
	}
}

// An address list with one item inside another commits, as nft refuses overlapping items and the
// list is merged first, and it denies the host both items name. Both families. The control is the host
// before the rule and after it is removed, which connects.
func TestAnOverlappingAddressListCommitsAndDenies(t *testing.T) {
	l := newMatchLab(t)
	stop := serveStream(t, l.wan.ns, ":6200")
	defer stop()
	for _, f := range fams {
		host := l.lan.addr(f)
		ap, err := netip.ParseAddr(host)
		if err != nil {
			t.Fatal(err)
		}
		pfx := netip.PrefixFrom(ap, f.pick2(24, 64)).Masked().String()
		x0 := l.b.Begin()
		okID := x0.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "ok"})
		x0.commitAcked()
		if !dialOnce(l, f, 6200) {
			t.Fatalf("%s: control: the host doesn't connect before the rule", f.name)
		}
		x := l.b.Begin()
		id := x.AddBefore("/firewall/rule", okID, obj{"from": "LAN", "to": "WAN", "src-address": []string{pfx, host}, "protocol": []string{"tcp"}, "action": "drop", "name": "deny-overlap"})
		if r := x.commitAcked(); r.Status != "applied" {
			t.Fatalf("%s: a list with %s and %s inside it was not applied: %s", f.name, pfx, host, r)
		}
		if dialOnce(l, f, 6200) {
			t.Errorf("%s: the host in both items connected through the drop\n%s", f.name, chainText(t, l.b.NS, "pair_LAN.WAN"))
		}
		l.dropRule(id)
		if !dialOnce(l, f, 6200) {
			t.Errorf("%s: control: the host doesn't connect after the rule is gone", f.name)
		}
		l.dropRule(okID)
	}
}

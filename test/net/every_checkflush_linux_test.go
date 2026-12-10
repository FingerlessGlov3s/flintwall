//go:build linux

package nettest

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestEveryCheckFlushOnWithdraw reads /routing/check flush-on-withdraw (the route's own is read by
// TestMultiWANFlushOnWithdraw, which this is the same test as with the word on the check instead): a route that
// says nothing takes its check's. With the check saying no, the connection masqueraded to WAN1's address survives
// the check withdrawing WAN1's default (the control); with it saying yes it ends, and the connection NATed to the
// block is left. Both families.
func TestEveryCheckFlushOnWithdraw(t *testing.T) {
	l := newMWLab(t, mwOpts{block: true})
	block := func(f family) string { return f.pick("192.0.2.10", "2001:db8:192::10") }
	lan2 := func(f family) string { return f.pick("10.1.0.3", "2001:db8:1001::3") }
	wan1 := func(f family) string { return f.pick(mwWAN1v4, mwWAN1v6) }
	ids, checks := map[string]string{}, map[string]string{}
	for _, f := range both {
		// The check says no for the control (the route says nothing, so the check's word is the one that counts).
		checks[f.name] = l.x.Add("/routing/check", obj{"name": "up1-" + f.name, "target": mwFar(f), "gateway": f.pick(mwISP1v4, mwISP1v6), "source-interface": "wan1",
			"interval": "1s", "timeout": "500ms", "fail-threshold": 2, "recover-threshold": 2, "flush-on-withdraw": false})
		ids[f.name] = l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP1v4, mwISP1v6)}, "check": checks[f.name]})
		l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP2v4, mwISP2v6)}, "distance": 3})
		// The block's address on WAN1 itself, so the flush has to leave it out as a kept prefix's.
		a := obj{"address": block(f) + f.pick("/32", "/128"), "interface": "wan1"}
		if f.v == 6 {
			a["no-dad"] = true
		}
		l.x.Add(f.pick("/ip/address", "/ipv6/address"), a)
		// The LAN host's second address leaves with the block's address, ahead of the masquerade.
		l.x.AddBefore("/firewall/nat", l.nat[f.name], obj{"family": f.name, "action": "source-nat", "out-zone": []string{"INTERNET"},
			"src-address": []string{lan2(f)}, "to-addresses": block(f), "name": "block-" + f.name})
	}
	l.x.Add("/ip/settings/interface", obj{"interface": "wan1", "routed-prefix": []string{"192.0.2.0/24"}})
	l.x.Add("/ipv6/settings/interface", obj{"interface": "wan1", "routed-prefix": []string{"2001:db8:192::/64"}})
	l.x.Commit()
	// From the LAN host's first address: an IPv6 connection with no source takes its second, NATed to the block.
	waitWAN1 := func(what string) {
		for _, f := range both {
			f := f
			got := ""
			if !poll(40*time.Second, func() bool { got = l.via(f, mwFar(f), l.lan.addr(f)); return got == "wan1" }) {
				l.dump(t)
				t.Fatalf("%s, %s: the LAN's connections go by %s, wanted WAN1", what, f.name, got)
			}
		}
	}
	waitWAN1("all up")
	// A connection's conntrack entry, by its source, its port and what NAT made of its source.
	has := func(f family, port, src, nat string) bool {
		for _, e := range ctEntries(l.b.NS, f, "dport="+port+" ") {
			if strings.Contains(e, "src="+src+" ") && strings.Contains(e, " dst="+nat+" ") {
				return true
			}
		}
		return false
	}
	start := func(p int) {
		port := strconv.Itoa(p)
		for _, f := range both {
			serveStream(t, l.core, joinPort(mwFar(f), p))
			connectAndWait(t, l.lan.ns, l.lan.addr(f), joinPort(mwFar(f), p))
			connectAndWait(t, l.lan.ns, lan2(f), joinPort(mwFar(f), p))
		}
		for _, f := range both {
			f := f
			eventually(t, 10*time.Second, f.name+" port "+port+": a connection masqueraded to WAN1's address and one NATed to the block's", func() bool {
				return has(f, port, l.lan.addr(f), wan1(f)) && has(f, port, lan2(f), block(f))
			})
		}
	}
	cut := func(what string) (restore func()) {
		restore = mwCut(t, l.isp1, "up1")
		for _, f := range both {
			f := f
			eventually(t, 45*time.Second, what+", "+f.name+": WAN1's default withdrawn by its check", func() bool {
				return l.b.Status(f.route(), ids[f.name])["inactive-reason"] == "check-failed"
			})
		}
		time.Sleep(2 * time.Second)
		return restore
	}

	// The control: no flush-on-withdraw.
	start(6001)
	restore := cut("the control")
	for _, f := range both {
		if !has(f, "6001", l.lan.addr(f), wan1(f)) {
			t.Errorf("the control, %s: the connection masqueraded to WAN1's address went with no flush-on-withdraw, so the flush can't be told from something else", f.name)
		}
		if !has(f, "6001", lan2(f), block(f)) {
			t.Errorf("the control, %s: the connection NATed to the block's address went", f.name)
		}
		if st := l.b.Status(f.route(), ids[f.name]); num(st["flushed-connections"]) != 0 || st["last-flush"] != "" {
			t.Errorf("the control, %s: route status %v %v", f.name, st["flushed-connections"], st["last-flush"])
		}
	}
	restore()
	waitWAN1("WAN1 back")

	// flush-on-withdraw on both defaults.
	x := l.b.Begin()
	for _, f := range both {
		x.Set("/routing/check", checks[f.name], obj{"flush-on-withdraw": true})
	}
	x.Commit()
	start(6002)
	restore = cut("flush-on-withdraw")
	for _, f := range both {
		f := f
		eventually(t, 10*time.Second, f.name+": the connection masqueraded to WAN1's address ended", func() bool {
			return !has(f, "6002", l.lan.addr(f), wan1(f))
		})
		if !has(f, "6002", lan2(f), block(f)) {
			t.Errorf("%s: the connection NATed to the block's address %s was flushed: %v", f.name, block(f), ctEntries(l.b.NS, f, "dport=6002 "))
		}
		if !has(f, "6001", lan2(f), block(f)) {
			t.Errorf("%s: the control's connection NATed to the block's address was flushed", f.name)
		}
		st := l.b.Status(f.route(), ids[f.name])
		last := fmt.Sprint(st["last-flush"])
		t.Logf("%s: flushed-connections %v, last-flush %s", f.name, st["flushed-connections"], last)
		if num(st["flushed-connections"]) < 1 || !strings.Contains(last, " for "+wan1(f)) || strings.Contains(last, block(f)) {
			t.Errorf("%s: route status flushed-connections %v, last-flush %q: wanted at least one, for %s and not %s", f.name, st["flushed-connections"], last, wan1(f), block(f))
		}
	}
	restore()
	waitWAN1("WAN1 back, after the flush")
}

func init() {
	coveredBy(map[string]string{"/routing/check flush-on-withdraw": "TestEveryCheckFlushOnWithdraw: a route that says nothing takes its check's word: with the check saying no the conntrack entry masqueraded to WAN1's address survives WAN1's default being withdrawn, with yes it ends and the one NATed to the block is left, on IPv4 and IPv6"})
}

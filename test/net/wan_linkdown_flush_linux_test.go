//go:build linux

package nettest

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// T-WANCHECK-3. A WAN's link going down ends the connections that would leave by another WAN with the dead
// one's address, on both families. WAN1 has a check on its default; one LAN address is source-NATed to WAN1's
// own address (a fixed translation, which keeps its mapping when its way out changes) and the other is
// masqueraded (which the kernel drops itself). The link goes down two ways, each with its connections held
// from before: the ISP's end down (WAN1 loses its carrier, the box's port stays administratively up) and the
// box's port taken down by an administrator. After it, neither held connection may still be mapped to WAN1's
// address, and the LAN's new connections leave by WAN2 with WAN2's. The controls: before the link goes down,
// both connections are in the table mapped to WAN1's address (so the entries are looked for in the right
// place); and with flush-on-withdraw=no on the defaults, the carrier case leaves the fixed one (so the flush,
// not something else, is what ended it).
func TestWANLinkDownFlush(t *testing.T) {
	l := newMWLab(t, mwOpts{})
	l.x.Add("/ip/settings/interface", obj{"interface": "wan1"})
	l.x.Add("/ipv6/settings/interface", obj{"interface": "wan1"})
	lan2 := func(f family) string { return f.pick("10.1.0.3", "2001:db8:1001::3") }
	wan1 := func(f family) string { return f.pick(mwWAN1v4, mwWAN1v6) }
	ids, checks := map[string]string{}, map[string]string{}
	for _, f := range both {
		// A check bound to WAN1, as a WAN's is: its probes can't leave by WAN2 when WAN1's link is down.
		checks[f.name] = l.x.Add("/routing/check", obj{"name": "up1-" + f.name, "target": mwFar(f), "gateway": f.pick(mwISP1v4, mwISP1v6), "source-interface": "wan1",
			"interval": "1s", "timeout": "500ms", "fail-threshold": 2, "recover-threshold": 2})
		ids[f.name] = l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP1v4, mwISP1v6)}, "check": checks[f.name]})
		l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP2v4, mwISP2v6)}, "distance": 3})
		// lan2 is translated to WAN1's own address when it leaves by WAN1: a fixed mapping.
		l.x.AddBefore("/firewall/nat", l.nat[f.name], obj{"family": f.name, "action": "source-nat", "out-interface": "wan1",
			"src-address": []string{lan2(f)}, "to-addresses": wan1(f), "name": "fixed-" + f.name})
	}
	l.x.Commit()
	l.waitVia(t, 40*time.Second, "wan1", "all up")
	has := func(f family, port, src string) bool {
		for _, e := range ctEntries(l.b.NS, f, "dport="+port+" ") {
			if strings.Contains(e, "src="+src+" ") && strings.Contains(e, " dst="+wan1(f)+" ") {
				return true
			}
		}
		return false
	}
	next := 6100
	start := func(what string) (port string) {
		next++
		port = strconv.Itoa(next)
		for _, f := range both {
			serveStream(t, l.core, joinPort(mwFar(f), next))
			connectAndWait(t, l.lan.ns, l.lan.addr(f), joinPort(mwFar(f), next))
			connectAndWait(t, l.lan.ns, lan2(f), joinPort(mwFar(f), next))
		}
		for _, f := range both {
			f := f
			eventually(t, 10*time.Second, what+", "+f.name+": the masqueraded and the fixed connection are both mapped to WAN1's address", func() bool {
				return has(f, port, l.lan.addr(f)) && has(f, port, lan2(f))
			})
		}
		return port
	}
	for _, mode := range []string{"carrier", "port"} {
		down := func() {
			if mode == "carrier" {
				l.isp1.IP("link", "set", "up1", "down")
			} else {
				l.b.NS.IP("link", "set", "wan1", "down")
			}
		}
		up := func() {
			if mode == "carrier" {
				l.isp1.IP("link", "set", "up1", "up")
			} else {
				l.b.NS.IP("link", "set", "wan1", "up")
			}
		}
		port := start(mode)
		down()
		t.Cleanup(up)
		l.waitVia(t, 60*time.Second, "wan2", mode+": link down")
		downAt := time.Now()
		for _, f := range both {
			f := f
			masq, fixed := has(f, port, l.lan.addr(f)), has(f, port, lan2(f))
			t.Logf("%s, %s, link down: masqueraded to WAN1's address still mapped %v, fixed %v; route status %v", mode, f.name, masq, fixed, l.b.Status(f.route(), ids[f.name]))
			t.Logf("%s, %s: the box's routes: %s", mode, f.name, l.b.NS.routeDump())
			// The check fails after two lost probes a second apart, and the flush follows its withdrawal.
			eventually(t, 30*time.Second, mode+", "+f.name+": the fixed connection mapped to WAN1's address ended by the link going down", func() bool { return !has(f, port, lan2(f)) })
			eventually(t, 10*time.Second, mode+", "+f.name+": the masqueraded connection mapped to WAN1's address ended by the link going down", func() bool { return !has(f, port, l.lan.addr(f)) })
			t.Logf("%s, %s: both ended %s after the link went down; route status %v", mode, f.name, time.Since(downAt).Round(time.Second), l.b.Status(f.route(), ids[f.name]))
		}
		up()
		l.waitVia(t, 60*time.Second, "wan1", mode+": link back")
	}

	// The control: with no flush on the defaults, the carrier case leaves the fixed connection mapped to WAN1.
	x := l.b.Begin()
	for _, f := range both {
		x.Set(f.route(), ids[f.name], obj{"flush-on-withdraw": false})
	}
	x.Commit()
	port := start("the control")
	l.isp1.IP("link", "set", "up1", "down")
	t.Cleanup(func() { l.isp1.Try("ip", "link", "set", "up1", "up") })
	l.waitVia(t, 60*time.Second, "wan2", "the control: link down")
	time.Sleep(3 * time.Second)
	for _, f := range both {
		if !has(f, port, lan2(f)) {
			t.Errorf("the control, %s: the fixed connection went with no flush-on-withdraw, so what ended it above can't be told from something else", f.name)
		}
	}
}

//go:build linux

package nettest

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// the findings that need a real BIRD on a cable. The kernel-metric
// lead is TestBGPKernelMetricChange.

// TestP7PlaceholderGuardIsByPrefix: two peers of one table, each announcing a network with
// network-require-route=no, so both prefixes sit in the table's one shared network static. Peer b has an out chain
// whose default is accept. The guard must keep the other peer's placeholder prefix from b's chain: each neighbour
// receives its own peer's network and not the other's, IPv4 and IPv6. The positive controls are the own prefixes,
// read first. Then b goes to default-originate=always beside c's network: b sends the default and not c's network,
// and c not the default, on a box with no default route. (A network of the default prefix, is refused.)
func TestP7PlaceholderGuardIsByPrefix(t *testing.T) {
	l := newNbLab(t)
	const far4b, far6b = "203.0.113.5", "2001:db8:a::5"
	l.isp.IP("addr", "add", far4b+"/29", "dev", "isp0")
	l.isp.IP("-6", "addr", "add", far6b+"/64", "dev", "isp0", "nodad")
	l.nbConf(`protocol bgp b4 { local ` + bfdFar4 + ` as 64500; neighbor ` + bfdBox4 + ` external; ipv4 { import all; export none; }; }
protocol bgp b6 { local ` + bfdFar6 + ` as 64500; neighbor ` + bfdBox6 + ` external; ipv6 { import all; export none; }; }
protocol bgp c4 { local ` + far4b + ` as 64500; neighbor ` + bfdBox4b + ` external; ipv4 { import all; export none; }; }
protocol bgp c6 { local ` + far6b + ` as 64500; neighbor ` + bfdBox6b + ` external; ipv6 { import all; export none; }; }`)
	const bNet4, bNet6, cNet4, cNet6 = "198.18.60.0/24", "2001:db8:600::/48", "198.18.61.0/24", "2001:db8:610::/48"
	x := l.b.Begin()
	x.Add("/routing/filter", obj{"chain": "wide", "action": "continue", "default-action": "accept"})
	x.Add("/routing/bgp/peer", obj{"name": "c4", "template": l.tmpl, "remote-address": far4b, "remote-as": 64500, "local-address": bfdBox4b, "network": []string{cNet4}})
	x.Add("/routing/bgp/peer", obj{"name": "c6", "template": l.tmpl, "remote-address": far6b, "remote-as": 64500, "local-address": bfdBox6b, "network": []string{cNet6}})
	x.Set("/routing/bgp/peer", l.peers["ipv4"], obj{"network": []string{bNet4}, "out-filter": "wide"})
	x.Set("/routing/bgp/peer", l.peers["ipv6"], obj{"network": []string{bNet6}, "out-filter": "wide"})
	if r := x.Commit(); r.Status != "applied" {
		t.Fatalf("the peers were not applied: %s", r)
	}
	nb := func(cmd string) string { return bfdBirdc(l.isp, filepath.Join(l.dir, "nb.ctl"), cmd) }
	if out, _ := l.b.NS.Try("ip", "route", "show", "default"); strings.TrimSpace(out) != "" {
		t.Fatalf("control: the box has a default route: %s", out)
	}
	if out, _ := l.b.NS.Try("ip", "-6", "route", "show", "default"); strings.TrimSpace(out) != "" {
		t.Fatalf("control: the box has an IPv6 default route: %s", out)
	}
	if !poll(90*time.Second, func() bool { return strings.Count(nb("show protocols"), "Established") >= 4 }) {
		t.Fatalf("the sessions are not up:\n%s", nb("show protocols"))
	}
	got := func(proto, prefix string) bool { return strings.Contains(nb("show route protocol "+proto), prefix) }
	cases := []struct{ proto, own, other string }{{"b4", bNet4, cNet4}, {"b6", bNet6, cNet6}, {"c4", cNet4, bNet4}, {"c6", cNet6, bNet6}}
	for _, c := range cases {
		if !poll(60*time.Second, func() bool { return got(c.proto, c.own) }) {
			t.Errorf("control: the neighbour of peer %s received no %s, its own network:\n%s", c.proto, c.own, nb("show route protocol "+c.proto))
		}
	}
	// The deny, read after every own prefix has arrived and a little longer.
	time.Sleep(10 * time.Second)
	for _, c := range cases {
		if got(c.proto, c.other) {
			t.Errorf("the neighbour of peer %s received %s, the other peer's placeholder:\n%s\nbox: %s", c.proto, c.other, nb("show route protocol "+c.proto), l.birdc("show route "+c.other+" all"))
		}
	}

	// The same with b on always and no network of its own, its wide chain kept: b's neighbour receives the
	// default (from the always static) and still not c's network (from the network static).
	x = l.b.Begin()
	x.Set("/routing/bgp/peer", l.peers["ipv4"], obj{"network": nil, "default-originate": "always"})
	x.Set("/routing/bgp/peer", l.peers["ipv6"], obj{"network": nil, "default-originate": "always"})
	if r := x.Commit(); r.Status != "applied" {
		t.Fatalf("the always case was not applied: %s", r)
	}
	for _, c := range []struct{ proto, def string }{{"b4", "0.0.0.0/0"}, {"b6", "::/0"}} {
		if !poll(60*time.Second, func() bool { return got(c.proto, c.def) }) {
			t.Errorf("control: the neighbour of the always peer %s received no %s:\n%s", c.proto, c.def, nb("show route protocol "+c.proto))
		}
	}
	time.Sleep(10 * time.Second)
	for _, c := range []struct{ proto, other string }{{"b4", cNet4}, {"b6", cNet6}} {
		if got(c.proto, c.other) {
			t.Errorf("the always peer %s sent %s, the other peer's network:\n%s", c.proto, c.other, nb("show route protocol "+c.proto))
		}
	}
	for _, c := range []struct{ proto, def string }{{"c4", "0.0.0.0/0"}, {"c6", "::/0"}} {
		if got(c.proto, c.def) {
			t.Errorf("the network peer %s sent %s, the always peer's default:\n%s", c.proto, c.def, nb("show route protocol "+c.proto))
		}
	}
}

// TestP7ConfederationMemberRoutesAreImported: the box is sub-AS 65001 of confederation 64512, and router X,
// in sub-AS 65002 (a private number, the usual choice), is a member peer. With the guard at its defaults (on, private-AS
// auto) every route X sent was rejected before: its path holds the private sub-AS in a confederation segment. X's
// prefix must now be in BIRD's table and the kernel, IPv4 and IPv6. Then a static ROA for X's prefix: naming the
// confederation's AS (64512) it is valid and stays; naming another AS it is invalid and is rejected with rov=yes (the
// deny, after the positive control). The outside router A's prefix is imported throughout (a control that import works).
func TestP7ConfederationMemberRoutesAreImported(t *testing.T) {
	l := newConfedLab(t)
	x := l.b.Begin()
	x.Set("/routing/bgp/instance", l.inst, obj{"confederation": 64512})
	// X's template as a box would have it: the guard at its defaults.
	x.Set("/routing/bgp/template", l.tmpl["X"], obj{"guard": nil, "guard-special-purpose": nil, "confederation-member": true})
	if r := x.Commit(); r.Status != "applied" {
		t.Fatalf("the confederation was not applied: %s", r)
	}
	if !poll(150*time.Second, func() bool { return l.is("A", "up") && l.is("X", "up") }) {
		t.Fatalf("the sessions are not up: A %s/%s, X %s/%s", l.state("A", ipv4), l.state("A", ipv6), l.state("X", ipv4), l.state("X", ipv6))
	}
	e := &bgpEnv{t: t, b: l.b}
	inKernel := func(f family, prefix string) bool {
		out, _ := l.b.NS.Try("ip", f.flag, "route", "show", "proto", "bird", prefix)
		return strings.Contains(out, prefix)
	}
	for _, f := range both {
		if !poll(60*time.Second, func() bool { return inKernel(f, f.rp(20)) }) {
			t.Errorf("control: %s: the outside router's %s is not imported:\n%s", f.name, f.rp(20), e.birdc("show route all"))
		}
		if !poll(60*time.Second, func() bool { return inKernel(f, f.rp(22)) }) {
			t.Errorf("%s: the member's %s is not imported:\n%s", f.name, f.rp(22), e.birdc("show route "+f.rp(22)+" all filtered"))
		}
	}
	// ROV on the member: a path of confederation segments alone is checked against the confederation's AS.
	roa := func(as int) []string {
		y := l.b.Begin()
		ids := []string{
			y.Add("/routing/rpki/roa", obj{"prefix": rp4(22), "max-length": 24, "as": as}),
			y.Add("/routing/rpki/roa", obj{"prefix": rp6(22), "max-length": 48, "as": as}),
		}
		y.Set("/routing/bgp/template", l.tmpl["X"], obj{"rov": "yes"})
		if r := y.Commit(); r.Status != "applied" {
			t.Fatalf("the ROAs were not applied: %s", r)
		}
		return ids
	}
	ids := roa(64512)
	time.Sleep(10 * time.Second)
	for _, f := range both {
		if !inKernel(f, f.rp(22)) {
			t.Errorf("%s: with a ROA for the confederation's AS the member's %s was rejected:\n%s", f.name, f.rp(22), e.birdc("show route "+f.rp(22)+" all filtered"))
		}
	}
	y := l.b.Begin()
	for _, id := range ids {
		y.Del("/routing/rpki/roa", id)
	}
	y.Commit()
	roa(64999)
	for _, f := range both {
		if !poll(60*time.Second, func() bool { return !inKernel(f, f.rp(22)) }) {
			t.Errorf("%s: with a ROA for another AS the member's %s is still imported, so the check is not on:\n%s", f.name, f.rp(22), e.birdc("show route "+f.rp(22)+" all"))
		}
		if !inKernel(f, f.rp(20)) {
			t.Errorf("control: %s: the outside router's %s went with the ROA change", f.name, f.rp(20))
		}
	}
}

// TestP7ReloadFailedRestartsThePeer: the box's peers keep no import table (import-table=no) and the
// neighbour, a BIRD with route refresh off, offers none, so BIRD cannot reload their import and answers the core's
// reload of the filters with "<name>: reload failed". A changed in chain that rejects everything must still reach
// the routes the peers already sent: the neighbour's prefixes leave BIRD's table and the kernel, IPv4 and IPv6. The
// positive control is the same prefixes there before the change, with the session showing no route refresh from the
// neighbour (so the case is the one under test).
func TestP7ReloadFailedRestartsThePeer(t *testing.T) {
	l := newNbLab(t)
	const n4, n6 = "198.18.70.0/24", "2001:db8:700::/48"
	l.nbConf(`protocol static s4 { ipv4; route ` + n4 + ` blackhole; }
protocol static s6 { ipv6; route ` + n6 + ` blackhole; }
protocol bgp b4 { local ` + bfdFar4 + ` as 64500; neighbor ` + bfdBox4 + ` external; enable route refresh off; ipv4 { import none; export where source = RTS_STATIC; }; }
protocol bgp b6 { local ` + bfdFar6 + ` as 64500; neighbor ` + bfdBox6 + ` external; enable route refresh off; ipv6 { import none; export where source = RTS_STATIC; }; }`)
	x := l.b.Begin()
	x.Add("/routing/filter", obj{"chain": "none", "action": "reject"})
	x.Set("/routing/bgp/template", l.tmpl, obj{"import-table": false})
	if r := x.Commit(); r.Status != "applied" {
		t.Fatalf("import-table was not applied: %s", r)
	}
	e := l.env()
	prefix := map[string]string{"ipv4": n4, "ipv6": n6}
	inKernel := func(f family) bool {
		out, _ := l.b.NS.Try("ip", f.flag, "route", "show", "proto", "bird", prefix[f.name])
		return strings.Contains(out, prefix[f.name])
	}
	for _, f := range both {
		if !poll(120*time.Second, func() bool { return inKernel(f) }) {
			t.Fatalf("control: %s: %s is not in the kernel before the change:\n%s", f.name, prefix[f.name], l.birdc("show protocols all"))
		}
		blk := e.block(f)
		nc := strings.Join(blk, "\n")
		if i := strings.Index(nc, "Neighbor capabilities"); i < 0 || strings.Contains(nc[i:], "Route refresh") {
			t.Fatalf("control: %s: the neighbour offers route refresh, so the reload would work without the fix:\n%s", f.name, nc)
		}
	}
	x = l.b.Begin()
	for _, id := range l.peers {
		x.Set("/routing/bgp/peer", id, obj{"in-filter": "none"})
	}
	if r := x.Commit(); r.Status != "applied" {
		t.Fatalf("the in chain was not applied: %s", r)
	}
	for _, f := range both {
		if !poll(60*time.Second, func() bool { return !inKernel(f) }) {
			t.Errorf("%s: %s is still in the kernel after the in chain rejects everything:\n%s", f.name, prefix[f.name], l.birdc("show route "+prefix[f.name]+" all"))
		}
	}
}

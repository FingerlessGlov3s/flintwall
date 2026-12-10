package netdev

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// flush-on-withdraw ends only connections source-NATed to the failed interface's own addresses
// (A-753): never those NATed to an address in a BGP-announced block or a routed prefix, which fail
// over as they are, nor the box's own connections from that address, which aren't NATed. Both
// families. Link-local addresses are never what NAT makes.
func TestFlushOnlyWhatsNATedToTheInterface(t *testing.T) {
	keep := []netip.Prefix{p("192.0.2.0/24"), p("2001:db8:192::/64"), p("203.0.113.0/28")}
	addrs := []netip.Addr{a("198.51.100.17"), a("2001:db8:a1::1"), a("fe80::1"), a("192.0.2.1"), a("2001:db8:192::1"), a("203.0.113.5"), a("::ffff:198.51.100.17")}
	// Each family's route flushes for its own family: the other has a check of its own.
	if got, want := flushTargets(addrs, keep, 4), []netip.Addr{a("198.51.100.17")}; !slices.Equal(got, want) {
		t.Errorf("IPv4 targets %v, wanted %v", got, want)
	}
	if got, want := flushTargets(addrs, keep, 6), []netip.Addr{a("2001:db8:a1::1")}; !slices.Equal(got, want) {
		t.Errorf("IPv6 targets %v, wanted %v", got, want)
	}
	got := append(flushTargets(addrs, keep, 4), flushTargets(addrs, keep, 6)...)
	for _, c := range []struct {
		name   string
		srcNAT bool
		reply  string
		want   bool
	}{
		{"masqueraded to WAN1's IPv4 address", true, "198.51.100.17", true},
		{"masqueraded to WAN1's IPv6 address", true, "2001:db8:a1::1", true},
		{"NATed to the announced block, IPv4", true, "192.0.2.1", false},
		{"NATed to the announced block, IPv6", true, "2001:db8:192::1", false},
		{"NATed to another WAN's address", true, "198.51.100.33", false},
		{"the box's own connection from WAN1's address", false, "198.51.100.17", false},
		{"the box's own IPv6 connection", false, "2001:db8:a1::1", false},
	} {
		if got := natedTo(c.srcNAT, a(c.reply), got); got != c.want {
			t.Errorf("%s: flushed %v, wanted %v", c.name, got, c.want)
		}
	}
}

// A check that withdraws a route plans the flush for the interfaces the kernel's route went by,
// unless the route, or failing that its check, says flush-on-withdraw=no. It's on by default, as a
// flow source-NATed to a fixed address otherwise leaves by the next WAN with the dead one's address
// The controls: the same withdrawals with it off, on the route and on the check, and a
// route withdrawn for another reason, plan none.
func TestFlushOnWithdrawIsPlanned(t *testing.T) {
	const (
		rowFlag, rowCheck, rowNone, rowDown, chk = "01J0000000000000000000000A", "01J0000000000000000000000B", "01J0000000000000000000000C",
			"01J0000000000000000000000D", "01J0000000000000000000000E"
		rowOff, rowCheckOff, rowOverride, chkOff = "01J0000000000000000000000G", "01J0000000000000000000000H", "01J0000000000000000000000J", "01J0000000000000000000000K"
	)
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/routing/check", row(t, o["/routing/check"], chk, map[string]any{"name": "far", "target": "198.51.100.250", "flush-on-withdraw": true}))
		putRoute(t, b, o, rowFlag, map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"198.51.100.18"}, "check-gateway": "icmp", "flush-on-withdraw": true})
		putRoute(t, b, o, rowCheck, map[string]any{"dst-address": "::/0", "gateway": []any{"2001:db8:a1::2"}, "check": chk})
		putRoute(t, b, o, rowNone, map[string]any{"dst-address": "203.0.113.0/24", "gateway": []any{"198.51.100.18"}, "check-gateway": "icmp"})
		putRoute(t, b, o, rowDown, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"down"}, "flush-on-withdraw": true})
		b.Put("/routing/check", row(t, o["/routing/check"], chkOff, map[string]any{"name": "far-off", "target": "198.51.100.251", "flush-on-withdraw": false}))
		putRoute(t, b, o, rowOff, map[string]any{"dst-address": "198.51.100.64/26", "gateway": []any{"198.51.100.18"}, "check-gateway": "icmp", "flush-on-withdraw": false})
		putRoute(t, b, o, rowCheckOff, map[string]any{"dst-address": "2001:db8:b::/48", "gateway": []any{"2001:db8:a1::2"}, "check": chkOff})
		putRoute(t, b, o, rowOverride, map[string]any{"dst-address": "2001:db8:c::/48", "gateway": []any{"2001:db8:a1::2"}, "check": chkOff, "flush-on-withdraw": true})
		b.Put("/ip/settings/interface", row(t, o["/ip/settings/interface"], "01J0000000000000000000000F", map[string]any{"interface": "wan1", "routed-prefix": []any{"203.0.113.0/28"}}))
	})
	k := &Kernel{}
	k.init()
	k.checks = newCheckManager(nil)
	s := &Routes{k: k}
	rd, err := s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	d := rd.(*RoutesDesired)
	if !slices.Contains(d.NATKeep, p("203.0.113.0/28")) {
		t.Errorf("a routed prefix isn't kept: %v", d.NATKeep)
	}
	act := actualWith()
	act.World.Links["wan1"] = true
	act.World.Connected = append(act.World.Connected, Connected{Prefix: p("198.51.100.16/28"), Iface: "wan1"}, Connected{Prefix: p("2001:db8:a1::/64"), Iface: "wan1"})
	for i := range d.Routes {
		r := &d.Routes[i]
		kr := KernelRoute{Key: r.Key, Table: r.Table, Dst: r.Dst, Metric: r.Metric, Type: "unicast", Proto: protoStatic, Hops: []KernelHop{{Dev: "wan1", Weight: 1}}}
		act.Routes[r.Key], act.Owned[r.Key] = kr, true
		for _, h := range r.Hops {
			for _, c := range h.Checks {
				act.World.Checks[c] = "down"
			}
		}
	}
	got := map[string][]string{}
	fams := map[string]int{}
	all := map[string]bool{}
	withdrawn := map[string]bool{}
	for _, op := range s.Plan(d, act) {
		if op.Kind != "withdraw" {
			continue
		}
		x := op.Data.(routeAction)
		for _, r := range d.Routes {
			if r.Key == x.Key {
				withdrawn[r.Rows[0]] = true
				got[r.Rows[0]], fams[r.Rows[0]], all[r.Rows[0]] = x.Flush, x.FlushFamily, x.FlushAll
			}
		}
	}
	// A yes set by hand, on the route or its check, is A-753's flush of everything NATed, masquerade too.
	// The default is only what source-nat rules translated (A-1302).
	for id, want := range map[string]bool{rowFlag: true, rowCheck: true, rowNone: false, rowOverride: true} {
		if all[id] != want {
			t.Errorf("%s: flush everything NATed %v, want %v", id, all[id], want)
		}
	}
	if fams[rowFlag] != 4 || fams[rowCheck] != 6 {
		t.Errorf("flush families %v, wanted each route's own", fams)
	}
	for id, want := range map[string][]string{rowFlag: {"wan1"}, rowCheck: {"wan1"}, rowNone: {"wan1"}, rowDown: nil, rowOff: nil, rowCheckOff: nil, rowOverride: {"wan1"}} {
		if !withdrawn[id] {
			t.Errorf("%s isn't withdrawn", id)
		}
		if !slices.Equal(got[id], want) {
			t.Errorf("%s: flush %v, wanted %v", id, got[id], want)
		}
	}
}

// What the default flush is for: the addresses enabled source-nat rules translate to, a range or
// IPv6 too, and not a masquerade or a disabled rule's (A-1302).
func TestSNATToIsWhatSourceNATRulesTranslateTo(t *testing.T) {
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		n := o["/firewall/nat"]
		for i, f := range []map[string]any{
			{"action": "source-nat", "to-addresses": "198.51.100.17"},
			{"action": "source-nat", "family": "ipv6", "to-addresses": "2001:db8:a1::1"},
			{"action": "source-nat", "to-addresses": "192.0.2.10-192.0.2.12"},
			{"action": "masquerade"},
			{"action": "source-nat", "to-addresses": "203.0.113.1", "disabled": true},
		} {
			r := row(t, n, fmt.Sprintf("01J00000000000000000000N%02d", i), f)
			r.Pos = fmt.Sprintf("a%02d", i)
			b.Put(n.Path, r)
		}
	})
	a := netip.MustParseAddr
	got := snatTo(e)
	for _, c := range []struct {
		addr string
		want bool
	}{{"198.51.100.17", true}, {"2001:db8:a1::1", true}, {"192.0.2.11", true}, {"192.0.2.13", false}, {"203.0.113.1", false}, {"198.51.100.33", false}} {
		if in := slices.ContainsFunc(got, func(r addrRange) bool { return r.contains(a(c.addr)) }); in != c.want {
			t.Errorf("%s: %v, want %v (%v)", c.addr, in, c.want, got)
		}
	}
}

// T-WANCHECK-3 (A-5584). A WAN's link going away ends the flows that would leave by another WAN with the dead
// one's address, once for the loss, whichever way the link goes: the carrier is lost (the kernel keeps the route and
// marks every hop dead) or the interface is taken down (the kernel takes the route, and the plan finds the
// interface from the configured prefix the gateway is in). The controls: a usable route, a loss already
// flushed for, a route that says flush-on-withdraw=no, a route a check has withdrawn (that is the check's
// flush, planned as a withdrawal), and a route nobody installed plan no flush of this kind. Both families.
func TestLinkLossFlushIsPlannedOnce(t *testing.T) {
	const (
		v4, v6, off, chk = "01J0000000000000000000001A", "01J0000000000000000000001B", "01J0000000000000000000001C", "01J0000000000000000000001D"
	)
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/ip/address", row(t, o["/ip/address"], "01J0000000000000000000001E", map[string]any{"address": "198.51.100.17/28", "interface": "wan1"}))
		b.Put("/ipv6/address", row(t, o["/ipv6/address"], "01J0000000000000000000001F", map[string]any{"address": "2001:db8:a1::1/64", "interface": "wan1"}))
		b.Put("/ip/address", row(t, o["/ip/address"], "01J0000000000000000000001G", map[string]any{"address": "198.51.100.33/28", "interface": "wan2"}))
		putRoute(t, b, o, v4, map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"198.51.100.18"}})
		putRoute(t, b, o, v6, map[string]any{"dst-address": "::/0", "gateway": []any{"2001:db8:a1::2"}})
		putRoute(t, b, o, off, map[string]any{"dst-address": "203.0.113.0/24", "gateway": []any{"198.51.100.18"}, "flush-on-withdraw": false})
		b.Put("/routing/check", row(t, o["/routing/check"], "01J0000000000000000000001H", map[string]any{"name": "far", "target": "198.51.100.250"}))
		putRoute(t, b, o, chk, map[string]any{"dst-address": "192.0.2.0/24", "gateway": []any{"198.51.100.18"}, "check": "01J0000000000000000000001H"})
	})
	k := &Kernel{}
	k.init()
	k.checks = newCheckManager(nil)
	s := &Routes{k: k}
	rd, err := s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	d := rd.(*RoutesDesired)
	key := func(row string) string {
		for _, r := range d.Routes {
			if len(r.Rows) > 0 && r.Rows[0] == row {
				return r.Key
			}
		}
		t.Fatalf("no route for row %s", row)
		return ""
	}
	// The kernel with each route there, its hops marked as given, and wan1's link up or down.
	world := func(flags int, wan1Up, there bool, flushed ...string) *RoutesActual {
		act := actualWith()
		act.World.Links["wan1"], act.World.Links["wan2"] = wan1Up, true
		act.World.Connected = []Connected{{Prefix: p("198.51.100.32/28"), Iface: "wan2"}}
		if wan1Up && flags == 0 {
			act.World.Connected = append(act.World.Connected, Connected{Prefix: p("198.51.100.16/28"), Iface: "wan1"}, Connected{Prefix: p("2001:db8:a1::/64"), Iface: "wan1"})
		}
		act.LinkFlushed = map[string]bool{}
		for _, f := range flushed {
			act.LinkFlushed[f] = true
		}
		for i := range d.Routes {
			r := &d.Routes[i]
			act.Owned[r.Key] = true
			if there {
				act.Routes[r.Key] = KernelRoute{Key: r.Key, Table: r.Table, Dst: r.Dst, Metric: r.Metric, Type: "unicast", Proto: protoStatic, Hops: []KernelHop{{Dev: "wan1", Weight: 1, Flags: flags}}}
			}
		}
		act.World.Checks["01J0000000000000000000001H"] = "down"
		return act
	}
	flushes := func(act *RoutesActual) map[string]routeAction {
		out := map[string]routeAction{}
		for _, op := range s.Plan(d, act) {
			if op.Kind == "flush" {
				out[op.Object] = op.Data.(routeAction)
			}
		}
		return out
	}
	both := func(label string, got map[string]routeAction, want ...string) {
		t.Helper()
		if len(got) != len(want) {
			t.Errorf("%s: flushes for %d routes (%v), wanted %d", label, len(got), got, len(want))
			return
		}
		for _, w := range want {
			x, ok := got[key(w)]
			if !ok {
				t.Errorf("%s: no flush for %s", label, w)
				continue
			}
			if !slices.Equal(x.Flush, []string{"wan1"}) {
				t.Errorf("%s: %s flushes %v, wanted wan1", label, w, x.Flush)
			}
		}
		if x := got[key(v4)]; len(want) > 0 && x.FlushFamily != 0 && x.FlushFamily != 4 {
			t.Errorf("%s: the IPv4 default flushes family %d", label, x.FlushFamily)
		}
		if x := got[key(v6)]; len(want) > 0 && x.FlushFamily != 0 && x.FlushFamily != 6 {
			t.Errorf("%s: the IPv6 default flushes family %d", label, x.FlushFamily)
		}
	}
	// The carrier is gone: dead and linkdown on every hop.
	both("carrier lost", flushes(world(flagDead|flagLinkdown, true, true)), v4, v6)
	// The interface is down and the kernel took the routes.
	both("interface down", flushes(world(0, false, false)), v4, v6)
	// The controls.
	both("the link up and the hops usable", flushes(world(0, true, true)))
	both("a loss already flushed for", flushes(world(flagDead|flagLinkdown, true, true, key(v4), key(v6))))
	both("a loss already flushed for, interface down", flushes(world(0, false, false, key(v4), key(v6))))
	partial := world(flagDead|flagLinkdown, true, true, key(v6))
	both("one family already flushed", flushes(partial), v4)
}

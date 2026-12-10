package netdev

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A-1751, the owner's supported setup: WAN1's provider prefix used inside untranslated, as WAN1's
// routed-prefix, and on WAN2 NPTv6 of that prefix to WAN2's and a source-nat to WAN2's IPv4 address,
// each gated by out-interface; a source-nat on a zone of both WANs, which isn't tied to either; one
// to a BGP-announced block, valid by both; and a negated out-interface, which gates nothing. Both
// families. A withdrawal of WAN1's default picks the untranslated flows from WAN1's prefix and what a
// rule gated to WAN1 alone translated; a default back on WAN1 picks, to look up, what rules gated to
// another WAN translated, and other WANs' routed prefixes untranslated. The controls: the zone rule,
// the announced block, the negated gate and the other family pick nothing.
func TestFailoverPicksFlowsByWayOut(t *testing.T) {
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		nat, z, st, st6 := o["/firewall/nat"], o["/firewall/zone"], o["/ip/settings/interface"], o["/ipv6/settings/interface"]
		b.Put(z.Path, row(t, z, "01J0000000000000000000000Z", map[string]any{"name": "INTERNET", "interfaces": []any{"wan1", "wan2"}}))
		b.Put(st.Path, row(t, st, "01J0000000000000000000000S", map[string]any{"interface": "wan1", "routed-prefix": []any{"192.0.2.0/28"}}))
		b.Put(st6.Path, row(t, st6, "01J0000000000000000000000S", map[string]any{"interface": "wan1", "routed-prefix": []any{"2001:db8:1001::/64"}}))
		b.Put(st6.Path, row(t, st6, "01J0000000000000000000000T", map[string]any{"interface": "wan2", "routed-prefix": []any{"2001:db8:2002::/64"}}))
		put := func(id string, f map[string]any) { b.Put(nat.Path, row(t, nat, id, f)) }
		put("01J0000000000000000000000A", map[string]any{"name": "npt-wan2", "family": "ipv6", "action": "nptv6", "out-interface": "wan2", "inside-prefix": "2001:db8:1001::/64", "outside-prefix": "2001:db8:a2:1::/64"})
		put("01J0000000000000000000000B", map[string]any{"name": "snat-wan2", "action": "source-nat", "out-interface": "wan2", "to-addresses": "198.51.100.33"})
		put("01J0000000000000000000000C", map[string]any{"name": "snat-wan1", "action": "source-nat", "out-interface": "wan1", "to-addresses": "198.51.100.17"})
		put("01J0000000000000000000000D", map[string]any{"name": "zone", "action": "source-nat", "out-zone": []any{"INTERNET"}, "to-addresses": "203.0.113.9"})
		put("01J0000000000000000000000E", map[string]any{"name": "block", "action": "source-nat", "out-interface": "wan1", "to-addresses": "192.0.2.200"})
		put("01J0000000000000000000000F", map[string]any{"name": "negated", "action": "source-nat", "out-interface": "!wan1", "to-addresses": "203.0.113.10"})
		put("01J0000000000000000000000G", map[string]any{"name": "masq", "family": "both", "action": "masquerade", "out-interface": "wan2"})
	})
	rules, routed := wayOutRules(e), routedPrefixes(e)
	keep := []netip.Prefix{p("192.0.2.128/25")}
	whats := func(sels []flowSel) []string {
		var out []string
		for _, s := range sels {
			out = append(out, s.What)
		}
		return out
	}
	for _, c := range []struct {
		name string
		got  []flowSel
		want []string
	}{
		{"WAN1 withdrawn, IPv4", withdrawSels([]string{"wan1"}, 4, rules, routed, keep), []string{"translated by NAT rule snat-wan1", "from 192.0.2.0/28, wan1's provider prefix, untranslated"}},
		{"WAN1 withdrawn, IPv6", withdrawSels([]string{"wan1"}, 6, rules, routed, keep), []string{"from 2001:db8:1001::/64, wan1's provider prefix, untranslated"}},
		{"WAN1 back, IPv4", returnSels([]string{"wan1"}, 4, rules, routed, keep), []string{"translated by NAT rule snat-wan2 that would now leave another way"}},
		{"WAN1 back, IPv6", returnSels([]string{"wan1"}, 6, rules, routed, keep), []string{"translated by NAT rule npt-wan2 that would now leave another way", "from 2001:db8:2002::/64, wan2's provider prefix, untranslated, that would now leave another way"}},
		{"WAN2 withdrawn, IPv6", withdrawSels([]string{"wan2"}, 6, rules, routed, keep), []string{"translated by NAT rule npt-wan2", "from 2001:db8:2002::/64, wan2's provider prefix, untranslated"}},
	} {
		if got := whats(c.got); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// What each picks, flow by flow.
	back := returnSels([]string{"wan1"}, 6, rules, routed, keep)
	if !back[0].Lookup || !slices.Equal(back[0].Stay, []string{"wan2"}) {
		t.Errorf("a move back looks up, and keeps a flow that still leaves by wan2: %+v", back[0])
	}
	down := withdrawSels([]string{"wan1"}, 6, rules, routed, keep)
	for _, c := range []struct {
		name          string
		sel           flowSel
		nat           bool
		src, replyDst string
		want          bool
	}{
		{"NPTv6 on WAN2", back[0], true, "2001:db8:1001::5", "2001:db8:a2:1::5", true},
		{"NPTv6, the control: masqueraded on WAN2", back[0], true, "2001:db8:1001::5", "2001:db8:a2::1", false},
		{"WAN1's prefix untranslated", down[0], false, "2001:db8:1001::5", "2001:db8:fa::250", true},
		{"WAN1's prefix, the control: translated", down[0], true, "2001:db8:1001::5", "2001:db8:a2:1::5", false},
		{"WAN1's prefix, the control: another prefix", down[0], false, "2001:db8:1002::5", "2001:db8:fa::250", false},
	} {
		if got := c.sel.picks(c.nat, a(c.src), a(c.replyDst)); got != c.want {
			t.Errorf("%s: picked %v, want %v", c.name, got, c.want)
		}
	}
	for _, w := range rules {
		if w.Name == "masq" || w.Name == "negated" || strings.HasPrefix(w.Name, "01J") {
			t.Errorf("rule %s is a way-out rule: masquerade is the kernel's, and a negated gate gates nothing", w.Name)
		}
	}
}

// A-1751. A routed prefix leaves by its interface only while that interface's default of its family
// is in: with WAN1's checked default out, as its check's verdict has it, WAN1's routed prefix of that
// family has no source rule, so it goes by main to the next WAN and its translation, and the box's own
// addresses keep theirs. The controls: the same with the check up, and WAN1's other family, whose
// default has no check.
func TestRoutedPrefixFollowsItsWANsDefault(t *testing.T) {
	const r1, r2, r3 = "01J0000000000000000000000A", "01J0000000000000000000000B", "01J0000000000000000000000C"
	build := func(initial string) *schema.Effective {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			ad, ad6, st, st6, ck := o["/ip/address"], o["/ipv6/address"], o["/ip/settings/interface"], o["/ipv6/settings/interface"], o["/routing/check"]
			b.Put(ck.Path, row(t, ck, "01J0000000000000000000000K", map[string]any{"name": "far", "target": "2001:db8:fa::250", "gateway": "2001:db8:a1::2", "source-interface": "wan1", "initial-state": initial}))
			putRoute(t, b, o, r1, map[string]any{"dst-address": "::/0", "gateway": []any{"2001:db8:a1::2"}, "check": "01J0000000000000000000000K"})
			putRoute(t, b, o, r2, map[string]any{"dst-address": "::/0", "gateway": []any{"2001:db8:a2::2"}, "distance": 3})
			putRoute(t, b, o, r3, map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"198.51.100.18"}})
			putRoute(t, b, o, "01J0000000000000000000000D", map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"198.51.100.34"}, "distance": 3})
			for i, a := range []struct{ addr, dev string }{{"2001:db8:a1::1/64", "wan1"}, {"2001:db8:a2::1/64", "wan2"}, {"198.51.100.17/28", "wan1"}, {"198.51.100.33/28", "wan2"}} {
				tab := ad
				if strings.Contains(a.addr, ":") {
					tab = ad6
				}
				b.Put(tab.Path, row(t, tab, "01J000000000000000000000A"+string(rune('0'+i)), map[string]any{"address": a.addr, "interface": a.dev}))
			}
			b.Put(st.Path, row(t, st, "01J0000000000000000000000S", map[string]any{"interface": "wan1", "routed-prefix": []any{"192.0.2.0/28"}}))
			b.Put(st6.Path, row(t, st6, "01J0000000000000000000000S", map[string]any{"interface": "wan1", "routed-prefix": []any{"2001:db8:1001::/64"}}))
		})
		e.IDs = map[schema.PoolName]map[string]uint32{schema.PoolTable: {}, schema.PoolRoutingMark: {}, schema.PoolReturn: {}}
		for i, n := range []string{"wan1", "wan2"} {
			e.IDs[schema.PoolTable][returnOwner(n, 4)] = uint32(1000 + 2*i)
			e.IDs[schema.PoolTable][returnOwner(n, 6)] = uint32(1001 + 2*i)
			e.IDs[schema.PoolRoutingMark]["return:"+n] = uint32(10 + i)
			e.IDs[schema.PoolReturn]["return:"+n] = uint32(1 + i)
		}
		return e
	}
	sources := func(e *schema.Effective) []string {
		k := &Kernel{}
		k.init()
		k.checks = newCheckManager(nil)
		d, err := (&Rules{k: k}).Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range d.(*RulesDesired).Rules {
			if strings.HasPrefix(r.Owner, "source:") || strings.HasPrefix(r.Owner, "own:wan1") {
				if !slices.Contains(out, r.Owner) {
					out = append(out, r.Owner)
				}
			}
		}
		slices.Sort(out)
		return out
	}
	own := []string{"own:wan1:198.51.100.17/32", "own:wan1:2001:db8:a1::1/128"}
	want := append([]string{"source:wan1:192.0.2.0/28", "source:wan1:2001:db8:1001::/64"}, own...)
	slices.Sort(want)
	if got := sources(build("up")); !slices.Equal(got, want) {
		t.Errorf("WAN1's check up: %v, want %v", got, want)
	}
	want = append([]string{"source:wan1:192.0.2.0/28"}, own...)
	slices.Sort(want)
	if got := sources(build("down")); !slices.Equal(got, want) {
		t.Errorf("WAN1's IPv6 default withdrawn: %v, want %v (no IPv6 source rule, the IPv4 one kept)", got, want)
	}
}

// A-1751. The plan: WAN1's checked IPv6 default withdrawn by its check asks to end, by way out, the
// untranslated flows from WAN1's routed prefix; the same default coming back asks to end what the
// NPTv6 rule on WAN2 translated, to be looked up. The controls: the unchecked WAN2 default coming in
// asks for nothing its own rule translated, and flush-on-withdraw=no asks for nothing either way.
func TestFailoverPlansBothWays(t *testing.T) {
	const r1, r2 = "01J0000000000000000000000A", "01J0000000000000000000000B"
	build := func(flush any) *RoutesDesired {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			st, nat := o["/ipv6/settings/interface"], o["/firewall/nat"]
			f := map[string]any{"dst-address": "::/0", "gateway": []any{"2001:db8:a1::2"}, "check-gateway": "icmp"}
			if flush != nil {
				f["flush-on-withdraw"] = flush
			}
			putRoute(t, b, o, r1, f)
			putRoute(t, b, o, r2, map[string]any{"dst-address": "::/0", "gateway": []any{"2001:db8:a2::2"}, "distance": 3})
			b.Put(st.Path, row(t, st, "01J0000000000000000000000S", map[string]any{"interface": "wan1", "routed-prefix": []any{"2001:db8:1001::/64"}}))
			b.Put(nat.Path, row(t, nat, "01J0000000000000000000000N", map[string]any{"name": "npt-wan2", "family": "ipv6", "action": "nptv6", "out-interface": "wan2", "inside-prefix": "2001:db8:1001::/64", "outside-prefix": "2001:db8:a2:1::/64"}))
		})
		k := &Kernel{}
		k.init()
		k.checks = newCheckManager(nil)
		rd, err := (&Routes{k: k}).Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		return rd.(*RoutesDesired)
	}
	world := func(d *RoutesDesired, checks string, there ...string) *RoutesActual {
		act := actualWith()
		for _, dev := range []string{"wan1", "wan2"} {
			act.World.Links[dev] = true
		}
		act.World.Connected = append(act.World.Connected, Connected{Prefix: p("2001:db8:a1::/64"), Iface: "wan1"}, Connected{Prefix: p("2001:db8:a2::/64"), Iface: "wan2"})
		for i := range d.Routes {
			r := &d.Routes[i]
			for _, h := range r.Hops {
				for _, c := range h.Checks {
					act.World.Checks[c] = checks
				}
			}
			if len(r.Rows) == 0 || !slices.Contains(there, r.Rows[0]) {
				continue
			}
			dev := map[string]string{r1: "wan1", r2: "wan2"}[r.Rows[0]]
			act.Routes[r.Key] = KernelRoute{Key: r.Key, Table: r.Table, Dst: r.Dst, Metric: r.Metric, Type: "unicast", Proto: protoStatic, Hops: []KernelHop{{Dev: dev, Weight: 1}}}
			act.Owned[r.Key] = true
		}
		return act
	}
	sels := func(d *RoutesDesired, act *RoutesActual, kind string) map[string][]string {
		out := map[string][]string{}
		for _, op := range (&Routes{k: &Kernel{}}).Plan(d, act) {
			if op.Kind != kind {
				continue
			}
			x := op.Data.(routeAction)
			for _, r := range d.Routes {
				if r.Key == x.Key && len(r.Rows) > 0 {
					for _, s := range x.Sels {
						out[r.Rows[0]] = append(out[r.Rows[0]], s.What)
					}
				}
			}
		}
		return out
	}
	d := build(nil)
	if got := sels(d, world(d, "down", r1, r2), "withdraw")[r1]; !slices.Equal(got, []string{"from 2001:db8:1001::/64, wan1's provider prefix, untranslated"}) {
		t.Errorf("WAN1 withdrawn: %q", got)
	}
	back := sels(d, world(d, "up", r2), "create")
	if !slices.Equal(back[r1], []string{"translated by NAT rule npt-wan2 that would now leave another way"}) {
		t.Errorf("WAN1 back: %q", back[r1])
	}
	// WAN2's own default coming in looks up WAN1's untranslated flows, which still leave by WAN1 and
	// are kept, and never its own rule's.
	if got := sels(d, world(d, "up", r1), "create")[r2]; slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "npt-wan2") }) {
		t.Errorf("the control, WAN2's default coming in asks to end flows NATed on WAN2: %q", got)
	}
	d = build(false)
	if got := sels(d, world(d, "down", r1, r2), "withdraw"); len(got) != 0 {
		t.Errorf("the control, flush-on-withdraw=no: a withdrawal asks for %q", got)
	}
	if got := sels(d, world(d, "up", r2), "create"); len(got) != 0 {
		t.Errorf("the control, flush-on-withdraw=no: a move back asks for %q", got)
	}
}

// The guard's view of a NAT target: a range as the fewest prefixes covering it exactly.
func TestRangePrefixes(t *testing.T) {
	for _, c := range []struct {
		first, last string
		want        []string
	}{
		{"198.51.100.33", "198.51.100.33", []string{"198.51.100.33/32"}},
		{"198.51.100.0", "198.51.100.255", []string{"198.51.100.0/24"}},
		{"198.51.100.1", "198.51.100.6", []string{"198.51.100.1/32", "198.51.100.2/31", "198.51.100.4/31", "198.51.100.6/32"}},
		{"2001:db8:a2:1::", "2001:db8:a2:1:ffff:ffff:ffff:ffff", []string{"2001:db8:a2:1::/64"}},
	} {
		var got []string
		for _, p := range rangePrefixes(addrRange{First: a(c.first), Last: a(c.last)}) {
			got = append(got, p.String())
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s-%s: %v, want %v", c.first, c.last, got, c.want)
		}
	}
}

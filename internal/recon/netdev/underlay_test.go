package netdev

import (
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A strict L2TP underlay (A-751): the client's host route goes in a managed table of its own, with a
// blackhole for each family behind it, and a rule `iif lo to <server>` sends this box's own packets
// there, so the tunnel goes by its underlay or nowhere. The multi-WAN lab found the route in main let
// the tunnel redial by another WAN with the underlay's carrier gone, and took LAN clients' traffic to
// the server by the underlay too. Both families, a literal server and a name's address from the
// client's attempt. The controls: underlay-fallback=yes and a client with no underlay-* setting get
// no table and no rule, and a name with no attempt yet gets the table and its blackholes only.
func TestStrictUnderlayHasItsOwnTable(t *testing.T) {
	const (
		id4, id6, idName, idFall, idOff, idNone = "01J0000000000000000000000A", "01J0000000000000000000000B", "01J0000000000000000000000C",
			"01J0000000000000000000000D", "01J0000000000000000000000E", "01J0000000000000000000000F"
	)
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		l := o["/interface/l2tp-client"]
		put := func(id string, f map[string]any) {
			f["user"] = "u"
			b.Put(l.Path, row(t, l, id, f))
		}
		put(id4, map[string]any{"name": "l2tp4", "connect-to": "198.51.100.100", "underlay-gateway": "198.51.100.34", "underlay-interface": "wan2", "underlay-distance": 2})
		put(id6, map[string]any{"name": "l2tp6", "connect-to": "2001:db8:c3::2", "underlay-gateway": "2001:db8:a2::2", "underlay-interface": "wan2"})
		put(idName, map[string]any{"name": "l2tpn", "connect-to": "lns.example.net", "underlay-interface": "wan2"})
		put(idNone, map[string]any{"name": "l2tpw", "connect-to": "lns2.example.net", "underlay-interface": "wan2"})
		put(idFall, map[string]any{"name": "l2tpf", "connect-to": "198.51.100.101", "underlay-gateway": "198.51.100.34", "underlay-fallback": true})
		put(idOff, map[string]any{"name": "l2tpo", "connect-to": "198.51.100.102"})
	})
	k := &Kernel{UnderlayServers: func() map[string]netip.Addr {
		return map[string]netip.Addr{idName: a("2001:db8:c3::9"), idFall: a("198.51.100.101"), idOff: a("198.51.100.102")}
	}}
	k.IgnoreLiveDefaults()
	k.init()
	// Only the strict ones need a table.
	need := (&Routes{k: k}).IDsNeeded(e.Config)[schema.PoolTable]
	if len(need) != 4 {
		t.Fatalf("tables asked for: %v, wanted one per strict client", need)
	}
	for _, o := range need {
		if o == underlayOwner(idFall) || o == underlayOwner(idOff) {
			t.Errorf("a table for %s, which isn't strict", o)
		}
	}
	tables := map[string]uint32{id4: 1100, id6: 1101, idName: 1102, idNone: 1103, idFall: 1104, idOff: 1105}
	e.IDs = map[schema.PoolName]map[string]uint32{schema.PoolTable: {}}
	for id, n := range tables {
		e.IDs[schema.PoolTable][underlayOwner(id)] = n
	}
	rd, err := (&Routes{k: k}).Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	d := rd.(*RoutesDesired)
	managed := map[uint32]string{}
	for _, tb := range d.Tables {
		if tb.Managed {
			managed[tb.ID] = tb.Name
		}
	}
	for id, name := range map[string]string{id4: "underlay-l2tp4", id6: "underlay-l2tp6", idName: "underlay-l2tpn", idNone: "underlay-l2tpw"} {
		if managed[tables[id]] != name {
			t.Errorf("table %d: %q, wanted %s, managed", tables[id], managed[tables[id]], name)
		}
	}
	for _, id := range []string{idFall, idOff} {
		if n, ok := managed[tables[id]]; ok {
			t.Errorf("a managed table %s for a client that isn't strict", n)
		}
	}
	routes := map[uint32][]RouteSpec{}
	for _, r := range d.Routes {
		routes[r.Table] = append(routes[r.Table], r)
	}
	for _, id := range []string{id4, id6, idName, idNone} {
		black := map[netip.Prefix]bool{}
		for _, r := range routes[tables[id]] {
			if r.Type == "blackhole" && r.Metric == terminalMetric {
				black[r.Dst] = true
			}
		}
		if !black[p("0.0.0.0/0")] || !black[p("::/0")] {
			t.Errorf("table %d: blackholes %v, wanted both families", tables[id], black)
		}
	}
	host := func(id string) *RouteSpec {
		for i, r := range routes[tables[id]] {
			if r.Type == "unicast" {
				return &routes[tables[id]][i]
			}
		}
		return nil
	}
	for _, c := range []struct {
		id      string
		dst     string
		hop     HopSpec
		metric  uint32
		dynamic bool
	}{
		{id4, "198.51.100.100/32", HopSpec{Addr: a("198.51.100.34"), Dev: "wan2", Weight: 1}, 2001, false},
		{id6, "2001:db8:c3::2/128", HopSpec{Addr: a("2001:db8:a2::2"), Dev: "wan2", Weight: 1}, 1001, false},
		{idName, "2001:db8:c3::9/128", HopSpec{Dev: "wan2", Weight: 1}, 1001, true},
	} {
		r := host(c.id)
		if r == nil || r.Dst != p(c.dst) || len(r.Hops) != 1 || r.Hops[0].Addr != c.hop.Addr || r.Hops[0].Dev != c.hop.Dev || r.Metric != c.metric || r.Dynamic != c.dynamic {
			t.Errorf("%s: host route %+v, wanted %s by %+v at %d, dynamic %v", c.id, r, c.dst, c.hop, c.metric, c.dynamic)
		}
	}
	if r := host(idNone); r != nil {
		t.Errorf("a host route with no server known: %+v", r)
	}
	// Nothing to any server in main from here: the fallback's route is the PPP subsystem's own row.
	for _, r := range d.Routes {
		if r.Table == tableMain && r.Dst.Bits() == r.Dst.Addr().BitLen() {
			t.Errorf("a host route in main: %+v", r)
		}
	}

	rules, err := (&Rules{k: k}).Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]RuleSpec{}
	for _, r := range rules.(*RulesDesired).Rules {
		if r.Owner[:9] == "underlay:" {
			got[r.Owner[9:]] = r
		}
	}
	for _, c := range []struct {
		id  string
		dst string
		fam int
	}{{id4, "198.51.100.100/32", 4}, {id6, "2001:db8:c3::2/128", 6}, {idName, "2001:db8:c3::9/128", 6}} {
		r, ok := got[c.id]
		if !ok || r.IIF != "lo" || r.Dst != p(c.dst) || r.Family != c.fam || r.Action != frToTable || r.Table != tables[c.id] || r.Src.IsValid() || r.HasMark {
			t.Errorf("%s: rule %+v, wanted iif lo to %s lookup %d", c.id, r, c.dst, tables[c.id])
		}
		if r.Pref < bandUnderlayLo || r.Pref > bandUnderlayHi || r.Pref >= bandReturnLo {
			t.Errorf("%s: preference %d, outside %d to %d, ahead of the return path", c.id, r.Pref, bandUnderlayLo, bandUnderlayHi)
		}
	}
	for _, id := range []string{idFall, idOff, idNone} {
		if r, ok := got[id]; ok {
			t.Errorf("%s: a rule %+v, and it isn't strict or has no server yet", id, r)
		}
	}
	if len(got) != 3 {
		t.Errorf("underlay rules: %v", got)
	}
}

// A name's address is the client's attempt's: the route and the rule follow it to a new one, and
// keep their table and preference.
func TestStrictUnderlayFollowsTheServer(t *testing.T) {
	const id = "01J0000000000000000000000A"
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		l := o["/interface/l2tp-client"]
		b.Put(l.Path, row(t, l, id, map[string]any{"name": "l2tp0", "user": "u", "connect-to": "lns.example.net", "underlay-gateway": "198.51.100.34"}))
	})
	e.IDs = map[schema.PoolName]map[string]uint32{schema.PoolTable: {underlayOwner(id): 1100}}
	server := a("198.51.100.100")
	k := &Kernel{UnderlayServers: func() map[string]netip.Addr { return map[string]netip.Addr{id: server} }}
	k.init()
	var prefs []int
	for _, s := range []netip.Addr{a("198.51.100.100"), a("198.51.100.101")} {
		server = s
		rd, err := (&Routes{k: k}).Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, r := range rd.(*RoutesDesired).Routes {
			if r.Table == 1100 && r.Type == "unicast" {
				found = r.Dst == netip.PrefixFrom(s, 32)
			}
		}
		if !found {
			t.Errorf("no host route to %s: %+v", s, rd)
		}
		rules, err := (&Rules{k: k}).Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range rules.(*RulesDesired).Rules {
			if r.Owner == underlayOwner(id) {
				n++
				if r.Dst != netip.PrefixFrom(s, 32) {
					t.Errorf("the rule goes to %s, and the server is %s", r.Dst, s)
				}
				prefs = append(prefs, r.Pref)
				k.st.RulePrefs = rules.(*RulesDesired).Prefs
			}
		}
		if n != 1 {
			t.Errorf("%d rules for one server", n)
		}
	}
	if len(prefs) != 2 || prefs[0] != prefs[1] {
		t.Errorf("preferences %v: a new address moved the rule", prefs)
	}
}

package netdev

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/liveaddr"
)

// kernelAddrs puts a fixed kernel in place of the real one's addresses for a test.
func kernelAddrs(t *testing.T, by map[string][]liveaddr.KernelAddr) {
	t.Helper()
	one, all := checkKernelAddrs, checkKernelAddrsAll
	checkKernelAddrs = func(iface string) []liveaddr.KernelAddr { return by[iface] }
	checkKernelAddrsAll = func() (map[string][]liveaddr.KernelAddr, error) { return by, nil }
	t.Cleanup(func() { checkKernelAddrs, checkKernelAddrsAll = one, all })
}

// T-CHECK-SHARED (A-5174), as the rules and routes are wanted. Two checks probe the same three targets,
// WAN1's by its gateway and WAN2's by its own: each has its own mark, its own table with a host route
// to every target by its own gateway, and a reply rule for every target scoped to its own address,
// and no rule of either is by the target alone, which would take the box's other traffic to it.
func TestTwoChecksShareTargetsRules(t *testing.T) {
	kernelAddrs(t, nil)
	const a4, b4, a6, b6 = "01J0000000000000000000SA41", "01J0000000000000000000SB41", "01J0000000000000000000SA61", "01J0000000000000000000SB61"
	t4 := []any{"203.0.113.1", "203.0.113.2", "203.0.113.3"}
	t6 := []any{"2001:db8:fa::1", "2001:db8:fa::2", "2001:db8:fa::3"}
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		ck, ad := o["/routing/check"], o["/ip/address"]
		b.Put(ad.Path, row(t, ad, "01J000000000000000000000A1", map[string]any{"address": "192.0.2.1/24", "interface": "wan1"}))
		b.Put("/ipv6/address", row(t, o["/ipv6/address"], "01J000000000000000000000A2", map[string]any{"address": "2001:db8:1::1/64", "interface": "wan1"}))
		b.Put(ad.Path, row(t, ad, "01J000000000000000000000A3", map[string]any{"address": "198.51.100.1/24", "interface": "wan2"}))
		b.Put("/ipv6/address", row(t, o["/ipv6/address"], "01J000000000000000000000A4", map[string]any{"address": "2001:db8:2::1/64", "interface": "wan2"}))
		b.Put(ck.Path, row(t, ck, a4, map[string]any{"name": "wan1-4", "target": t4, "gateway": "192.0.2.254", "source-interface": "wan1", "down-when": 2}))
		b.Put(ck.Path, row(t, ck, b4, map[string]any{"name": "wan2-4", "target": t4, "gateway": "198.51.100.254", "source-interface": "wan2", "down-when": 2}))
		b.Put(ck.Path, row(t, ck, a6, map[string]any{"name": "wan1-6", "target": t6, "gateway": "2001:db8:1::fe", "source-interface": "wan1"}))
		b.Put(ck.Path, row(t, ck, b6, map[string]any{"name": "wan2-6", "target": t6, "gateway": "2001:db8:2::fe", "source-interface": "wan2"}))
	})
	e.IDs = map[schema.PoolName]map[string]uint32{
		schema.PoolTable:       {a4: 1100, b4: 1101, a6: 1102, b6: 1103},
		schema.PoolRoutingMark: {a4: 1, b4: 2, a6: 3, b6: 4},
	}
	d, err := (&Rules{k: &Kernel{}}).Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	replies := map[string][]string{}
	marks := map[string]uint32{}
	for _, r := range d.(*RulesDesired).Rules {
		id, ok := strings.CutPrefix(r.Owner, "check:")
		if !ok {
			continue
		}
		if r.HasMark && r.Action == frToTable {
			marks[id] = r.Mark
		}
		if r.IIF != "lo" {
			continue
		}
		if !r.Src.IsValid() {
			t.Errorf("%s: a reply rule by the target alone, which takes the box's own traffic to it: %+v", id, r)
		}
		replies[id] = append(replies[id], fmt.Sprintf("from %s to %s table %d", r.Src, r.Dst, r.Table))
	}
	for id, want := range map[string][]string{
		a4: {"from 192.0.2.1/32 to 203.0.113.1/32 table 1100", "from 192.0.2.1/32 to 203.0.113.2/32 table 1100", "from 192.0.2.1/32 to 203.0.113.3/32 table 1100"},
		b4: {"from 198.51.100.1/32 to 203.0.113.1/32 table 1101", "from 198.51.100.1/32 to 203.0.113.2/32 table 1101", "from 198.51.100.1/32 to 203.0.113.3/32 table 1101"},
		a6: {"from 2001:db8:1::1/128 to 2001:db8:fa::1/128 table 1102", "from 2001:db8:1::1/128 to 2001:db8:fa::2/128 table 1102", "from 2001:db8:1::1/128 to 2001:db8:fa::3/128 table 1102"},
		b6: {"from 2001:db8:2::1/128 to 2001:db8:fa::1/128 table 1103", "from 2001:db8:2::1/128 to 2001:db8:fa::2/128 table 1103", "from 2001:db8:2::1/128 to 2001:db8:fa::3/128 table 1103"},
	} {
		if !slices.Equal(replies[id], want) {
			t.Errorf("%s's reply rules: %v, want %v", id, replies[id], want)
		}
	}
	if marks[a4] == marks[b4] || marks[a6] == marks[b6] || marks[a4] == 0 || marks[b6] == 0 {
		t.Errorf("each check has a mark of its own: %v", marks)
	}
	rd, err := (&Routes{k: &Kernel{}}).Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	probes := map[uint32][]string{}
	for _, r := range rd.(*RoutesDesired).Routes {
		if r.Kind == "probe" && len(r.Hops) == 1 {
			probes[r.Table] = append(probes[r.Table], r.Dst.String()+" via "+r.Hops[0].Addr.String()+" dev "+r.Hops[0].Dev)
		}
	}
	for table, want := range map[uint32][]string{
		1100: {"203.0.113.1/32 via 192.0.2.254 dev wan1", "203.0.113.2/32 via 192.0.2.254 dev wan1", "203.0.113.3/32 via 192.0.2.254 dev wan1"},
		1101: {"203.0.113.1/32 via 198.51.100.254 dev wan2", "203.0.113.2/32 via 198.51.100.254 dev wan2", "203.0.113.3/32 via 198.51.100.254 dev wan2"},
		1103: {"2001:db8:fa::1/128 via 2001:db8:2::fe dev wan2", "2001:db8:fa::2/128 via 2001:db8:2::fe dev wan2", "2001:db8:fa::3/128 via 2001:db8:2::fe dev wan2"},
	} {
		got := probes[table]
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("table %d: %v, want %v", table, got, want)
		}
	}
	// The worker gets every target, and the quorum as written.
	cd, _ := (&Checks{}).Desired(e)
	sp := cd.(ChecksDesired).Specs[a4]
	if sp.Targets != "203.0.113.1,203.0.113.2,203.0.113.3" || sp.Target != "203.0.113.1" || sp.DownWhen != "2" {
		t.Errorf("the spec: %q %q %q", sp.Targets, sp.Target, sp.DownWhen)
	}
	if d, u := sp.quorum(); d != 2 || u != 2 {
		t.Errorf("down-when=2 of 3: down at %d, up at %d (auto), wanted 2 and 2", d, u)
	}
	if d, u := cd.(ChecksDesired).Specs[a6].quorum(); d != 2 || u != 2 {
		t.Errorf("the default, majority of 3: down at %d, up at %d, wanted 2 and 2", d, u)
	}
}

// The rule that lets a probe's reply past reverse-path filtering, the kernel's on
// IPv4 and a zone's rpf on both families, is there on IPv6 as on IPv4, and only for what is sent from
// the check's own source: the box's other traffic to the same target takes main, and fails over
// with it. Measured in a namespace on 6.18.58 (A-1305): with zone rpf loose or strict and no route
// in main, a reply came back on both families with `from <source> to <target> iif lo`, as with the
// rule unscoped, and on neither with no rule or with one by mark; with WAN2's default in main, the
// box's own traffic to the target went by WAN2 with the scoped rule and by dead WAN1 with the
// unscoped one. With no source known in the config, the kernel's addresses on the interface are the
// sources (a SLAAC address among them), and with none known anywhere there is no reply rule at all, as an
// unscoped one took all the box's traffic to the target (A-5174).
func TestCheckReplyRuleIsScopedToTheProbesSource(t *testing.T) {
	const (
		c4, c6, cSrc, cNone, cGw, cKern = "01J000000000000000000000C4", "01J000000000000000000000C6", "01J000000000000000000000CS", "01J000000000000000000000CN", "01J000000000000000000000CG", "01J000000000000000000000CK"
	)
	kernelAddrs(t, map[string][]liveaddr.KernelAddr{
		"wan8": {{Addr: netip.MustParseAddr("2001:db8:8::5"), Bits: 64, Global: true}, {Addr: netip.MustParseAddr("fe80::5"), Bits: 64}, {Addr: netip.MustParseAddr("192.0.2.88"), Bits: 24, Global: true}},
	})
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		ck, ad := o["/routing/check"], o["/ip/address"]
		b.Put(ad.Path, row(t, ad, "01J000000000000000000000A1", map[string]any{"address": "192.0.2.1/24", "interface": "wan1"}))
		b.Put("/ipv6/address", row(t, o["/ipv6/address"], "01J000000000000000000000A2", map[string]any{"address": "2001:db8:1::1/64", "interface": "wan1"}))
		b.Put(ad.Path, row(t, ad, "01J000000000000000000000A3", map[string]any{"address": "198.51.100.1/24", "interface": "wan2"}))
		b.Put(ck.Path, row(t, ck, c4, map[string]any{"name": "v4", "target": "203.0.113.250", "gateway": "192.0.2.254", "source-interface": "wan1"}))
		b.Put(ck.Path, row(t, ck, c6, map[string]any{"name": "v6", "target": "2001:db8:fa::250", "gateway": "2001:db8:1::fe", "source-interface": "wan1"}))
		b.Put(ck.Path, row(t, ck, cSrc, map[string]any{"name": "src", "target": "203.0.113.251", "gateway": "192.0.2.254", "source-address": "192.0.2.1"}))
		b.Put(ck.Path, row(t, ck, cGw, map[string]any{"name": "gw", "target": "203.0.113.252", "gateway": "198.51.100.254"}))
		b.Put(ck.Path, row(t, ck, cNone, map[string]any{"name": "none", "target": "2001:db8:fa::251", "gateway": "2001:db8:9::fe", "source-interface": "wan9"}))
		b.Put(ck.Path, row(t, ck, cKern, map[string]any{"name": "kern", "target": "2001:db8:fa::252", "gateway": "2001:db8:8::fe", "source-interface": "wan8"}))
	})
	e.IDs = map[schema.PoolName]map[string]uint32{
		schema.PoolTable:       {c4: 1100, c6: 1101, cSrc: 1102, cNone: 1103, cGw: 1104, cKern: 1105},
		schema.PoolRoutingMark: {c4: 1, c6: 2, cSrc: 3, cNone: 4, cGw: 5, cKern: 6},
	}
	d, err := (&Rules{k: &Kernel{}}).Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	replies := map[string][]string{}
	for _, r := range d.(*RulesDesired).Rules {
		if r.IIF == "lo" && strings.HasPrefix(r.Owner, "check:") {
			replies[strings.TrimPrefix(r.Owner, "check:")] = append(replies[strings.TrimPrefix(r.Owner, "check:")], r.Key()[strings.Index(r.Key(), ":")+2:])
		}
	}
	for id, want := range map[string][]string{
		c4:    {"ipv4 from 192.0.2.1/32 to 203.0.113.250/32 iif lo"},
		c6:    {"ipv6 from 2001:db8:1::1/128 to 2001:db8:fa::250/128 iif lo"}, // IPv6 has one too
		cSrc:  {"ipv4 from 192.0.2.1/32 to 203.0.113.251/32 iif lo"},
		cGw:   {"ipv4 from 198.51.100.1/32 to 203.0.113.252/32 iif lo"},       // the address on the gateway's subnet
		cKern: {"ipv6 from 2001:db8:8::5/128 to 2001:db8:fa::252/128 iif lo"}, // the kernel's global address, not its link-local one
		cNone: nil,                                                            // no source known anywhere: no rule, where an unscoped one took every packet to the target
	} {
		got := replies[id]
		for i := range got {
			got[i] = got[i][:strings.Index(got[i], " iif lo")+len(" iif lo")]
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", id, got, want)
		}
	}
}

// A-1749: a check with gateway=dhcp and no lease yet keeps its private table and rule, and the table
// leads nowhere, so its probes fail rather than going by main and the route it controls. Once the
// lease's router is in the layer it's an ordinary private path by that router. The control is a
// check with no gateway, which has no private table at all.
func TestDHCPGatewayCheckHasAPathOrNone(t *testing.T) {
	const cW, cR, cN = "01J000000000000000000000DW", "01J000000000000000000000DR", "01J000000000000000000000DN"
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		ck := o["/routing/check"]
		b.Put(ck.Path, row(t, ck, cW, map[string]any{"name": "waiting", "target": "203.0.113.250", "gateway": "dhcp", "source-interface": "wan1"}))
		b.Put(ck.Path, row(t, ck, cR, map[string]any{"name": "leased", "target": "203.0.113.251", "gateway": "dhcp", "source-interface": "wan2"}))
		b.Put(ck.Path, row(t, ck, cN, map[string]any{"name": "none", "target": "203.0.113.252", "source-interface": "wan3"}))
	})
	e.IDs = map[schema.PoolName]map[string]uint32{
		schema.PoolTable:       {cW: 1100, cR: 1101, cN: 1102},
		schema.PoolRoutingMark: {cW: 1, cR: 2, cN: 3},
	}
	// What the DHCP client's contribution puts over the second: its lease's router.
	gw, err := e.Registry.Object("/routing/check").Field("gateway").Type.Normalize("198.51.100.1")
	if err != nil {
		t.Fatal(err)
	}
	e.Dynamic.Fields = map[schema.RowKey]map[string]schema.LayerValue{{Path: "/routing/check", ID: cR}: {"gateway": {Value: gw, Owner: "/ip/dhcp-client wan2"}}}
	rd, err := (&Routes{k: &Kernel{}}).Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	probes := map[uint32]RouteSpec{}
	for _, r := range rd.(*RoutesDesired).Routes {
		if r.Kind == "probe" {
			probes[r.Table] = r
		}
	}
	if r, ok := probes[1100]; !ok || r.Type != "unreachable" || len(r.Hops) != 0 || r.Dst.String() != "203.0.113.250/32" {
		t.Errorf("no lease: the private path should lead nowhere: %+v (%v)", r, ok)
	}
	if r, ok := probes[1101]; !ok || r.Type != "unicast" || len(r.Hops) != 1 || r.Hops[0].Addr.String() != "198.51.100.1" || r.Hops[0].Dev != "wan2" {
		t.Errorf("a lease: the private path should go by its router: %+v (%v)", r, ok)
	}
	if _, ok := probes[1102]; ok {
		t.Error("the control, a check with no gateway, has a private path")
	}
	d, err := (&Rules{k: &Kernel{}}).Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	tables := map[string]uint32{}
	for _, r := range d.(*RulesDesired).Rules {
		if r.HasMark && r.Action == frToTable && strings.HasPrefix(r.Owner, "check:") {
			tables[strings.TrimPrefix(r.Owner, "check:")] = r.Table
		}
	}
	if tables[cW] != 1100 || tables[cR] != 1101 {
		t.Errorf("the probes' marks should take them to their private tables: %v", tables)
	}
	if _, ok := tables[cN]; ok {
		t.Error("the control has a private table's rule")
	}
	m := newCheckManager(nil)
	cd, _ := (&Checks{}).Desired(e)
	m.configure(cd.(ChecksDesired).Specs)
	if p := m.statusOf(cW)["probe-path"]; !strings.Contains(fmt.Sprint(p), "gateway waiting for a DHCP lease on wan1") {
		t.Errorf("probe-path with no lease: %v", p)
	}
}

// A check that names only a routing table, with no source, no interface and no gateway of its own, has its
// probes leave by that table's routes, and the kernel picks their source from the route it takes: the
// address on the route's gateway subnet. Its reply rule is scoped to that address on both families, or
// strict reverse-path filtering drops every IPv4 reply and the check never comes up. Read from the rules
// wanted. The controls: a table with no route of the family gets no reply rule, and another table's
// route, or a disabled one, does not lend its address.
func TestTableOnlyCheckHasItsReplyRule(t *testing.T) {
	kernelAddrs(t, nil)
	const t1, t2, t3 = "01J0000000000000000000TB01", "01J0000000000000000000TB02", "01J0000000000000000000TB03"
	const c4, c6, cNone, cOther, cOff = "01J000000000000000000000T4", "01J000000000000000000000T6", "01J000000000000000000000TN", "01J000000000000000000000TO", "01J000000000000000000000TD"
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		ck, ad, tb := o["/routing/check"], o["/ip/address"], o["/routing/table"]
		b.Put(ad.Path, row(t, ad, "01J000000000000000000000A1", map[string]any{"address": "192.0.2.1/24", "interface": "wan1"}))
		b.Put("/ipv6/address", row(t, o["/ipv6/address"], "01J000000000000000000000A2", map[string]any{"address": "2001:db8:1::1/64", "interface": "wan1"}))
		b.Put(ad.Path, row(t, ad, "01J000000000000000000000A3", map[string]any{"address": "198.51.100.1/24", "interface": "wan2"}))
		b.Put("/ipv6/address", row(t, o["/ipv6/address"], "01J000000000000000000000A4", map[string]any{"address": "2001:db8:2::1/64", "interface": "wan2"}))
		for i, id := range []string{t1, t2, t3} {
			b.Put(tb.Path, row(t, tb, id, map[string]any{"name": fmt.Sprintf("tab%d", i+1)}))
		}
		rt, r6 := o["/ip/route"], o["/ipv6/route"]
		b.Put(rt.Path, row(t, rt, "01J000000000000000000000R1", map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"198.51.100.254"}, "routing-table": t1}))
		b.Put(r6.Path, row(t, r6, "01J000000000000000000000R2", map[string]any{"dst-address": "::/0", "gateway": []any{"2001:db8:2::fe"}, "routing-table": t1}))
		// An IPv6 route by an interface, in the third table: the IPv4 check there, whose own route is disabled, takes no source from it.
		b.Put(r6.Path, row(t, r6, "01J000000000000000000000R5", map[string]any{"dst-address": "2001:db8:99::/48", "gateway": []any{"wan1"}, "routing-table": t3}))
		b.Put(rt.Path, row(t, rt, "01J000000000000000000000R3", map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"192.0.2.254"}, "routing-table": t2}))
		b.Put(rt.Path, row(t, rt, "01J000000000000000000000R4", map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{"192.0.2.254"}, "routing-table": t3, "disabled": true}))
		b.Put(ck.Path, row(t, ck, c4, map[string]any{"name": "t4", "target": "203.0.113.250", "routing-table": t1}))
		b.Put(ck.Path, row(t, ck, c6, map[string]any{"name": "t6", "target": "2001:db8:fa::250", "routing-table": t1}))
		// t2 has only an IPv4 route: an IPv6 check there has none to take a source from.
		b.Put(ck.Path, row(t, ck, cNone, map[string]any{"name": "tn", "target": "2001:db8:fa::251", "routing-table": t2}))
		b.Put(ck.Path, row(t, ck, cOther, map[string]any{"name": "to", "target": "203.0.113.251", "routing-table": t2}))
		b.Put(ck.Path, row(t, ck, cOff, map[string]any{"name": "td", "target": "203.0.113.252", "routing-table": t3}))
	})
	e.IDs = map[schema.PoolName]map[string]uint32{
		schema.PoolTable:       {t1: 1200, t2: 1201, t3: 1202},
		schema.PoolRoutingMark: {c4: 1, c6: 2, cNone: 3, cOther: 4, cOff: 5},
	}
	d, err := (&Rules{k: &Kernel{}}).Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	replies := map[string][]string{}
	for _, r := range d.(*RulesDesired).Rules {
		if r.IIF == "lo" && strings.HasPrefix(r.Owner, "check:") {
			k := strings.TrimPrefix(r.Owner, "check:")
			replies[k] = append(replies[k], r.Key()[strings.Index(r.Key(), ":")+2:])
		}
	}
	for id, want := range map[string][]string{
		c4:     {"ipv4 from 198.51.100.1/32 to 203.0.113.250/32 iif lo"},
		c6:     {"ipv6 from 2001:db8:2::1/128 to 2001:db8:fa::250/128 iif lo"},
		cNone:  nil,
		cOther: {"ipv4 from 192.0.2.1/32 to 203.0.113.251/32 iif lo"}, // its own table's gateway, not the first table's
		cOff:   nil,
	} {
		got := replies[id]
		for i := range got {
			got[i] = got[i][:strings.Index(got[i], " iif lo")+len(" iif lo")]
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", id, got, want)
		}
	}
}

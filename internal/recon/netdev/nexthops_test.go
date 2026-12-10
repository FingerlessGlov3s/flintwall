package netdev

import (
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

const (
	idNHa = "01J000000000000000000000N1"
	idNHb = "01J000000000000000000000N2"
	idNHg = "01J000000000000000000000N3"
	idNHr = "01J000000000000000000000N4"
)

// nhEffective is two single nexthops, on IPv4 and IPv6, a weighted group of both and a resilient
// group, with the ids the allocator would give.
func nhEffective(t *testing.T, more map[string]map[string]any) *schema.Effective {
	rows := map[string]map[string]any{
		idNHa: {"name": "a", "gateway": "192.0.2.1", "interface": "eth1"},
		idNHb: {"name": "b", "gateway": "2001:db8::1", "interface": "eth2"},
		idNHg: {"name": "g", "group": []any{idNHa, idNHb}, "weight": []any{3, 1}},
		idNHr: {"name": "r", "group": []any{idNHa}, "group-type": "resilient", "buckets": 32, "idle-timer": "10s"},
	}
	for id, f := range more {
		for k, v := range f {
			if v == nil {
				delete(rows[id], k)
			} else {
				rows[id][k] = v
			}
		}
	}
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		for id, f := range rows {
			b.Put("/routing/nexthop", row(t, o["/routing/nexthop"], id, f))
		}
	})
	e.IDs = map[schema.PoolName]map[string]uint32{schema.PoolNexthop: {idNHa: 1000, idNHb: 1001, idNHg: 1002, idNHr: 1003}}
	return e
}

// kernelFrom is a kernel that holds exactly what's wanted, all on record as ours.
func kernelFrom(d *NexthopsDesired) *NexthopsActual {
	a := &NexthopsActual{Kernel: map[uint32]KernelNexthop{}, Owned: map[uint32]string{}, Up: map[string]bool{"eth1": true, "eth2": true}, Connected: nhConnected}
	for _, n := range d.NHs {
		k := KernelNexthop{ID: n.ID, Family: n.Family, Proto: n.Proto, Gateway: n.Gateway, Dev: n.Dev, Blackhole: n.Blackhole, FDB: n.FDB, Group: n.Members, Buckets: n.Buckets, Idle: n.Idle, Unbalanced: n.Unbalanced}
		if n.isGroup() {
			k.Family = 0
			if n.Resilient {
				k.GroupType = nhGroupResilient
			}
		}
		a.Kernel[n.ID], a.Owned[n.ID] = k, n.RowID
	}
	return a
}

func nhDesired(t *testing.T, e *schema.Effective) *NexthopsDesired {
	t.Helper()
	d, err := (&Nexthops{}).Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	return d.(*NexthopsDesired)
}

func opsOf(ops []recon.Op) string {
	var s []string
	for _, o := range ops {
		s = append(s, o.Kind+" "+o.Object+" "+o.Detail)
	}
	return strings.Join(s, "; ")
}

// A-203's plan: what's wanted, in an order the kernel takes, and only what differs, with what can't
// change in place made again and the routes through it shown going.
func TestNexthopPlan(t *testing.T) {
	s := &Nexthops{}
	d := nhDesired(t, nhEffective(t, nil))
	if len(d.NHs) != 4 || d.NHs[0].isGroup() || d.NHs[1].isGroup() {
		t.Fatalf("single nexthops go first: %+v", d.NHs)
	}
	g := d.NHs[2]
	if g.Name != "g" || len(g.Members) != 2 || g.Members[0] != (NHMember{ID: 1000, Name: "a", Weight: 3}) || g.Members[1].Weight != 1 {
		t.Errorf("the group: %+v", g)
	}
	if r := d.NHs[3]; !r.Resilient || r.Buckets != 32 || r.Idle != 1000 || r.Unbalanced != 0 {
		t.Errorf("the resilient group, its timers in clock ticks: %+v", r)
	}
	if a := d.NHs[0]; a.Family != 4 || a.Proto != protoStatic || a.Gateway != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("a: %+v", a)
	}
	if b := d.NHs[1]; b.Family != 6 {
		t.Errorf("b is IPv6: %+v", b)
	}

	// An empty kernel: everything is made, members first.
	empty := &NexthopsActual{Kernel: map[uint32]KernelNexthop{}, Owned: map[uint32]string{}, Up: map[string]bool{"eth1": true, "eth2": true}, Connected: nhConnected}
	ops := s.Plan(d, empty)
	if len(ops) != 4 || ops[0].Kind != "create" || !strings.Contains(ops[2].Object, "nexthop g") || len(ops[2].Makes) != 1 {
		t.Fatalf("from nothing: %s", opsOf(ops))
	}
	// What the kernel already holds is no change.
	if ops := s.Plan(d, kernelFrom(d)); len(ops) != 0 {
		t.Errorf("nothing differs, and the plan is %s", opsOf(ops))
	}
	// In place: a gateway, a weight, a timer.
	for _, c := range []struct {
		why  string
		more map[string]map[string]any
		want string
	}{
		{"a gateway", map[string]map[string]any{idNHa: {"gateway": "192.0.2.2"}}, "update nexthop a (1000) gateway"},
		{"a weight", map[string]map[string]any{idNHg: {"weight": []any{5, 1}}}, "update nexthop g (1002) group"},
		{"a member", map[string]map[string]any{idNHg: {"group": []any{idNHb, idNHa}, "weight": []any{1, 3}}}, "update nexthop g (1002) group"},
		{"a timer", map[string]map[string]any{idNHr: {"idle-timer": "20s"}}, "update nexthop r (1003) timers"},
		{"the protocol", map[string]map[string]any{idNHa: {"protocol": 99}}, "update nexthop a (1000) protocol"},
	} {
		ops := s.Plan(nhDesired(t, nhEffective(t, c.more)), kernelFrom(d))
		if len(ops) != 1 || !strings.HasPrefix(opsOf(ops), c.want) || len(ops[0].Destroys) != 0 {
			t.Errorf("%s: %s", c.why, opsOf(ops))
		}
	}
	// Made again, as the kernel can't change it in place, with the routes through it going.
	for _, c := range []struct {
		why  string
		more map[string]map[string]any
	}{
		{"buckets", map[string]map[string]any{idNHr: {"buckets": 64}}},
		{"the group's type", map[string]map[string]any{idNHg: {"group-type": "resilient"}}},
	} {
		ops := s.Plan(nhDesired(t, nhEffective(t, c.more)), kernelFrom(d))
		if len(ops) != 1 || ops[0].Kind != "recreate" || len(ops[0].Destroys) != 1 || !strings.HasPrefix(ops[0].Destroys[0].Object, "nhid:") {
			t.Errorf("%s: %s %+v", c.why, opsOf(ops), ops)
		}
	}
	// A member made again leaves its groups, and r, whose only member it is, goes with the
	// routes through it: g gets it back, and r is made again, in the same pass.
	ops = s.Plan(nhDesired(t, nhEffective(t, map[string]map[string]any{idNHa: {"gateway": nil, "interface": nil, "blackhole": true, "family": "ipv6"}})), kernelFrom(d))
	if len(ops) != 3 || ops[0].Kind != "recreate" || len(ops[0].Destroys) != 2 || ops[0].Destroys[1].Object != "nhid:1003" ||
		!strings.HasPrefix(ops[1].Kind+" "+ops[1].Object+" "+ops[1].Detail, "update nexthop g (1002) group") || ops[2].Kind+" "+ops[2].Object != "create nexthop r (1003)" {
		t.Errorf("a member made again: %s %+v", opsOf(ops), ops)
	}
	// An interface down: the kernel has no nexthop on it, so it isn't planned, and its group goes in
	// with what it can have.
	down := kernelFrom(d)
	down.Up["eth2"] = false
	delete(down.Kernel, 1001)
	g2 := down.Kernel[1002]
	g2.Group = g2.Group[:1]
	down.Kernel[1002] = g2
	if ops := s.Plan(d, down); len(ops) != 0 {
		t.Errorf("with eth2 down, b can't go in and g is all it can be, and the plan is %s", opsOf(ops))
	}
	// Eth1 admin up with no carrier: the kernel has taken a out, out of g, and r with it, and
	// won't make a there, so nothing is planned for them. A read that caught a before the kernel
	// deleted it plans nothing either. The control is the same kernel with the carrier back.
	gone := kernelFrom(d)
	gone.Carrier = map[string]bool{"eth1": false, "eth2": true}
	delete(gone.Kernel, 1000)
	delete(gone.Kernel, 1003)
	g1 := gone.Kernel[1002]
	g1.Group = g1.Group[1:]
	gone.Kernel[1002] = g1
	if ops := s.Plan(d, gone); len(ops) != 0 {
		t.Errorf("eth1 with no carrier: %s", opsOf(ops))
	}
	early := kernelFrom(d)
	early.Carrier = map[string]bool{"eth1": false}
	if ops := s.Plan(d, early); len(ops) != 0 {
		t.Errorf("eth1 with no carrier, read before the kernel deleted a: %s", opsOf(ops))
	}
	for _, dr := range verifyNexthops(d, gone) {
		if dr.MustHold || dr.Got != map[bool]string{true: "no-carrier", false: "member-missing"}[strings.Contains(dr.Object, "nexthop a ")] {
			t.Errorf("no carrier is waiting, not a failure: %+v", dr)
		}
	}
	gone.Carrier["eth1"] = true
	if ops := s.Plan(d, gone); len(ops) != 3 || !strings.HasPrefix(opsOf(ops), "create nexthop a (1000)") {
		t.Errorf("with the carrier back: %s", opsOf(ops))
	}
	// The cascade: eth2 going takes b, and b from g.
	w := s.Without(kernelFrom(d), []string{"iface:eth2"}).(*NexthopsActual)
	if _, there := w.Kernel[1001]; there || len(w.Kernel[1002].Group) != 1 {
		t.Errorf("without eth2: %+v", w.Kernel)
	}
	// What's on record and not wanted goes, groups first. What isn't ours is a conflict.
	more := kernelFrom(d)
	more.Kernel[1500] = KernelNexthop{ID: 1500, Group: []NHMember{{ID: 1501, Weight: 1}}}
	more.Kernel[1501] = KernelNexthop{ID: 1501, Family: 4}
	more.Owned[1500], more.Owned[1501] = "01J000000000000000000000X0", "01J000000000000000000000X1"
	ops = s.Plan(d, more)
	if len(ops) != 2 || ops[0].Object != "nexthop 1500" || !ops[0].Remove || ops[1].Object != "nexthop 1501" {
		t.Errorf("removals: %s", opsOf(ops))
	}
	foreign := kernelFrom(d)
	delete(foreign.Owned, 1000)
	if ops := s.Plan(d, foreign); len(ops) != 1 || ops[0].Kind != "conflict" || s.Check(bg(), ops) == nil {
		t.Errorf("an id that isn't ours: %s", opsOf(ops))
	}
	// A disabled member is out of its group, and a group with none left isn't planned at all.
	off := nhDesired(t, nhEffective(t, map[string]map[string]any{idNHa: {"disabled": true}}))
	for _, n := range off.NHs {
		if n.Name == "a" || n.Name == "r" || n.Name == "g" && len(n.Members) != 1 {
			t.Errorf("with a disabled: %+v", n)
		}
	}
}

// A route through a nexthop names its id, waits for it, and is compared by it.
func TestRouteThroughNexthop(t *testing.T) {
	e := nhEffective(t, nil)
	b := e.Config.Edit()
	reg := e.Registry
	b.Put("/ip/route", row(t, reg.Object("/ip/route"), "01J000000000000000000000R1", map[string]any{"dst-address": "203.0.113.0/24", "nexthop-group": idNHg}))
	e.Config = b.Done()
	s := &Routes{k: &Kernel{}}
	got, err := s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	var spec *RouteSpec
	for i, r := range got.(*RoutesDesired).Routes {
		if r.Dst.String() == "203.0.113.0/24" {
			spec = &got.(*RoutesDesired).Routes[i]
		}
	}
	if spec == nil || spec.NHID != 1002 || spec.NH != "g" || len(spec.Hops) != 0 {
		t.Fatalf("the route: %+v", spec)
	}
	w := &RouteWorld{Links: map[string]bool{}, Local: map[netip.Addr]bool{}, Nexthops: map[uint32]bool{}}
	rs := newResolver(got.(*RoutesDesired), w)
	if res := rs.resolve(spec); res.Reason != "nexthop-missing" {
		t.Errorf("with no nexthop in the kernel: %+v", res)
	}
	w.Nexthops[1002] = true
	res := rs.resolve(spec)
	if res.Reason != "" {
		t.Errorf("with it: %+v", res)
	}
	k := KernelRoute{Type: "blackhole", Proto: protoStatic, NHID: 1002, Pref: -1}
	if diff := sameRoute(spec, &res, &k); len(diff) != 0 {
		t.Errorf("the kernel reports the nexthop's type, which isn't a difference: %v", diff)
	}
	k.NHID = 1000
	if diff := sameRoute(spec, &res, &k); len(diff) != 1 || diff[0] != "nexthop-group" {
		t.Errorf("another nexthop: %v", diff)
	}
	// The nexthop made again takes the route, and its coming back brings the route back.
	a := &RoutesActual{Routes: map[string]KernelRoute{spec.Key: {NHID: 1002}}, World: w}
	gone := s.Without(a, []string{"nhid:1002"}).(*RoutesActual)
	if _, there := gone.Routes[spec.Key]; there || gone.World.Nexthops[1002] {
		t.Errorf("without the nexthop: %+v", gone)
	}
	back := s.Without(gone, []string{"new:nhid:1002"}).(*RoutesActual)
	if !back.World.Nexthops[1002] {
		t.Error("the nexthop about to be made isn't counted")
	}
}

// nhConnected is what the fixture's two ports have on them: the gateways of nhEffective's rows are in it.
var nhConnected = []Connected{
	{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Iface: "eth1"},
	{Prefix: netip.MustParsePrefix("2001:db8::/64"), Iface: "eth2"},
}

// The kernel takes a gateway only if it is on the link, in a prefix connected there, an
// IPv6 link-local address, or onlink. A nexthop whose gateway is not is not planned (it would be
// refused every pass, and fail every commit and its revert), says gateway-unreachable, and goes in
// when the address does. IPv4 and IPv6 both, each with its control.
func TestNexthopGatewayUnreachable(t *testing.T) {
	s := &Nexthops{}
	d := nhDesired(t, nhEffective(t, nil))
	// The config puts addresses on both ports too, which a plan counts: with them, creates.
	for _, c := range []struct {
		why       string
		have      []Connected
		want      int // unused: the checks below read the plan itself
		reachable bool
	}{
		{"both ports have their prefix (control)", nhConnected, 4, true},
		{"no address on either port", nil, 0, false},
		{"IPv4 port has an address that doesn't hold the gateway", []Connected{{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Iface: "eth1"}, nhConnected[1]}, 3, false},
		{"IPv6 port has an address that doesn't hold the gateway", []Connected{nhConnected[0], {Prefix: netip.MustParsePrefix("2001:db8:1::/64"), Iface: "eth2"}}, 3, false},
		{"the prefix is on the other port", []Connected{{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Iface: "eth2"}, nhConnected[1]}, 3, false},
	} {
		a := &NexthopsActual{Kernel: map[uint32]KernelNexthop{}, Owned: map[uint32]string{}, Up: map[string]bool{"eth1": true, "eth2": true}, Connected: c.have}
		ops := s.Plan(d, a)
		creates := 0
		for _, o := range ops {
			if o.Kind == "create" {
				creates++
			}
		}
		// Every case but the control and the first count what the verify says too.
		drifts := verifyNexthops(d, a)
		unreach := 0
		for _, dr := range drifts {
			if dr.Got == "gateway-unreachable" {
				unreach++
			}
		}
		if c.reachable && (creates != 4 || unreach != 0) {
			t.Errorf("%s: %d creates, %d unreachable; %s", c.why, creates, unreach, opsOf(ops))
		}
		if !c.reachable && (unreach == 0 || creates >= 4) {
			t.Errorf("%s: %d creates, %d unreachable, and the kernel would refuse: %s", c.why, creates, unreach, opsOf(ops))
		}
		for _, o := range ops {
			if o.Kind == "create" && strings.Contains(o.Object, "nexthop a ") && !gatewayReachable(&d.NHs[0], c.have, nil, nil) {
				t.Errorf("%s: planned a for an unreachable gateway", c.why)
			}
			if o.Kind == "create" && strings.Contains(o.Object, "nexthop b ") && !gatewayReachable(&d.NHs[1], c.have, nil, nil) {
				t.Errorf("%s: planned b for an unreachable gateway", c.why)
			}
		}
	}
	// An address this commit adds counts in the plan, and not in a verify of the kernel as it is.
	d.Connected = nhConnected
	none := &NexthopsActual{Kernel: map[uint32]KernelNexthop{}, Owned: map[uint32]string{}, Up: map[string]bool{"eth1": true, "eth2": true}}
	if ops := s.Plan(d, none); len(ops) != 4 {
		t.Errorf("the commit's own addresses: %s", opsOf(ops))
	}
	// onlink, an IPv6 link-local gateway and an interface-only nexthop need no prefix.
	for _, n := range []NexthopSpec{
		{Dev: "eth1", Gateway: netip.MustParseAddr("203.0.113.9"), Onlink: true, Family: 4},
		{Dev: "eth2", Gateway: netip.MustParseAddr("fe80::1"), Family: 6},
		{Dev: "eth1", Family: 4},
		{Gateway: netip.MustParseAddr("203.0.113.9"), Family: 4},
	} {
		if !gatewayReachable(&n, nil, nil, nil) {
			t.Errorf("%+v needs no connected prefix", n)
		}
	}
	// Plain IPv4 link-local is an ordinary prefix: it needs a connected route.
	if gatewayReachable(&NexthopSpec{Dev: "eth1", Gateway: netip.MustParseAddr("169.254.1.1"), Family: 4}, nil, nil, nil) {
		t.Error("an IPv4 link-local gateway is not reachable without a prefix")
	}
}

// What the kernel's addresses make connected: a tentative IPv6 address and noprefixroute make none,
// and a peer address is the one host.
func TestConnectedFromAddrs(t *testing.T) {
	got := connectedFromAddrs(map[string]AddrInfo{
		"a": {Addr: "192.0.2.5/24", Iface: "eth1"},
		"b": {Addr: "2001:db8::5/64", Iface: "eth2"},
		"c": {Addr: "2001:db8:1::5/64", Iface: "eth2", Flags: ifaTentative},
		"d": {Addr: "198.51.100.5/24", Iface: "eth1", Flags: ifaNoPrefixRoute},
		"e": {Addr: "203.0.113.5/32", Iface: "ppp0", Peer: "203.0.113.1"},
	})
	want := map[string]bool{"192.0.2.0/24 eth1": true, "2001:db8::/64 eth2": true, "203.0.113.1/32 ppp0": true}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for _, c := range got {
		if !want[c.Prefix.String()+" "+c.Iface] {
			t.Errorf("unexpected %v", c)
		}
	}
}

// Two enabled rows with one kernel id would be one object written twice, so the plan
// refuses it by name. The control is two different ids, and a disabled row that shares an id.
func TestNexthopDuplicateID(t *testing.T) {
	s := &Nexthops{}
	if _, err := s.Desired(nhEffective(t, map[string]map[string]any{idNHb: {"nexthop-id": 1000}})); err == nil || !strings.Contains(err.Error(), "both have the number 1000") {
		t.Errorf("a hand-set id on a pool's number: %v", err)
	}
	e := nhEffective(t, map[string]map[string]any{idNHb: {"nexthop-id": 5}})
	e.IDs[schema.PoolNexthop][idNHb] = 5
	e.IDs[schema.PoolNexthop][idNHa] = 5
	if _, err := s.Desired(e); err == nil {
		t.Errorf("two rows with id 5")
	}
	e = nhEffective(t, map[string]map[string]any{idNHb: {"nexthop-id": 5}})
	e.IDs[schema.PoolNexthop][idNHb] = 5
	if _, err := s.Desired(e); err != nil {
		t.Errorf("two different ids: %v", err)
	}
	e = nhEffective(t, map[string]map[string]any{idNHb: {"disabled": true}})
	e.IDs[schema.PoolNexthop][idNHb] = 1000
	if _, err := s.Desired(e); err != nil {
		t.Errorf("a disabled row sharing an id: %v", err)
	}
}

// A gateway reached by an on-link route of the kernel's, with no address behind it, is reachable, for IPv4 and IPv6
// (NEXTHOP-ONLINK-ROUTE-1). The kernel is asked only for a gateway no connected prefix holds, once for each, and a
// route that goes through another router, or is on another port, does not count. Each deny has its positive control.
func TestNexthopGatewayThroughAnOnLinkRoute(t *testing.T) {
	ask := map[string]bool{"eth1 192.0.2.9": true, "eth2 2001:db8:5::9": true, "eth1 198.51.100.9": false, "eth2 2001:db8:6::9": false}
	probe := func() *LinkProbe {
		return &LinkProbe{Ask: func(dev string, gw netip.Addr) bool { return ask[dev+" "+gw.String()] }}
	}
	for _, c := range []struct {
		why  string
		n    NexthopSpec
		have []Connected
		want bool
		// reads is the asks the answer cost.
		reads int
	}{
		{"IPv4 through an on-link route (control for the denial below)", NexthopSpec{Dev: "eth1", Gateway: netip.MustParseAddr("192.0.2.9"), Family: 4}, nil, true, 1},
		{"IPv4 with no such route", NexthopSpec{Dev: "eth1", Gateway: netip.MustParseAddr("198.51.100.9"), Family: 4}, nil, false, 1},
		{"IPv6 through an on-link route (control)", NexthopSpec{Dev: "eth2", Gateway: netip.MustParseAddr("2001:db8:5::9"), Family: 6}, nil, true, 1},
		{"IPv6 with no such route", NexthopSpec{Dev: "eth2", Gateway: netip.MustParseAddr("2001:db8:6::9"), Family: 6}, nil, false, 1},
		{"the route is on the other port", NexthopSpec{Dev: "eth2", Gateway: netip.MustParseAddr("192.0.2.9"), Family: 4}, nil, false, 1},
		{"a connected prefix holds it: the kernel is not asked", NexthopSpec{Dev: "eth1", Gateway: netip.MustParseAddr("192.0.2.9"), Family: 4}, nhConnected, true, 0},
		{"onlink: not asked", NexthopSpec{Dev: "eth1", Gateway: netip.MustParseAddr("198.51.100.9"), Onlink: true, Family: 4}, nil, true, 0},
		{"a link-local IPv6 gateway: not asked", NexthopSpec{Dev: "eth2", Gateway: netip.MustParseAddr("fe80::9"), Family: 6}, nil, true, 0},
	} {
		p := probe()
		if got := gatewayReachable(&c.n, c.have, nil, p); got != c.want || p.Reads != c.reads {
			t.Errorf("%s: reachable %v with %d asks, want %v with %d", c.why, got, p.Reads, c.want, c.reads)
		}
		// With no probe the answer is the old one: not reachable unless a prefix or onlink says so.
		if c.reads == 1 && gatewayReachable(&c.n, c.have, nil, nil) {
			t.Errorf("%s: reachable without a probe", c.why)
		}
	}
	// Asked twice for one gateway in a read, it is one ask.
	p := probe()
	n := NexthopSpec{Dev: "eth1", Gateway: netip.MustParseAddr("192.0.2.9"), Family: 4}
	gatewayReachable(&n, nil, nil, p)
	gatewayReachable(&n, nil, nil, p)
	if p.Reads != 1 {
		t.Errorf("%d asks for one gateway", p.Reads)
	}
	// The plan creates the nexthop with the route, and says gateway-unreachable with none.
	s := &Nexthops{}
	d := nhDesired(t, nhEffective(t, nil))
	a := &NexthopsActual{Kernel: map[uint32]KernelNexthop{}, Owned: map[uint32]string{}, Up: map[string]bool{"eth1": true, "eth2": true}}
	ask["eth1 "+d.NHs[0].Gateway.String()], ask["eth2 "+d.NHs[1].Gateway.String()] = true, true
	a.Link = probe()
	creates := 0
	for _, o := range s.Plan(d, a) {
		if o.Kind == "create" {
			creates++
		}
	}
	if creates != 4 {
		t.Errorf("with on-link routes to both gateways: %d creates", creates)
	}
	// A nexthop the kernel does not hold, whose gateway a route made in this commit now reaches, is not a must-hold drift:
	// it is for the next pass to put in, and holding the commit to it would revert a commit that added the route.
	a.Link = probe()
	for _, dr := range verifyNexthops(d, a) {
		if strings.Contains(dr.Object, "nexthop a") && (dr.MustHold || dr.Got != "gateway-unreachable") {
			t.Errorf("a nexthop not yet in the kernel, its gateway newly reached: %+v", dr)
		}
	}
	ask["eth1 "+d.NHs[0].Gateway.String()], ask["eth2 "+d.NHs[1].Gateway.String()] = false, false
	a.Link = probe()
	for _, dr := range verifyNexthops(d, a) {
		if dr.Got != "gateway-unreachable" && strings.Contains(dr.Object, "nexthop a") {
			t.Errorf("with no route: %+v", dr)
		}
	}
}

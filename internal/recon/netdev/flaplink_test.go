package netdev

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// A bond's mode is a setting the kernel takes only with the bond down and empty, so the change takes it
// down and up, and the kernel deletes the routes, nexthops and static neighbours on it and on the VLANs
// stacked on it (measured on 6.18.60). The plan says so, and puts them back in the same commit, so the
// commit's verify finds them, and doesn't revert after the routes are gone (A-5754).

const (
	idFlapBond = "01J000000000000000000000B1"
	idFlapV30  = "01J000000000000000000000B2"
	idFlapV31  = "01J000000000000000000000B3"
	idFlapV32  = "01J000000000000000000000B4"
)

func flapBox(t *testing.T, mode, miimon string, disabled bool) (LinksDesired, *Links) {
	return linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/bond", row(t, o["/interface/bond"], idFlapBond, map[string]any{"name": "bd", "mode": mode, "slaves": []any{"eth0", "eth1"}, "miimon": miimon, "disabled": disabled}))
		b.Put("/interface/vlan", row(t, o["/interface/vlan"], idFlapV30, map[string]any{"name": "bd.30", "vlan-id": 30, "parent": "bd"}))
		b.Put("/interface/vlan", row(t, o["/interface/vlan"], idFlapV31, map[string]any{"name": "bd.31", "vlan-id": 31, "parent": "bd", "disabled": true}))
		b.Put("/interface/vlan", row(t, o["/interface/vlan"], idFlapV32, map[string]any{"name": "bd.32", "vlan-id": 32, "parent": "bd", "loose-binding": true}))
	})
}

// flapActual is the kernel the rows give, with the members in the bond and everything up as its row says.
func flapActual(d LinksDesired) *LinksActual {
	a := actualFrom(d)
	a.Links["eth0"] = LinkInfo{Index: 1, Name: "eth0", Kind: "ethernet", MTU: 1500, Up: true, Master: "bd", Carrier: true}
	a.Links["eth1"] = LinkInfo{Index: 2, Name: "eth1", Kind: "ethernet", MTU: 1500, Up: true, Master: "bd", Carrier: true}
	a.Members = map[string]string{"eth0": "bd", "eth1": "bd"}
	bd := a.Links["bd"]
	bd.Carrier = true
	a.Links["bd"] = bd
	return a
}

func refsOf(rs []recon.Ref, sub string) []string {
	var out []string
	for _, r := range rs {
		if r.Subsystem == sub {
			out = append(out, r.Object)
		}
	}
	slices.Sort(out)
	return out
}

func bondOp(t *testing.T, ops []recon.Op) *recon.Op {
	t.Helper()
	for i := range ops {
		if ops[i].Object == "bond bd" && ops[i].Kind == "update" {
			return &ops[i]
		}
	}
	return nil
}

func TestBondModeChangeSaysWhatGoesDownAndComesBack(t *testing.T) {
	d, s := flapBox(t, "active-backup", "100ms", false)
	a := flapActual(d)
	// Control: the kernel as the rows give it is settled, so a commit with no change does nothing.
	if ops := s.Plan(d, a); len(ops) != 0 {
		t.Fatalf("no difference, and yet: %+v", ops)
	}
	if !kernelLooseBinding(a.Links["bd.32"]) || kernelLooseBinding(a.Links["bd.30"]) {
		t.Fatalf("control: the kernel's loose-binding flag isn't read: %v %v", a.Links["bd.32"].Data[iflaVlanFlags], a.Links["bd.30"].Data[iflaVlanFlags])
	}

	d2, _ := flapBox(t, "balance-xor", "100ms", false)
	op := bondOp(t, s.Plan(d2, a))
	if op == nil {
		t.Fatalf("no update of the bond: %+v", s.Plan(d2, a))
	}
	if op.Impact < schema.Flap {
		t.Errorf("a mode change is shown as %v, not at least a flap", op.Impact)
	}
	// What the kernel deletes: on the bond and on bd.30, which is up and tied to it. Not bd.31, which is down,
	// nor bd.32, which has loose-binding and stays up.
	for _, sub := range []string{"routes", "nexthops", "neighbors"} {
		if got := refsOf(op.Destroys, sub); !slices.Equal(got, []string{"iface:bd", "iface:bd.30"}) {
			t.Errorf("%s destroyed: %v", sub, got)
		}
	}
	if got := refsOf(op.Destroys, "addresses"); !slices.Equal(got, []string{"down:bd", "down:bd.30"}) {
		t.Errorf("addresses: %v", got)
	}
	for _, sub := range []string{"routes", "nexthops"} {
		if got := refsOf(op.Makes, sub); !slices.Equal(got, []string{"flap:bd", "flap:bd.30"}) {
			t.Errorf("%s made: %v", sub, got)
		}
	}
	if got := refsOf(op.Makes, "ipsettings"); !slices.Equal(got, []string{"mtu:bd", "mtu:bd.30"}) {
		t.Errorf("the IPv6 MTU files the up resets: %v", got)
	}
	if !strings.Contains(op.Detail, "goes down and up") || !strings.Contains(op.Detail, "bd, bd.30") {
		t.Errorf("the preview doesn't say it: %q", op.Detail)
	}

	// Control: a setting the bond takes while up doesn't take anything down.
	d3, _ := flapBox(t, "active-backup", "250ms", false)
	if op := bondOp(t, s.Plan(d3, a)); op == nil || len(op.Destroys) != 0 || refsOf(op.Makes, "routes") != nil {
		t.Errorf("a live change says it flaps: %+v", op)
	}
	// Control: a bond that is down has nothing on it to lose.
	down := flapActual(d)
	l := down.Links["bd"]
	l.Up = false
	down.Links["bd"] = l
	d4, _ := flapBox(t, "balance-xor", "100ms", true)
	if op := bondOp(t, s.Plan(d4, down)); op == nil || len(op.Destroys) != 0 {
		t.Errorf("a mode change on a bond that stays down: %+v", op)
	}
}

// The routes on a link that goes down and up are remade in the same commit, IPv4 and IPv6, through the
// interface and through a gateway on it; one elsewhere is left alone.
func TestRoutesComeBackAfterAFlap(t *testing.T) {
	s := &Routes{k: &Kernel{terminalLost: map[string]time.Time{}, terminalSeen: map[string]bool{}}}
	d := &RoutesDesired{Routes: []RouteSpec{
		spec("192.0.2.0/25", 1000, 30, 10, hop("", "bd")),
		spec("2001:db8:79::/48", 1000, 30, 10, hop("", "bd")),
		spec("203.0.113.128/25", 1000, 30, 10, hop("192.0.2.250", "")),
		spec("2001:db8:7a::/48", 1000, 30, 10, hop("2001:db8:77::2", "")),
		spec("203.0.113.0/25", 1000, 30, 10, hop("", "wan")),
	}, Connected: []Connected{{Prefix: p("192.0.2.248/30"), Iface: "bd"}, {Prefix: p("2001:db8:77::/64"), Iface: "bd"}}}
	a := actualWith(kernelOf("192.0.2.0/25", "", "bd"), kernelOf("2001:db8:79::/48", "", "bd"), kernelOf("203.0.113.128/25", "192.0.2.250", "bd"),
		kernelOf("2001:db8:7a::/48", "2001:db8:77::2", "bd"), kernelOf("203.0.113.0/25", "", "wan"))
	a.World.Links["bd"] = true
	a.World.Connected = append(a.World.Connected, d.Connected...)
	if ops := s.Plan(d, a); len(ops) != 0 {
		t.Fatalf("control: settled, and %+v", ops)
	}
	after := s.Without(a, []string{"iface:bd", "flap:bd"}).(*RoutesActual)
	ops := s.Plan(d, after)
	var made []string
	for _, op := range ops {
		if op.Kind != "create" {
			t.Errorf("%+v", op)
		}
		made = append(made, strings.Fields(op.Object)[0])
	}
	slices.Sort(made)
	if want := []string{"192.0.2.0/25", "2001:db8:79::/48", "2001:db8:7a::/48", "203.0.113.128/25"}; !slices.Equal(made, want) {
		t.Errorf("remade %v, want %v", made, want)
	}
	if !after.World.Links["bd"] {
		t.Errorf("the link is taken as gone, not as up again")
	}
	// Control: the link going for good, with no flap ref, leaves nothing to make on it.
	if ops := s.Plan(d, s.Without(a, []string{"iface:bd"}).(*RoutesActual)); len(ops) != 0 {
		t.Errorf("with the link gone: %+v", ops)
	}
}

// A route with an IPv6 source on the link is planned again too, whether its source runs duplicate
// detection or not (A-5754).
func TestRouteWithAnIPv6SourceIsPlannedAfterAFlap(t *testing.T) {
	s := &Routes{k: &Kernel{terminalLost: map[string]time.Time{}, terminalSeen: map[string]bool{}}}
	withSrc := func(dst, src string) RouteSpec {
		r := spec(dst, 1000, 30, 10, hop("", "bd"))
		r.PrefSrc = a(src)
		return r
	}
	d := &RoutesDesired{Routes: []RouteSpec{withSrc("2001:db8:79::/48", "2001:db8:78::1"), withSrc("2001:db8:7b::/48", "2001:db8:77::1")},
		Local: []netip.Addr{a("2001:db8:78::1"), a("2001:db8:77::1")}}
	act := actualWith()
	for _, r := range d.Routes {
		k := kernelOf(r.Dst.String(), "", "bd")
		k.PrefSrc = r.PrefSrc
		k.Key = routeKey(254, r.Dst, 1000)
		act.Routes[k.Key], act.Owned[k.Key] = k, true
	}
	act.World.Links["bd"] = true
	act.World.Local[a("2001:db8:78::1")], act.World.Local[a("2001:db8:77::1")] = true, true
	if ops := s.Plan(d, act); len(ops) != 0 {
		t.Fatalf("control: settled, and %+v", ops)
	}
	if ops := s.Plan(d, s.Without(act, []string{"iface:bd", "flap:bd"}).(*RoutesActual)); len(ops) != 2 {
		t.Errorf("both routes with an IPv6 source are made again: %+v", ops)
	}
}

func TestAddressesThroughAFlap(t *testing.T) {
	s := &Addresses{}
	mk := func(keep bool, flags6 int) *AddrsActual {
		return &AddrsActual{
			Addrs: map[string]AddrInfo{
				"192.0.2.249/30 bd":      {Addr: "192.0.2.249/30", Iface: "bd", Flags: ifaPermanent},
				"2001:db8:77::1/64 bd": {Addr: "2001:db8:77::1/64", Iface: "bd", Flags: flags6},
				"2001:db8:5::1/64 lan": {Addr: "2001:db8:5::1/64", Iface: "lan", Flags: flags6},
			},
			Ifaces: map[string]IfState{"bd": {Up: true, KeepV6: keep}, "lan": {Up: true, KeepV6: keep}},
		}
	}
	gone := []string{downScope + "bd"}
	has := func(a *AddrsActual, k string) bool { _, ok := a.Addrs[k]; return ok }
	// keep_addr_on_down on, a permanent address: everything stays, so nothing is made again.
	if got := s.Without(mk(true, ifaPermanent|ifaNoDAD), gone).(*AddrsActual); len(got.Addrs) != 3 {
		t.Errorf("with keep_addr_on_down: %v", got.Addrs)
	}
	// Off: the IPv6 address on the link goes; the IPv4 one, and one on another link, stay.
	got := s.Without(mk(false, ifaPermanent), gone).(*AddrsActual)
	if has(got, "2001:db8:77::1/64 bd") || !has(got, "192.0.2.249/30 bd") || !has(got, "2001:db8:5::1/64 lan") {
		t.Errorf("without keep_addr_on_down: %v", got.Addrs)
	}
	// On, but an address with a lifetime isn't permanent, and goes.
	if got := s.Without(mk(true, 0), gone).(*AddrsActual); has(got, "2001:db8:77::1/64 bd") {
		t.Errorf("an address with a lifetime is kept: %v", got.Addrs)
	}
	// A link-local goes whatever the setting.
	if !losesOnDown(AddrInfo{Addr: "fe80::1/64", Flags: ifaPermanent}, IfState{KeepV6: true}) {
		t.Errorf("a link-local is taken as kept")
	}
}

func TestNexthopsAndNeighboursComeBackAfterAFlap(t *testing.T) {
	nh := &NexthopsActual{Kernel: map[uint32]KernelNexthop{7: {ID: 7, Dev: "bd"}, 8: {ID: 8, Dev: "wan"}},
		Up: map[string]bool{"bd": true, "wan": true}, Carrier: map[string]bool{"bd": true, "wan": true},
		Connected: []Connected{{Prefix: p("192.0.2.248/30"), Iface: "bd"}}}
	s := &Nexthops{}
	after := s.Without(nh, []string{"iface:bd", "flap:bd"}).(*NexthopsActual)
	if _, there := after.Kernel[7]; there {
		t.Errorf("the nexthop on the link is taken as still there")
	}
	if _, there := after.Kernel[8]; !there {
		t.Errorf("a nexthop elsewhere is taken as gone")
	}
	if !after.Up["bd"] || len(after.Connected) != 1 {
		t.Errorf("the link isn't up again with its prefixes: up %v, connected %v", after.Up, after.Connected)
	}
	// Control: gone for good, it's down.
	if s.Without(nh, []string{"iface:bd"}).(*NexthopsActual).Up["bd"] {
		t.Errorf("control: a link that goes is taken as up")
	}

	n := &Neighbours{}
	spec := NeighSpec{Addr: "192.0.2.250", Iface: "bd", MAC: "02:00:00:00:00:02", State: "permanent"}
	spec6 := NeighSpec{Addr: "2001:db8:77::2", Iface: "bd", MAC: "02:00:00:00:00:02", State: "permanent"}
	na := &NeighActual{Entries: map[string]NeighInfo{
		spec.Key():  {Addr: spec.Addr, Iface: "bd", MAC: spec.MAC, State: nudPermanent},
		spec6.Key(): {Addr: spec6.Addr, Iface: "bd", MAC: spec6.MAC, State: nudPermanent},
	}, Ifaces: map[string]bool{"bd": true}, Owned: map[string]bool{}}
	d := NeighDesired{Entries: []NeighSpec{spec, spec6}}
	if ops := n.Plan(d, na); len(ops) != 0 {
		t.Fatalf("control: settled, and %+v", ops)
	}
	if ops := n.Plan(d, n.Without(na, []string{"iface:bd"})); len(ops) != 2 {
		t.Errorf("both static neighbours are put back: %+v", ops)
	}
}

// The kernel's VLAN flags are read as the row's are written.
func TestKernelLooseBinding(t *testing.T) {
	v := make([]byte, 8)
	binary.NativeEndian.PutUint32(v, vlanFlagLooseBinding|vlanFlagReorderHdr)
	if !kernelLooseBinding(LinkInfo{Data: map[uint16][]byte{iflaVlanFlags: v}}) || kernelLooseBinding(LinkInfo{}) {
		t.Errorf("loose-binding misread")
	}
}

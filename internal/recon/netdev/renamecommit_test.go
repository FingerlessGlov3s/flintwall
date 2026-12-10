package netdev

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// A-4437: a port renamed in the same commit that puts addresses on it under the new name. The plan
// reads the kernel before the rename, so the addresses step has to be told the new name will
// exist, or it waits for an interface that isn't there and Verify, after the rename, finds the
// addresses missing and reverts the commit.

const idRenamed = "01J000000000000000000000E1"

// renamedPort is a row that gives eth0 the name e-trust, or keeps it as eth0.
func renamedPort(t *testing.T, name string) (LinksDesired, *Links) {
	return linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], idRenamed, map[string]any{"name": name, "default-name": "eth0"}))
	})
}

func onePort() *LinksActual {
	a := twoPorts(false)
	delete(a.Links, "eth1")
	delete(a.Ports, "02:00:00:00:00:0b")
	return a
}

func addrSpecs(iface string) AddrsDesired {
	return AddrsDesired{Addrs: []AddrSpec{
		{Addr: "192.0.2.1/28", Iface: iface, Preferred: -1, Valid: -1, Broadcast: "auto"},
		{Addr: "2001:db8:10::1/64", Iface: iface, Preferred: -1, Valid: -1, NoDAD: true},
		{Addr: "2001:db8:11::1/64", Iface: iface, Preferred: -1, Valid: -1},
	}}
}

// planBoth plans links and addresses together, as a commit does, and returns the address ops by
// what they do.
func planBoth(t *testing.T, ls *Links, ld LinksDesired, la *LinksActual, ad AddrsDesired, aa *AddrsActual) (map[string]string, recon.Plan) {
	t.Helper()
	g, err := recon.NewGraph(linkPass{ls}, &addrPass{&Addresses{}})
	if err != nil {
		t.Fatal(err)
	}
	p := g.MakePlan(recon.States{"links": ld, "addresses": ad}, recon.States{"links": la, "addresses": aa})
	got := map[string]string{}
	for _, op := range p.Ops() {
		if op.Subsystem == "addresses" {
			got[op.Object] = op.Data.(addrAction).Do
		}
	}
	return got, p
}

func addrsBefore(ifaces map[string]IfState, addrs ...AddrInfo) *AddrsActual {
	a := &AddrsActual{Addrs: map[string]AddrInfo{}, Ifaces: ifaces, Owned: map[string]OwnedAddr{}}
	for _, x := range addrs {
		a.Addrs[x.Addr+" on "+x.Iface] = x
		a.Owned[x.Addr+" on "+x.Iface] = OwnedAddr{Preferred: -1, Valid: -1}
	}
	return a
}

func TestAddressesOnAPortRenamedInTheSameCommitArePlanned(t *testing.T) {
	ld, ls := renamedPort(t, "e-trust")
	la := onePort()
	// The rename is planned, and says the new name will exist.
	var renameOp *recon.Op
	for _, op := range ls.Plan(ld, la) {
		for _, c := range op.Data.(linkAction).Changes {
			if c.What == "name" && c.From == "eth0" && c.To == "e-trust" {
				o := op
				renameOp = &o
			}
		}
	}
	if renameOp == nil {
		t.Fatal("no rename is planned")
	}
	aa := addrsBefore(map[string]IfState{"eth0": {MTU: 1500, Up: true, Index: 1}})
	got, p := planBoth(t, ls, ld, la, addrSpecs("e-trust"), aa)
	for _, k := range []string{"192.0.2.1/28 on e-trust", "2001:db8:10::1/64 on e-trust", "2001:db8:11::1/64 on e-trust"} {
		if got[k] != "add" {
			t.Errorf("%s: want an add in the same commit, got %q (plan %+v)", k, got[k], p.Ops())
		}
	}
	// The addresses come after the rename.
	seenRename := false
	for _, op := range p.Ops() {
		if op.Subsystem == "links" {
			seenRename = true
		}
		if op.Subsystem == "addresses" && !seenRename {
			t.Errorf("an address op runs before the rename: %+v", op)
		}
	}

	// Control: the same port with no rename plans the same adds, so the test above can tell a
	// rename that isn't followed from one that is.
	ld0, ls0 := renamedPort(t, "eth0")
	got0, _ := planBoth(t, ls0, ld0, onePort(), addrSpecs("eth0"), addrsBefore(map[string]IfState{"eth0": {MTU: 1500, Up: true, Index: 1}}))
	if len(got0) != 3 || got0["192.0.2.1/28 on eth0"] != "add" || got0["2001:db8:10::1/64 on eth0"] != "add" {
		t.Errorf("control, no rename: %v", got0)
	}
	// Control: the rename done, in a commit of its own, plans nothing for the links and the adds for the addresses.
	done := onePort()
	l := done.Links["eth0"]
	delete(done.Links, "eth0")
	l.Name = "e-trust"
	done.Links["e-trust"] = l
	done.Owned[idRenamed] = OwnedLink{Name: "e-trust", Kind: "ethernet", Path: "/interface/ethernet"}
	got2, p2 := planBoth(t, ls, ld, done, addrSpecs("e-trust"), addrsBefore(map[string]IfState{"e-trust": {MTU: 1500, Up: true, Index: 1}}))
	if got2["192.0.2.1/28 on e-trust"] != "add" || got2["2001:db8:11::1/64 on e-trust"] != "add" {
		t.Errorf("control, two commits: %v %+v", got2, p2.Ops())
	}
}

// An address already on the port moves with it: it's found under the new name, not added again
// and not removed, and the record follows. A hold the port's state makes still holds.
func TestARenamedPortKeepsItsAddressesAndItsHolds(t *testing.T) {
	ld, ls := renamedPort(t, "e-trust")
	aa := addrsBefore(map[string]IfState{"eth0": {MTU: 1500, Up: true, Index: 1}},
		AddrInfo{Addr: "192.0.2.1/28", Iface: "eth0", Broadcast: "192.0.2.15"},
		AddrInfo{Addr: "2001:db8:10::1/64", Iface: "eth0", Flags: ifaNoDAD})
	ad := AddrsDesired{Addrs: addrSpecs("e-trust").Addrs[:2]}
	got, p := planBoth(t, ls, ld, onePort(), ad, aa)
	for k, do := range got {
		if do == "add" || do == "replace" || do == "remove" {
			t.Errorf("%s: %s, for an address the rename keeps (plan %+v)", k, do, p.Ops())
		}
	}
	if got["192.0.2.1/28 on e-trust"] != "modify" || got["192.0.2.1/28 on eth0"] != "forget" {
		t.Errorf("the record doesn't follow the rename: %v", got)
	}
	// IPv6 off on the port: the IPv6 address is held, as it would be in a commit of its own.
	held := addrsBefore(map[string]IfState{"eth0": {MTU: 1500, Up: true, Index: 1, V6Disabled: true}})
	got, _ = planBoth(t, ls, ld, onePort(), addrSpecs("e-trust"), held)
	if got["192.0.2.1/28 on e-trust"] != "add" {
		t.Errorf("held port: the IPv4 address isn't added: %v", got)
	}
	if _, planned := got["2001:db8:10::1/64 on e-trust"]; planned {
		t.Errorf("held port: an IPv6 address is planned on a port with IPv6 off: %v", got)
	}
	if dr := verifyAddrs(ad, renamedAddrs(held, []string{renameScope + "eth0>e-trust"})); len(dr) == 0 || dr[len(dr)-1].Got != "ipv6-disabled" || dr[len(dr)-1].MustHold {
		t.Errorf("the hold isn't said as a hold: %+v", dr)
	}
}

// Two ports that trade names in one commit each keep their own addresses.
func TestPortsTradingNamesKeepTheirOwnAddresses(t *testing.T) {
	a := addrsBefore(map[string]IfState{"eth0": {Index: 1, MTU: 1500}, "eth1": {Index: 2, MTU: 9000}},
		AddrInfo{Addr: "192.0.2.1/28", Iface: "eth0"}, AddrInfo{Addr: "198.51.100.1/24", Iface: "eth1"})
	got := renamedAddrs(a, []string{renameScope + "eth0>eth1", renameScope + "eth1>eth0"})
	if got.Ifaces["eth1"].Index != 1 || got.Ifaces["eth0"].Index != 2 {
		t.Errorf("states not swapped: %+v", got.Ifaces)
	}
	if got.Addrs["192.0.2.1/28 on eth1"].Iface != "eth1" || got.Addrs["198.51.100.1/24 on eth0"].Iface != "eth0" || len(got.Addrs) != 2 {
		t.Errorf("addresses not swapped: %+v", got.Addrs)
	}
	// A port taking the name of one moved aside (not renamed by a row): what was on the name went
	// with the port moved aside, and the renamed port's own addresses are under the name.
	one := renamedAddrs(a, []string{renameScope + "eth0>eth1"})
	if _, there := one.Addrs["198.51.100.1/24 on eth1"]; there || one.Addrs["192.0.2.1/28 on eth1"].Iface != "eth1" || one.Ifaces["eth1"].Index != 1 {
		t.Errorf("one rename onto a held name: %+v %+v", one.Addrs, one.Ifaces)
	}
	// Control: with no rename, actual is untouched.
	if same := renamedAddrs(a, []string{newScope + "eth0"}); same != a {
		t.Error("actual changed with no rename")
	}
}

// A-4438: a bond that goes lets go of its members, and the kernel closes each one. Each leaves first,
// and is raised again if its row has it up. Controls: the bond kept plans nothing for its members, and
// a member whose row is disabled stays down.
func bondGoneActual(recorded bool) *LinksActual {
	a := twoPorts(false)
	a.Links["bond0"] = LinkInfo{Index: 9, Name: "bond0", Kind: "bond", MTU: 1500, Up: true}
	for _, n := range []string{"eth0", "eth1"} {
		l := a.Links[n]
		l.Master = "bond0"
		a.Links[n] = l
	}
	a.Owned["01J000000000000000000000F1"] = OwnedLink{Name: "bond0", Kind: "bond", Path: "/interface/bond"}
	a.Members = map[string]string{}
	if recorded {
		a.Members["eth0"], a.Members["eth1"] = "bond0", "bond0"
	}
	return a
}

func TestMembersOfABondThatGoesAreLeftUp(t *testing.T) {
	d, s := portRows(t)
	for _, recorded := range []bool{true, false} {
		ops := s.Plan(d, bondGoneActual(recorded))
		leaves := map[string]MemberSpec{}
		removed := false
		for _, op := range ops {
			la := op.Data.(linkAction)
			if op.Kind == "leave" {
				if removed {
					t.Errorf("recorded=%v: %s leaves after the bond is removed", recorded, la.Member.Iface)
				}
				leaves[la.Member.Iface] = la.Member
				if !strings.Contains(refsString(op.Makes), mtuScope+la.Member.Iface) {
					t.Errorf("recorded=%v: the raise doesn't say it resets the IPv6 MTU file: %+v", recorded, op.Makes)
				}
			}
			if op.Kind == "remove" && la.Spec.Name == "bond0" {
				removed = true
			}
		}
		if !removed {
			t.Fatalf("recorded=%v: the bond isn't removed: %+v", recorded, ops)
		}
		for _, n := range []string{"eth0", "eth1"} {
			if m, ok := leaves[n]; !ok || !m.Up || m.Kind != "bond" {
				t.Errorf("recorded=%v: %s doesn't leave to be raised: %+v", recorded, n, leaves)
			}
		}
	}
	// Control: a member whose row is disabled leaves, and stays down.
	dd, sd := linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], idPortA, map[string]any{"name": "eth0", "default-name": "eth0", "disabled": true}))
		b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], idPortB, map[string]any{"name": "eth1", "default-name": "eth1"}))
	})
	for _, op := range sd.Plan(dd, bondGoneActual(true)) {
		if la := op.Data.(linkAction); op.Kind == "leave" && la.Member.Iface == "eth0" && la.Member.Up {
			t.Errorf("a disabled member is raised: %+v", la.Member)
		}
	}
	// Control: the bond kept. Its members are not touched.
	dk, sk := linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], idPortA, map[string]any{"name": "eth0", "default-name": "eth0"}))
		b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], idPortB, map[string]any{"name": "eth1", "default-name": "eth1"}))
		b.Put("/interface/bond", row(t, o["/interface/bond"], "01J000000000000000000000F1", map[string]any{"name": "bond0", "mode": "active-backup", "slaves": []any{"eth0", "eth1"}}))
	})
	for _, op := range sk.Plan(dk, bondGoneActual(true)) {
		if op.Kind == "leave" || op.Kind == "join" {
			t.Errorf("a kept bond's member is moved: %+v", op)
		}
	}
}

func refsString(rs []recon.Ref) string {
	var b strings.Builder
	for _, r := range rs {
		b.WriteString(r.Subsystem + "/" + r.Object + " ")
	}
	return b.String()
}

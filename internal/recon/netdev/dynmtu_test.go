package netdev

import (
	"context"
	"errors"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

const idEthDyn = "01J00000000000000000000021"

// dynMTUBox is a port eth0 and a VLAN v5 over it, with a DHCP client's option 26 put over one row's
// MTU in the dynamic layer, as the layer does it.
func dynMTUBox(t *testing.T, onVLAN bool, parentMTU, dyn int) (LinksDesired, *Links, *LinksActual) {
	t.Helper()
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], idEthDyn, map[string]any{"default-name": "eth0", "mtu": parentMTU}))
		b.Put("/interface/vlan", row(t, o["/interface/vlan"], idVLAN, map[string]any{"name": "v5", "vlan-id": 5, "parent": "eth0", "mtu": 1500}))
	})
	path, id := "/interface/ethernet", idEthDyn
	if onVLAN {
		path, id = "/interface/vlan", idVLAN
	}
	v, err := e.Registry.Object(path).Field("mtu").Type.Normalize(dyn)
	if err != nil {
		t.Fatal(err)
	}
	k := schema.RowKey{Path: path, ID: id}
	e.Dynamic = schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{k: {"mtu": {Value: v, Owner: "/ip/dhcp-client x"}}},
		Rows: map[schema.RowKey]schema.Row{}, RowOwners: map[schema.RowKey]string{}}
	s := &Links{}
	d, err := s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	// The kernel as it is before: a port that takes 1500 at most, and the VLAN at its own 1500.
	ld := d.(LinksDesired)
	a := actualFrom(ld)
	eth := a.Links["eth0"]
	eth.MTU, eth.MaxMTU = parentMTU, 1500
	a.Links["eth0"] = eth
	vl := a.Links["v5"]
	vl.MTU, vl.MaxMTU = 1500, 65535
	a.Links["v5"] = vl
	return ld, s, a
}

// An MTU the dynamic layer supplied is never written where the kernel would refuse it, so a
// lease cannot fail a commit's apply, a revert or a boot. Each refused case has an accepted one
// beside it, which is written.
func TestADynamicMTUTheKernelRefusesIsNotWritten(t *testing.T) {
	cases := []struct {
		name      string
		onVLAN    bool
		parentMTU int
		dyn       int
		want      string // the MTU a change goes to, "" for no change
	}{
		{"a port, under its maximum (control)", false, 1500, 1400, "1400"},
		{"a port, above its maximum, which the check would refuse", false, 1500, 9000, ""},
		{"a VLAN under its parent (control)", true, 1500, 1400, "1400"},
		{"a VLAN above its parent, which the kernel refuses at the write", true, 1500, 9000, ""},
		{"a VLAN as large as its parent (control)", true, 1500, 1500, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, s, a := dynMTUBox(t, c.onVLAN, c.parentMTU, c.dyn)
			ops := s.Plan(d, a)
			got := ""
			for _, op := range ops {
				if l, ok := op.Data.(linkAction); ok {
					for _, ch := range l.Changes {
						if ch.What == "mtu" {
							got = ch.To
						}
					}
				}
			}
			if got != c.want {
				t.Errorf("the plan changes the MTU to %q, want %q: %+v", got, c.want, ops)
			}
			if err := s.Check(context.Background(), ops); err != nil {
				t.Errorf("a lease's MTU failed the check: %v", err)
			}
			for _, dr := range verifyLinks(&d, a) {
				if strings.Contains(dr.Field, "mtu") && c.want == "" {
					t.Errorf("verify reports drift on a refused dynamic MTU: %+v", dr)
				}
			}
		})
	}
}

func mtuChanges(ops []recon.Op) map[string]string {
	got := map[string]string{}
	for _, op := range ops {
		if l, ok := op.Data.(linkAction); ok {
			for _, ch := range l.Changes {
				if ch.What == "mtu" {
					got[l.Spec.Name] = ch.To
				}
			}
		}
	}
	return got
}

// A lease that lowers a port lowers the VLANs on it with it, and the kernel refuses to put a
// VLAN back above its parent. So the VLAN's wanted MTU follows the parent's clamp: no plan holds a
// raise above the parent, at any pass, at creation, or in verify. The static parent (control) is
// still planned as written, as the validator refuses that pair and the kernel then says so.
func TestAVLANFollowsItsParentsDynamicMTU(t *testing.T) {
	// The kernel after the port was lowered: both at 1400.
	d, s, a := dynMTUBox(t, false, 1500, 1400)
	eth, vl := a.Links["eth0"], a.Links["v5"]
	eth.MTU, vl.MTU = 1400, 1400
	a.Links["eth0"], a.Links["v5"] = eth, vl
	if got := mtuChanges(s.Plan(d, a)); len(got) != 0 {
		t.Errorf("after the kernel lowered the VLAN with its parent, the plan still changes MTUs: %v", got)
	}
	for _, dr := range verifyLinks(&d, a) {
		t.Errorf("drift after the kernel lowered the VLAN: %+v", dr)
	}
	if err := s.Check(context.Background(), s.Plan(d, a)); err != nil {
		t.Error(err)
	}
	// Before the lease takes effect: only the port is lowered or both are, never a raise.
	d, s, a = dynMTUBox(t, false, 1500, 1400)
	for name, to := range mtuChanges(s.Plan(d, a)) {
		if to != "1400" {
			t.Errorf("%s is planned to %s, above the parent's 1400", name, to)
		}
	}
	// At boot the VLAN is made over a parent planned at 1400, and is made at no more.
	for _, l := range d.Links {
		if l.Name == "v5" {
			if m := createMTU(l); m != 1400 {
				t.Errorf("the VLAN is created at %d, over a parent planned at 1400", m)
			}
		}
	}
	// The lease goes: the port is back at 1500 and the VLAN, left at 1400 by the kernel, is raised to its own 1500.
	d, s, a = dynMTUBox(t, false, 1500, 1500)
	vl = a.Links["v5"]
	vl.MTU = 1400
	a.Links["v5"] = vl
	if got := mtuChanges(s.Plan(d, a)); got["v5"] != "1500" {
		t.Errorf("with the parent back at 1500 the VLAN is planned to %q, want 1500", got["v5"])
	}
}

// The control for the above: a parent whose MTU is configured, not dynamic, below its VLAN's is not
// hidden. The plan still wants the VLAN's own value, so the kernel's refusal is an error, as
// the validator says.
func TestAVLANOverAStaticLowerParentIsStillPlannedAsWritten(t *testing.T) {
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], idEthDyn, map[string]any{"default-name": "eth0", "mtu": 1400}))
		b.Put("/interface/vlan", row(t, o["/interface/vlan"], idVLAN, map[string]any{"name": "v5", "vlan-id": 5, "parent": "eth0", "mtu": 1500}))
	})
	s := &Links{}
	d, err := s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	ld := d.(LinksDesired)
	a := actualFrom(ld)
	vl := a.Links["v5"]
	vl.MTU = 1400
	a.Links["v5"] = vl
	if got := mtuChanges(s.Plan(ld, a)); got["v5"] != "1500" {
		t.Errorf("a static VLAN above a static parent is planned to %q, want 1500", got["v5"])
	}
}

// A bond's members take less than the bond reports. The clamp predicts it from the members;
// and what it does not predict, a refusal at the write, is said and not an apply error.
func TestABondDynamicMTUIsHeldToItsMembers(t *testing.T) {
	d := &LinkSpec{Name: "bond0", Kind: "bond", MTU: 16000, MTUOwn: 1500, MTUDyn: true}
	a := &LinksActual{Links: map[string]LinkInfo{
		"bond0": {Name: "bond0", MTU: 1500, MaxMTU: 65535},
		"eth1":  {Name: "eth1", Master: "bond0", MaxMTU: 9000},
		"eth2":  {Name: "eth2", Master: "bond0", MaxMTU: 9000},
	}}
	if got := wantMTU(d, a.Links["bond0"], a); got != 1500 {
		t.Errorf("a bond of two ports that take 9000 is wanted at %d with option 26 of 16000, want its own 1500", got)
	}
	d.MTU = 8000 // control: inside what the members take
	if got := wantMTU(d, a.Links["bond0"], a); got != 8000 {
		t.Errorf("option 26 of 8000 on the same bond is wanted at %d, want 8000", got)
	}
}

func TestARefusedDynamicMTUIsSaidAndNotAnApplyError(t *testing.T) {
	d, s, a := dynMTUBox(t, false, 1500, 1400)
	ld := d
	if got := mtuChanges(s.Plan(ld, a)); got["eth0"] != "1400" {
		t.Fatalf("the plan changes eth0 to %q, want 1400 (the control: it is tried)", got["eth0"])
	}
	var spec LinkSpec
	for _, l := range ld.Links {
		if l.Name == "eth0" {
			spec = l
		}
	}
	s.refuseMTU(spec, 1400, errors.New("invalid argument"))
	if got := mtuChanges(s.Plan(ld, a)); len(got) != 0 {
		t.Errorf("after a refusal the plan still tries: %v", got)
	}
	for _, dr := range s.withoutRefusedDrift(ld, verifyLinks(&ld, a)) {
		t.Errorf("verify reports drift on a refused dynamic MTU: %+v", dr)
	}
	al := s.refusedAlerts(ld)
	if len(al) != 1 || !strings.Contains(al[0].Detail, "1400") || !strings.Contains(al[0].Detail, "eth0") {
		t.Errorf("alerts: %+v", al)
	}
	// The lease goes: nothing wants 1400 any more, so the refusal is forgotten and so is its alarm.
	d2, _, _ := dynMTUBox(t, false, 1500, 1500)
	if al := s.refusedAlerts(d2); len(al) != 0 {
		t.Errorf("an alarm for a value nothing wants: %+v", al)
	}
	if got := mtuChanges(s.Plan(ld, a)); got["eth0"] != "1400" {
		t.Errorf("a later lease of the same value is not tried again: %v", got)
	}
}

const idVLAN7 = "01J00000000000000000000027"

// The clamp follows every level of a stack. A VLAN v7 on a VLAN v5 on a port whose lease
// lowered it is wanted at the port's clamp, at no stage planned above its parent, created at it, quiet in
// verify, and raised parents first when the lease ends. The control is the same chain over a static
// parent, planned as written.
func TestAVLANOnAVLANFollowsTheClamp(t *testing.T) {
	build := func(portMTU int, dynamic bool) (LinksDesired, *Links, *LinksActual) {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], idEthDyn, map[string]any{"default-name": "eth0", "mtu": 1500}))
			b.Put("/interface/vlan", row(t, o["/interface/vlan"], idVLAN, map[string]any{"name": "v5", "vlan-id": 5, "parent": "eth0", "mtu": 1500}))
			b.Put("/interface/vlan", row(t, o["/interface/vlan"], idVLAN7, map[string]any{"name": "v7", "vlan-id": 7, "parent": "v5", "mtu": 1500}))
		})
		if dynamic {
			v, err := e.Registry.Object("/interface/ethernet").Field("mtu").Type.Normalize(portMTU)
			if err != nil {
				t.Fatal(err)
			}
			k := schema.RowKey{Path: "/interface/ethernet", ID: idEthDyn}
			e.Dynamic = schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{k: {"mtu": {Value: v, Owner: "/ip/dhcp-client x"}}},
				Rows: map[schema.RowKey]schema.Row{}, RowOwners: map[schema.RowKey]string{}}
		}
		s := &Links{}
		d, err := s.Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		ld := d.(LinksDesired)
		return ld, s, actualFrom(ld)
	}
	setMTU := func(a *LinksActual, to int, names ...string) {
		for _, n := range names {
			l := a.Links[n]
			l.MTU, l.MaxMTU = to, 9000
			a.Links[n] = l
		}
	}
	// The kernel after the lease lowered the port: the VLANs went down with it.
	d, s, a := build(1400, true)
	setMTU(a, 1400, "eth0", "v5", "v7")
	if got := mtuChanges(s.Plan(d, a)); len(got) != 0 {
		t.Errorf("the stack is at the clamp and the plan still changes MTUs: %v", got)
	}
	for _, dr := range verifyLinks(&d, a) {
		t.Errorf("drift on a stack the kernel lowered: %+v", dr)
	}
	if err := s.Check(context.Background(), s.Plan(d, a)); err != nil {
		t.Error(err)
	}
	// Before it takes effect nothing is raised above 1400.
	d, s, a = build(1400, true)
	setMTU(a, 1500, "v5", "v7")
	setMTU(a, 1500, "eth0")
	for name, to := range mtuChanges(s.Plan(d, a)) {
		if to != "1400" {
			t.Errorf("%s is planned to %s, above the clamp of 1400", name, to)
		}
	}
	for _, l := range d.Links {
		if l.Kind == "vlan" {
			if m := createMTU(l); m != 1400 {
				t.Errorf("%s is created at %d, over a stack planned at 1400", l.Name, m)
			}
		}
	}
	// The lease ends: all three go back to 1500, the port before the VLANs.
	d, s, a = build(1500, false)
	setMTU(a, 1400, "eth0", "v5", "v7")
	got := mtuChanges(s.Plan(d, a))
	if got["eth0"] != "1500" || got["v5"] != "1500" || got["v7"] != "1500" {
		t.Errorf("with the lease gone the plan changes %v, want all three to 1500", got)
	}
	pos := map[string]int{}
	for i, op := range s.Plan(d, a) {
		if l, ok := op.Data.(linkAction); ok {
			pos[l.Spec.Name] = i
		}
	}
	if !(pos["eth0"] < pos["v5"] && pos["v5"] < pos["v7"]) {
		t.Errorf("the raise is not parents first: %v", pos)
	}
}

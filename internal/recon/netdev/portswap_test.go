package netdev

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

const (
	idPortA = "01J000000000000000000000A1"
	idPortB = "01J000000000000000000000B1"
)

func portRows(t *testing.T) (LinksDesired, *Links) {
	return linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], idPortA, map[string]any{"name": "eth0", "default-name": "eth0"}))
		b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], idPortB, map[string]any{"name": "eth1", "default-name": "eth1"}))
	})
}

func twoPorts(swapped bool) *LinksActual {
	nameA, nameB := "eth0", "eth1"
	idxA, idxB := 1, 2
	if swapped {
		nameA, nameB = "eth1", "eth0"
	}
	mk := func(name, mac string, idx int) LinkInfo {
		return LinkInfo{Index: idx, Name: name, Kind: "ethernet", MTU: 1500, Up: true, MAC: mac, PermMAC: mac}
	}
	a := &LinksActual{Links: map[string]LinkInfo{}, Eth: map[string]EthInfo{}, Owned: map[string]OwnedLink{}, Tables: map[string][]VLANEntry{},
		FDB: map[string][]string{}, Ports: map[string]string{"02:00:00:00:00:0a": "eth0", "02:00:00:00:00:0b": "eth1"}, Unbound: map[string]string{}}
	a.Links[nameA] = mk(nameA, "02:00:00:00:00:0a", idxA)
	a.Links[nameB] = mk(nameB, "02:00:00:00:00:0b", idxB)
	return a
}

// Two ports whose kernel names swapped between boots are each given their own row's
// name: the planner moves the holder aside and the apply finds each by index. Control: ports in
// the order they were first seen plan nothing.
func TestPortsWhoseNamesSwappedAreRenamedNotRefused(t *testing.T) {
	d, s := portRows(t)
	if ops := s.Plan(d, twoPorts(false)); len(ops) != 0 {
		t.Fatalf("ports as first seen plan %+v", ops)
	}
	a := twoPorts(true)
	ops := s.Plan(d, a)
	renames := 0
	for _, op := range ops {
		if op.Kind == "conflict" {
			t.Fatalf("swapped names are a conflict: %s", op.Detail)
		}
		la := op.Data.(linkAction)
		for _, c := range la.Changes {
			if c.What == "name" {
				renames++
				if !c.Park {
					t.Errorf("%s: a rename onto a held name is not marked to move the holder", la.Spec.Name)
				}
			}
		}
	}
	if renames != 2 {
		t.Fatalf("%d renames, want 2: %+v", renames, ops)
	}
	if err := s.Check(nil, ops); err != nil {
		t.Fatalf("Check refuses: %v", err)
	}
}

// A-3400: a port with no row carries no configuration, so the row's port takes its name
// and it is moved aside. Boot 1 of a card added: the new card N is unbound and moved aside; boot 2: it
// is on record under its spare name, has no row, and is moved aside again.
func TestARowTakesTheNameOfAPortWithNoRow(t *testing.T) {
	d, s := linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], idPortA, map[string]any{"name": "eth0", "default-name": "eth0"}))
	})
	check := func(label string, a *LinksActual) {
		t.Helper()
		ops := s.Plan(d, a)
		if len(ops) != 1 || ops[0].Kind == "conflict" {
			t.Fatalf("%s: want one rename, got %+v", label, ops)
		}
		la := ops[0].Data.(linkAction)
		if len(la.Changes) != 1 || la.Changes[0].What != "name" || !la.Changes[0].Park {
			t.Fatalf("%s: the rename does not move the holder aside: %+v", label, la.Changes)
		}
		if err := s.Check(nil, ops); err != nil {
			t.Fatalf("%s: Check refuses: %v", label, err)
		}
	}
	// The kernel names the ports the other way round and B has no row and is bound to eth1.
	check("a port with no row, names swapped", twoPorts(true))
	// Boot 2 of a card added: N is on record under its spare name and has no row.
	a := twoPorts(true)
	a.Ports["02:00:00:00:00:0b"] = sparePortName(1)
	check("a parked new card, second boot", a)
	// Verify says the move before it is made.
	got := verifyLinks(&d, a)
	moved := false
	for _, dr := range got {
		if dr.Field == "name" && strings.Contains(dr.Got, "moved aside to "+sparePortName(a.Links["eth0"].Index)) {
			moved = true
		}
	}
	if !moved {
		t.Errorf("Verify does not say the port with no row is moved: %+v", got)
	}
}

// The control for the move above is a holder that is not a physical port, which stays
// refused: a name held by a bridge is never taken. Without the move a bare port also plans one rename.
func TestARowCannotTakeANameFromWhatIsNotAPort(t *testing.T) {
	d, s := linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], idPortA, map[string]any{"name": "eth0", "default-name": "eth0"}))
	})
	a := twoPorts(true) // A is eth1; B is eth0
	b := a.Links["eth0"]
	b.Kind = "bridge" // what holds the name is a bridge now, not a port
	b.PermMAC = ""
	a.Links["eth0"] = b
	delete(a.Ports, "02:00:00:00:00:0b")
	ops := s.Plan(d, a)
	if len(ops) != 1 || ops[0].Kind != "conflict" {
		t.Fatalf("want one conflict, got %+v", ops)
	}
	// A USB tether holding the name is not a port either.
	a = twoPorts(true)
	b = a.Links["eth0"]
	b.USB = &USBInfo{}
	a.Links["eth0"] = b
	ops = s.Plan(d, a)
	if len(ops) != 1 || ops[0].Kind != "conflict" {
		t.Fatalf("a tether's name was taken: %+v", ops)
	}
}

// A new card is given a name of its own at once, so a row can reach it.
func TestSparePortNameIsReserved(t *testing.T) {
	if got := sparePortName(7); got != "fwp7" {
		t.Fatalf("sparePortName = %q", got)
	}
}

// Case 2: a name bound to a port that is here is not bound a second time, and the row
// finds the same port on every call.
func TestOneNameIsOnePort(t *testing.T) {
	a := twoPorts(true)
	// The old record has both addresses on eth0, as the old code made it.
	a.Ports["02:00:00:00:00:0b"] = "eth0"
	seen := map[string]int{}
	for i := 0; i < 200; i++ {
		l, ok := a.port("eth0", "eth0")
		if !ok {
			t.Fatal("no port")
		}
		seen[l.PermMAC]++
	}
	if len(seen) != 1 || seen["02:00:00:00:00:0b"] != 200 {
		t.Errorf("a row was given more than one port, or not the one already called that: %v", seen)
	}
	if h := presentHolder(a.Ports, a.Links, "eth0", "02:00:00:00:00:0c"); h == "" {
		t.Error("a present port bound to the name is not seen as its holder")
	}
	// Control: the holder is gone (a replaced card), so the name can be bound again.
	delete(a.Links, "eth1")
	delete(a.Links, "eth0")
	if h := presentHolder(a.Ports, a.Links, "eth0", "02:00:00:00:00:0c"); h != "" {
		t.Errorf("an absent port still holds the name: %s", h)
	}
}

// A port bound under a spare name that no row stands for is said on every pass, with the way to give it a
// row. Controls: ports as first seen say nothing, and the same port with a row says nothing.
func TestSparePortWithNoRowIsSaid(t *testing.T) {
	d, _ := portRows(t)
	a := twoPorts(false)
	if got := verifyLinks(&d, a); len(got) != 0 {
		t.Fatalf("control: %+v", got)
	}
	a.Links["eth2"] = LinkInfo{Index: 3, Name: "eth2", Kind: "ethernet", MTU: 1500, MAC: "02:00:00:00:00:0c", PermMAC: "02:00:00:00:00:0c"}
	a.Ports["02:00:00:00:00:0c"] = "eth2" // an ordinary port with no row is not said
	if got := verifyLinks(&d, a); len(got) != 0 {
		t.Fatalf("a port with no row, under its own name, is said: %+v", got)
	}
	for pass := 0; pass < 3; pass++ { // every pass, not once
		a.Ports["02:00:00:00:00:0c"] = sparePortName(3)
		got := verifyLinks(&d, a)
		if len(got) != 1 || got[0].MustHold || !strings.Contains(got[0].Got, "bound as fwp3") || !strings.Contains(got[0].Got, "default-name") {
			t.Fatalf("pass %d: a spare-named port with no row is not said, or is said as a failure: %+v", pass, got)
		}
	}
	d2, _ := linksFor(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], idPortA, map[string]any{"name": "eth0", "default-name": "eth0"}))
		b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], idPortB, map[string]any{"name": "eth1", "default-name": "eth1"}))
		b.Put("/interface/ethernet", row(t, o["/interface/ethernet"], "01J000000000000000000000C1", map[string]any{"default-name": "fwp3"}))
	})
	for _, dr := range verifyLinks(&d2, a) {
		if dr.Field == "default-name" {
			t.Errorf("a spare-named port that has a row is still said to have none: %+v", dr)
		}
	}
}

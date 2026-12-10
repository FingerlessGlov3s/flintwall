package netdev

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

// The time an address is recorded at keeps the clock's monotonic reading while the core runs,
// so a step of the wall clock doesn't make an ended lifetime live again. Control: an address inside its
// lifetime is not expired, one past it is.
func TestAddressLifetimeKeepsTheMonotonicReading(t *testing.T) {
	x := AddrSpec{Addr: "2001:db8:1::10/64", Iface: "eth0", Preferred: 30, Valid: 60}
	links := map[string]LinkInfo{"eth0": {Index: 2, Name: "eth0", MTU: 1500, Up: true}}
	ops := []recon.Op{{Kind: "create", Data: addrAction{Do: "add", Spec: x}}}
	at := time.Now()
	got := addrsToOwn(ops, links, at, "b1", 0)[x.Key()]
	if !strings.Contains(got.At.String(), "m=") {
		t.Fatalf("the recorded time lost its monotonic reading: %v", got.At)
	}
	a := &AddrsActual{Owned: map[string]OwnedAddr{x.Key(): got}, Ifaces: map[string]IfState{"eth0": {}}, Boot: "b1"}
	a.Now = at.Add(30 * time.Second)
	if expired(&x, a) {
		t.Error("inside its lifetime, the address reads as expired")
	}
	a.Now = at.Add(61 * time.Second)
	if !expired(&x, a) {
		t.Error("past its lifetime, the address does not read as expired")
	}
}

// A-4084: after a restart of the core inside one boot the record comes from the file with no
// monotonic reading, and the boot clock it carries is what judges the lifetime, so a step of the wall clock
// still does not end it. Both families. Controls: the same record read with the boot clock past the lifetime is
// expired, and a record from another boot is not judged at all.
func TestAddressLifetimeSurvivesARestartOfTheCoreAndAStepOfTheClock(t *testing.T) {
	for _, addr := range []string{"192.0.2.10/24", "2001:db8:1::10/64"} {
		x := AddrSpec{Addr: addr, Iface: "eth0", Preferred: 30, Valid: 60}
		links := map[string]LinkInfo{"eth0": {Index: 2, Name: "eth0", MTU: 1500, Up: true}}
		ops := []recon.Op{{Kind: "create", Data: addrAction{Do: "add", Spec: x}}}
		at := time.Now()
		rec := addrsToOwn(ops, links, at, "b1", 1000)[x.Key()]
		// Through the file: no monotonic reading is kept.
		b, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		var back OwnedAddr
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(back.At.String(), "m=") {
			t.Fatal("the test's record kept a monotonic reading: it does not stand for a restart")
		}
		// 30 seconds passed by the boot clock, and the wall clock was stepped two hours forward as well.
		a := &AddrsActual{Owned: map[string]OwnedAddr{x.Key(): back}, Ifaces: map[string]IfState{"eth0": {}}, Boot: "b1",
			Now: at.Round(0).Add(2*time.Hour + 30*time.Second), BootClock: 1030}
		if expired(&x, a) {
			t.Errorf("%s: a step of the wall clock after a restart ended a lifetime of 60 seconds after 30", addr)
		}
		a.BootClock = 1061
		if !expired(&x, a) {
			t.Errorf("%s: control: 61 seconds by the boot clock did not end it", addr)
		}
		a.Boot, a.BootClock = "b2", 5
		if expired(&x, a) {
			t.Errorf("%s: a record from another boot was judged", addr)
		}
	}
}

// A renewed lease's lifetimes are compared by what is left, on the boot clock too: a step of the wall clock after
// a restart does not make a renewal look moved. Control: a renewal that really moved the end is written.
func TestRefreshedLifetimeComparesByTheBootClock(t *testing.T) {
	x := &AddrSpec{Addr: "192.0.2.20/24", Iface: "eth0", Refresh: true, Preferred: 1800, Valid: 3600}
	o := OwnedAddr{Preferred: 1800, Valid: 3600, At: time.Now().Round(0), Boot: "b1", BootClock: 100}
	// The same address, nothing renewed, 100 s on by the boot clock: what is left is 3500, not 3600.
	a := &AddrsActual{Boot: "b1", BootClock: 200, Now: o.At.Add(3 * time.Hour)}
	if !lifetimesDiffer(o, x, o.since(a)) {
		t.Error("100 seconds gone and a lease offered at its full length is not a renewal")
	}
	x2 := *x
	x2.Valid, x2.Preferred = 3500, 1700
	if lifetimesDiffer(o, &x2, o.since(a)) {
		t.Error("a step of the wall clock made an unchanged lease look renewed")
	}
}

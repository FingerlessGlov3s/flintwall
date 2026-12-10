package kaddr

import (
	"errors"
	"net/netip"
	"testing"

	"flintwall.org/flintwall/internal/schema/liveaddr"
)

func TestTentativeAndFailedAddressesAreNotHeld(t *testing.T) {
	if !held(0x80) { // a permanent address
		t.Error("a permanent address is not held")
	}
	for name, f := range map[string]int{"tentative": flagTentative, "dadfailed": flagDADFailed, "both": flagTentative | flagDADFailed} {
		if held(f) {
			t.Errorf("a %s address is held", name)
		}
	}
}

// A failed read keeps the last good answer; the control is a good read, which replaces it, and an
// interface that never had one, which is nil.
func TestAFailedReadKeepsTheLastGoodAnswer(t *testing.T) {
	good := []liveaddr.KernelAddr{{Addr: netip.MustParseAddr("2001:db8::1"), Bits: 64, Global: true}}
	next := []liveaddr.KernelAddr{{Addr: netip.MustParseAddr("2001:db8::2"), Bits: 64, Global: true}}
	var fail bool
	read := func(a []liveaddr.KernelAddr) func(string) ([]liveaddr.KernelAddr, error) {
		return func(string) ([]liveaddr.KernelAddr, error) {
			if fail {
				return nil, errors.New("read failed")
			}
			return a, nil
		}
	}
	if got := kept("kt0", read(good)); len(got) != 1 || got[0].Addr != good[0].Addr {
		t.Fatalf("a good read: %v", got)
	}
	fail = true
	if got := kept("kt0", read(good)); len(got) != 1 || got[0].Addr != good[0].Addr {
		t.Errorf("a failed read lost the addresses: %v", got)
	}
	if got := kept("kt-new", read(good)); got != nil {
		t.Errorf("an interface never read answered %v", got)
	}
	fail = false
	if got := kept("kt0", read(next)); len(got) != 1 || got[0].Addr != next[0].Addr {
		t.Errorf("a good read did not replace the kept answer: %v", got)
	}
	if got := kept("kt0", func(string) ([]liveaddr.KernelAddr, error) { return nil, nil }); len(got) != 0 {
		t.Errorf("a good read of no addresses kept %v", got)
	}
}

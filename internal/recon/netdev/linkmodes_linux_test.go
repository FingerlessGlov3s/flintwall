//go:build linux

package netdev

import (
	"slices"
	"testing"
)

const (
	bitPause     = 13
	bitAsym      = 14
	bitFibre     = 10
	bitFECRS     = 50
	bit25GCR     = 31
	bit400GKR4   = 85
	bitFutureMax = 125 // a bit a later kernel adds
)

func words(n int, bits ...int) []uint32 {
	w := make([]uint32, n)
	for _, b := range bits {
		w[b/32] |= 1 << (b % 32)
	}
	return w
}

func TestAdvertiseMaskKeepsWhatIsNotASpeed(t *testing.T) {
	cur := words(4, 0, 5, bitPause, bitAsym, bitFibre, bitFECRS, autonegBit, bit25GCR, bitFutureMax)
	got, err := advertiseMask(cur, []string{"1G-baseT-full", "25G-baseCR-full", "400G-baseKR4-full"})
	if err != nil {
		t.Fatal(err)
	}
	want := words(4, 5, bit25GCR, bit400GKR4, bitPause, bitAsym, bitFibre, bitFECRS, autonegBit)
	if !slices.Equal(got, want) {
		t.Fatalf("mask %x, want %x", got, want)
	}
	// Positive control: the old table could not name 25G or 400G at all, so the mask had neither.
	if got[bit25GCR/32]&(1<<(bit25GCR%32)) == 0 || got[bit400GKR4/32]&(1<<(bit400GKR4%32)) == 0 {
		t.Error("a mode above 10G is not in the mask")
	}
}

func TestAdvertiseMaskRefusesWhatItCannotSay(t *testing.T) {
	for _, c := range []struct {
		name  string
		words int
		mode  string
	}{
		{"unknown name", 4, "7G-baseT-full"},
		{"an old name in the wrong form", 4, "1G-baseT"},
		{"a mode past this driver's bitmap", 1, "400G-baseKR4-full"},
	} {
		if _, err := advertiseMask(words(c.words), []string{c.mode}); err == nil {
			t.Errorf("%s: %q was accepted", c.name, c.mode)
		}
	}
}

func TestModeNamesShowEveryBitSet(t *testing.T) {
	got := modeNames(words(4, 1, bit25GCR, bit400GKR4, bitPause, bitAsym, autonegBit, bitFibre, bitFutureMax, 121))
	want := []string{"10M-baseT-full", "25G-baseCR-full", "400G-baseKR4-full", "unknown-mode-bit-121", "unknown-mode-bit-125"}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("names %v, want %v", got, want)
	}
	// Nothing set, nothing shown.
	if got := modeNames(words(4)); len(got) != 0 {
		t.Errorf("an empty mask gave %v", got)
	}
}

// The case the finding gives: a port advertising 25G modes that the row meant to leave out is a
// difference, where before the diff could not see the extra modes.
func TestAdvertisedModesTheRowLeavesOutAreADifference(t *testing.T) {
	adv := modeNames(words(4, 19, bit25GCR))
	if sameSet([]string{"10G-baseKR-full"}, adv) {
		t.Fatal("the diff sees no difference while the NIC also advertises 25G")
	}
	if !sameSet([]string{"10G-baseKR-full", "25G-baseCR-full"}, adv) {
		t.Fatal("the same set is a difference")
	}
}

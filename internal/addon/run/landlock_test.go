//go:build linux

package run

import (
	"strings"
	"testing"
)

// ADDON-LL-1 (A-1331): the runner refuses to start an addon on a kernel below Landlock ABI 6, with
// the ABI found in the reason (which the supervisor turns into the addon's "not started" alarm),
// before it touches anything. ABI 7 is the control and gets past the check (and then fails at the
// host, which this test leaves nil, so only the refusal text is compared).
func TestStartRefusedBelowLandlockABI6(t *testing.T) {
	for _, abi := range []int{0, 5} {
		r := New(Options{LandlockABI: func() int { return abi }})
		err := r.start(&proc{name: "demo"})
		if err == nil || !strings.Contains(err.Error(), "Landlock") || !strings.Contains(err.Error(), "needs ABI 6") {
			t.Fatalf("ABI %d: %v", abi, err)
		}
	}
	if err := New(Options{LandlockABI: func() int { return 7 }}).landlockCheck(); err != nil {
		t.Fatalf("ABI 7 (the control): %v", err)
	}
}

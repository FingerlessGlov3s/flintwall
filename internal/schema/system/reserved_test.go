package system_test

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema/system"
)

// A-2378: flintiperf is an account the image makes, so a user can't take its name. The control is a
// name the list always had.
func TestImageAccountsAreReservedNames(t *testing.T) {
	for _, n := range []string{"flintauth", "flintiperf"} {
		if !slices.Contains(system.Reserved, n) {
			t.Errorf("%s can be taken as a user's name", n)
		}
	}
	if slices.Contains(system.Reserved, "alice") {
		t.Error("an ordinary name is reserved")
	}
}

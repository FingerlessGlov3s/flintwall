package update

import (
	"testing"

	"flintwall.org/flintwall/internal/schema/routing"
)

// The updater's rules lie inside the band the routing schema sets aside for it: the
// blocker, every table's lookup and the closing unreachable.
func TestViaRulesStayInTheUpdatersBand(t *testing.T) {
	if viaPrefBlocker < routing.UpdaterPrefLo {
		t.Errorf("the blocker at %d is below the band", viaPrefBlocker)
	}
	if last := viaPrefBase + viaMaxTable; last > routing.UpdaterPrefHi {
		t.Errorf("the last rule at %d is above the band's %d", last, routing.UpdaterPrefHi)
	}
	if viaPrefBase <= viaPrefBlocker {
		t.Errorf("the lookups at %d have to follow the blocker at %d", viaPrefBase, viaPrefBlocker)
	}
}

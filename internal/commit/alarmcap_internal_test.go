package commit

import (
	"fmt"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// With more alerts of one family than the cap, the ones already raised keep their places (so a new name that
// sorts first cannot push one out), and the kinds left out are returned, so the engine does not clear an alarm
// whose condition still stands. The control is a family under the cap, which loses nothing.
func TestCapAlertsKeepsWhatIsRaisedAndSaysWhatItLeftOut(t *testing.T) {
	want := map[string]recon.Alert{}
	raised := map[string]bool{}
	for i := 0; i < 40; i++ {
		k := fmt.Sprintf("zz-x:%02d", i)
		want[k] = recon.Alert{Kind: k}
		if i >= 8 {
			raised[k] = true
		}
	}
	left := capAlerts(want, raised)
	if len(left) != 8 {
		t.Fatalf("left out %d kinds, want 8: %v", len(left), left)
	}
	for i := 0; i < 8; i++ {
		k := fmt.Sprintf("zz-x:%02d", i)
		if !left[k] {
			t.Errorf("%s is raised nowhere and was not said to be left out", k)
		}
		if _, still := want[k]; still {
			t.Errorf("%s was kept though it was not raised before and the family is over the cap", k)
		}
	}
	for i := 8; i < 40; i++ {
		if _, ok := want[fmt.Sprintf("zz-x:%02d", i)]; !ok {
			t.Errorf("zz-x:%02d stood and was pushed out", i)
		}
	}
	if _, ok := want["alarm-capped:zz-x"]; !ok {
		t.Error("nothing says some were left out")
	}
	small := map[string]recon.Alert{"zz-y:a": {Kind: "zz-y:a"}, "zz-y:b": {Kind: "zz-y:b"}}
	if left := capAlerts(small, nil); len(left) != 0 || len(small) != 2 {
		t.Errorf("a family under the cap lost %v / kept %d", left, len(small))
	}
}

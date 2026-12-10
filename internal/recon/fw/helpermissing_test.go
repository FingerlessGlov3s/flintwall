package fw

import (
	"context"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// On a sealed box where a helper module did not load at boot, a commit that uses no helper is
// not refused, nothing tries to load it, and the alarm names the module. A commit with a helper row of
// that type is refused, as before, and Verify fails a commit only for a module a row needs.
// Control: on a box that is not sealed, the load is planned for both.
func TestMissingHelperModuleRefusesOnlyWhoNeedsIt(t *testing.T) {
	zones := []map[string]any{{"name": "LAN", "interfaces": []string{"lan0"}}}
	plain := effectiveOf(t, map[string][]map[string]any{fwschema.ZonePath: zones})
	withFTP := effectiveOf(t, map[string][]map[string]any{fwschema.ZonePath: zones, fwschema.HelperPath: {{"name": "ftp1", "type": "ftp"}}})
	h := NewHelpers()
	h.SysModule = t.TempDir() // no module is loaded
	for _, tc := range []struct {
		name    string
		e       *schema.Effective
		sealed  bool
		refused bool
	}{
		{"sealed, no helper row", plain, true, false},
		{"sealed, a ftp helper row", withFTP, true, true},
		{"control: not sealed, no helper row", plain, false, false},
		{"control: not sealed, a ftp helper row", withFTP, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.Sealed = func() bool { return tc.sealed }
			d, err := h.Desired(tc.e)
			if err != nil {
				t.Fatal(err)
			}
			a, _ := h.Actual(context.Background())
			ops := h.Plan(d, a)
			err = h.Check(context.Background(), ops)
			if (err != nil) != tc.refused {
				t.Errorf("Check: %v, want refused %v", err, tc.refused)
			}
			if tc.refused && (!strings.Contains(err.Error(), "nf_conntrack_ftp") || strings.Contains(err.Error(), "nf_conntrack_sip")) {
				t.Errorf("the refusal names the wrong modules: %v", err)
			}
			loads := 0
			for _, o := range ops {
				if o.Kind == "load" || o.Kind == "load-spare" {
					loads++
				}
			}
			if tc.sealed && !tc.refused && loads != 0 {
				t.Errorf("%d loads planned on a sealed box for modules no row needs", loads)
			}
			if !tc.sealed && loads == 0 {
				t.Error("control: nothing is planned to load on a box that can")
			}
			// To the end of a commit: Verify, after an apply that loaded nothing, holds the commit only
			// for a module a row needs; a spare one on a sealed box is the alarm's alone, and elsewhere a
			// drift a pass repairs, never one that must hold.
			mustHold, spare := 0, 0
			for _, dr := range h.Verify(context.Background(), d) {
				if dr.MustHold {
					mustHold++
					if !strings.HasSuffix(dr.Object, "_ftp") {
						t.Errorf("a must-hold drift for a module no row needs: %+v", dr)
					}
				} else {
					spare++
				}
			}
			if wantHold := tc.e == withFTP; (mustHold > 0) != wantHold {
				t.Errorf("Verify: %d must-hold drifts, want some %v", mustHold, wantHold)
			}
			if tc.sealed && spare != 0 {
				t.Errorf("Verify on a sealed box reports %d spare modules as drift", spare)
			}
			if !tc.sealed && spare == 0 {
				t.Error("control: a spare module not loaded on a box that can load it is not even a drift")
			}
			alerted := false
			for _, al := range h.Alerts(context.Background(), d) {
				if strings.HasPrefix(al.Kind, "helper-module-missing:nf_conntrack_sip") {
					alerted = true
				}
			}
			if alerted != tc.sealed {
				t.Errorf("alarm raised %v, want %v", alerted, tc.sealed)
			}
		})
	}
}

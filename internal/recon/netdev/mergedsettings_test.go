package netdev

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema/routing"
)

// The validator refuses rows of one key that differ in a setting the merged route takes
// once. Every number metric Desired reads has to be in that list, or two rows could disagree with no
// error and the first row's value would win.
func TestMergedSettingsCoverWhatDesiredReads(t *testing.T) {
	for _, m := range metricFields {
		if !slices.Contains(routing.MergedSettings, m.field) {
			t.Errorf("%s is read from one row of a merged route and the validator doesn't make rows agree on it", m.field)
		}
	}
	for _, f := range []string{"quickack", "fastopen-no-cookie", "ecn", "ha-role", "scope", "target-scope", "kernel-scope", "route-pref", "expires", "realm", "congctl", "mtu-lock", "pref-src", "mtu", "advmss", "onlink"} {
		if !slices.Contains(routing.MergedSettings, f) {
			t.Errorf("%s is missing from the merged settings", f)
		}
	}
	// Each name is a field of the route object, so a rename can't leave a dead entry.
	for _, f := range routing.MergedSettings {
		if routing.Route4.Field(f) == nil && routing.Route6.Field(f) == nil {
			t.Errorf("%s is not a route field", f)
		}
	}
}

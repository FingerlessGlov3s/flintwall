package fw

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// A hostname's alias-hostname-failed alarm goes when its alias, or its entry row, is disabled, as
// the name is no longer looked up. Control: the same name with its rows enabled keeps the alarm.
func TestAHostnameAlarmGoesWhenItsRowIsDisabled(t *testing.T) {
	lookup := func(context.Context, string, string) ([]netip.Addr, error) { return nil, errors.New("no resolver") }
	for _, tc := range []struct {
		name string
		off  map[string][]map[string]any
	}{
		{"alias disabled", map[string][]map[string]any{fwschema.AliasPath: {{"name": "blocked", "type": "host", "entries": []string{"gone.example.test"}, "disabled": true}}}},
		{"entry row disabled", map[string][]map[string]any{fwschema.AliasPath: {{"name": "blocked", "type": "host"}},
			fwschema.EntryPath: {{"alias": "blocked", "address": "gone.example.test", "disabled": true}}}},
		{"control: enabled", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := New(Options{Root: t.TempDir(), Lookup: lookup, Now: time.Now})
			if err != nil {
				t.Fatal(err)
			}
			on := map[string][]map[string]any{fwschema.AliasPath: {{"name": "blocked", "type": "host", "entries": []string{"gone.example.test"}}}}
			if strings.Contains(tc.name, "entry") {
				on = map[string][]map[string]any{fwschema.AliasPath: {{"name": "blocked", "type": "host"}},
					fwschema.EntryPath: {{"alias": "blocked", "address": "gone.example.test"}}}
			}
			alarmed := func() bool {
				for _, a := range f.Aliases.Alerts() {
					if a.Kind == "alias-hostname-failed:gone.example.test" {
						return true
					}
				}
				return false
			}
			f.Aliases.Refresh(context.Background(), effectiveOf(t, on).Config, func() {})
			deadline := time.Now().Add(5 * time.Second)
			for !alarmed() {
				if time.Now().After(deadline) {
					t.Fatalf("the failed name raised no alarm: %v", f.Aliases.Alerts())
				}
				time.Sleep(5 * time.Millisecond)
			}
			next := on
			if tc.off != nil {
				next = tc.off
			}
			f.Aliases.Refresh(context.Background(), effectiveOf(t, next).Config, func() {})
			if got := alarmed(); got != (tc.off == nil) {
				t.Errorf("after the refresh the alarm stands %v, want %v", got, tc.off == nil)
			}
		})
	}
}

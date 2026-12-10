package netdev

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A name that once learned a default stays on record while it can come back, and goes when
// it can't: its link is gone and nothing in the config names it.
func TestLearnedWANStaysOnlyWhileItCanComeBack(t *testing.T) {
	for _, c := range []struct {
		name  string
		here  bool
		ra    string
		named bool
		stays bool
	}{
		{"a dead WAN whose row is still there", false, "", true, true},
		{"a removed or renamed interface", false, "", false, false},
		{"its link is here and it still learns", true, "2", false, true},
		{"its link is here and accept_ra is off", true, "0", true, false},
		{"its link is here, accept_ra unreadable", true, "", true, true},
	} {
		if got := learnedStays(c.here, c.ra, c.named); got != c.stays {
			t.Errorf("%s: %v, want %v", c.name, got, c.stays)
		}
	}
}

func TestConfigInterfaceNames(t *testing.T) {
	e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
		b.Put("/interface/vlan", row(t, o["/interface/vlan"], idVLAN, map[string]any{"name": "wan.20", "vlan-id": 20, "parent": "eth0"}))
		b.Put("/ip/settings/interface", row(t, o["/ip/settings/interface"], "01J00000000000000000000031", map[string]any{"interface": "eth7"}))
	})
	got := configInterfaceNames(e.Config)
	for _, n := range []string{"wan.20", "eth7"} {
		if !got[n] {
			t.Errorf("%s is named by a row and is not in %v", n, got)
		}
	}
	if got["old-wan"] {
		t.Errorf("control: %v", got)
	}
}

package dhcp

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// The client windows' actions: Renew is the primary button and asks nothing, Release is in the More menu and asks
// (A-5380). The web UI and the CLI help both read these declarations.
func TestDHCPClientActions(t *testing.T) {
	for _, o := range []schema.Object{DHCP4Client, DHCP6Client} {
		var renew, release *schema.Action
		for i := range o.Actions {
			switch o.Actions[i].Name {
			case "renew":
				renew = &o.Actions[i]
			case "release":
				release = &o.Actions[i]
			}
		}
		if renew == nil || release == nil {
			t.Fatalf("%s: renew and release are both declared", o.Path)
		}
		if !renew.Primary || renew.Impact != "" {
			t.Errorf("%s renew: primary %v impact %q, want a primary that disrupts nothing", o.Path, renew.Primary, renew.Impact)
		}
		// Control: release is not the button and still asks.
		if release.Primary || release.Impact != schema.ImpactDisrupts {
			t.Errorf("%s release: primary %v impact %q, want no primary and disrupts", o.Path, release.Primary, release.Impact)
		}
	}
}

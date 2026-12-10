//go:build !linux

package netdev

import (
	"context"
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// Where the kernel's state cannot be read (here, the build has no kernel to read), an alerting subsystem
// does not say "nothing is wrong": it holds the alarms it raised before, so the engine does not clear them and raise
// them again at the next good pass. On Linux the same code runs against a read that works, which the lab tests cover.
func TestAnUnreadKernelHoldsTheAlarmsThatStand(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name   string
		alerts []recon.Alert
		hold   string
	}{
		{"addresses", (&Addresses{}).Alerts(ctx, AddrsDesired{}), "ipv6-mtu:"},
		{"addresses", (&Addresses{}).Alerts(ctx, AddrsDesired{}), "dad-failed:"},
		{"sysctl", (&SysctlGlobal{}).Alerts(ctx, Values{}), "sysctl-missing"},
		{"tether", (&Links{}).Alerts(ctx, LinksDesired{Links: []LinkSpec{{Name: "lte0", Up: true, Tether: &TetherSpec{}}}}), "usb-tether-missing:"},
		{"tether", (&Links{}).Alerts(ctx, LinksDesired{Links: []LinkSpec{{Name: "lte0", Up: true, Tether: &TetherSpec{}}}}), "iphone-not-paired:"},
	} {
		var holds []string
		for _, a := range c.alerts {
			if a.Kind != "" {
				t.Errorf("%s: an unread kernel raised %q", c.name, a.Kind)
			}
			holds = append(holds, a.Hold...)
		}
		if !slices.Contains(holds, c.hold) {
			t.Errorf("%s: an unread kernel holds %v, not %q", c.name, holds, c.hold)
		}
	}
}

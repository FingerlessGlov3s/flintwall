package netdev

import (
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// An /ip/settings/interface row for a PPP session's interface, here for its return path, leaves
// router advertisements as the client has them: accept_ra 2, a learned default and SLAAC. Without
// this, the row's own defaults turned them off, so a restarted L2TP session had no IPv6 address
// (T-MWAN-3). The controls: a row that sets them itself wins, and so does a client that turns
// them off. accept-ra 0 in a row is its default, stored as unset, so the client says that.
func TestPPPKeepsRouterAdvertisementsUnderASettingsRow(t *testing.T) {
	const (
		idClient = "01J0000000000000000000000A"
		idRow    = "01J0000000000000000000000B"
	)
	build := func(client, settings map[string]any) SysctlDesired {
		e := effective(t, func(b *schema.Builder, o map[string]*schema.Object) {
			c := map[string]any{"name": "l2tp0", "connect-to": "198.51.100.1", "user": "u"}
			for k, v := range client {
				c[k] = v
			}
			b.Put("/interface/l2tp-client", row(t, o["/interface/l2tp-client"], idClient, c))
			s := map[string]any{"interface": "l2tp0"}
			for k, v := range settings {
				s[k] = v
			}
			b.Put("/ipv6/settings/interface", row(t, o["/ipv6/settings/interface"], idRow, s))
		})
		return sysctlDesired(e)
	}
	for _, c := range []struct {
		name             string
		client, settings map[string]any
		ra, defrtr, auto string
	}{
		{"a row for the return path alone", nil, map[string]any{"return-path": "routes"}, "2", "1", "1"},
		{"a row that sets accept-ra 1, and the rest", nil, map[string]any{"accept-ra": "1", "accept-ra-defrtr": false, "autoconf": false}, "1", "0", "0"},
		{"a client that turns them off", map[string]any{"accept-ra": false, "ipv6-autoconf": false}, map[string]any{"return-path": "routes"}, "0", "1", "0"},
		{"a client with no learned default", map[string]any{"accept-ra-defrtr": false}, map[string]any{"return-path": "routes"}, "2", "0", "1"},
	} {
		v := build(c.client, c.settings).Rows["l2tp0"]
		if v["ipv6/conf/%s/accept_ra"] != c.ra || v["ipv6/conf/%s/accept_ra_defrtr"] != c.defrtr || v["ipv6/conf/%s/autoconf"] != c.auto {
			t.Errorf("%s: accept_ra %s, accept_ra_defrtr %s, autoconf %s; wanted %s, %s, %s", c.name,
				v["ipv6/conf/%s/accept_ra"], v["ipv6/conf/%s/accept_ra_defrtr"], v["ipv6/conf/%s/autoconf"], c.ra, c.defrtr, c.auto)
		}
	}
}

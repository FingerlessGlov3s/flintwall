//go:build linux

package nettest

// What TestEverySetting counts for the routing objects the lab pieces of TestEveryBGPRouters, TestEveryBGPConfederation
// and TestEveryOSPFAreas do not reach (the routing share of the read-back debt, A-2470). Each reason names the test that
// reads the field, or says why no daemon or kernel shows it. TestLinuxReasonsAreHonest holds the names to tests that exist.
func init() {
	coveredBy(map[string]string{
		"/routing/bgp/instance ha-router-id": "TestHABGPActiveOnlyRouterID: on a pair, FRR reads the BGP identifier of the active-only peers' sessions from the VIP, and it is another box's own id after a failover (the control) and 192.0.2.250 on either box once ha-router-id is set; IPv4 and IPv6. Needs the HA pair, which only the HA-capable net VM can run",
	})
}

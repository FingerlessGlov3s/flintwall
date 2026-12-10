package netdev

import (
	"fmt"
	"testing"
)

// T-MCP-19, A-5752: verify waits for a PPP client's interface, which pppd makes after a commit's apply, and for its
// settings. unsettled is what it waits for: a PPP client's interface with a settings row that the kernel does
// not have yet, or holds at other values. Controls: an interface that is not a PPP client's is never waited for,
// a PPP client's with no row (its client not running) is not waited for while missing, and one as wanted is
// settled.
func TestVerifyWaitsForAPPPClientsInterface(t *testing.T) {
	row := Values{"ipv4/conf/%s/arp_ignore": "1", "ipv6/conf/%s/accept_ra": "2", "ipv6/conf/%s/accept_ra_defrtr": "1", "ipv6/conf/%s/autoconf": "1"}
	d := &SysctlDesired{Default: Values{"ipv6/conf/%s/accept_ra": "0"}, Rows: map[string]Values{"l2tp0": row, "ppp0": row, "eth1": {"ipv6/conf/%s/accept_ra": "2"}},
		PPP: map[string]bool{"l2tp0": true, "ppp0": true, "ppp9": true}, HasV4: map[string]bool{}, Fixed: map[string]string{"l2tp0": "1", "ppp0": "1"}}
	held := func(v Values) IfaceValues { return IfaceValues{Exists: true, Values: v} }
	defaults := Values{"ipv4/conf/%s/arp_ignore": "0", "ipv6/conf/%s/accept_ra": "1", "ipv6/conf/%s/accept_ra_defrtr": "1", "ipv6/conf/%s/autoconf": "1"}
	for _, c := range []struct {
		name   string
		ifaces map[string]IfaceValues
		want   string
	}{
		{"l2tp0 not made yet", map[string]IfaceValues{"ppp0": held(row)}, "[l2tp0]"},
		{"l2tp0 made, at the kernel's defaults", map[string]IfaceValues{"ppp0": held(row), "l2tp0": held(defaults)}, "[l2tp0]"},
		{"both at the kernel's defaults", map[string]IfaceValues{"ppp0": held(defaults), "l2tp0": held(defaults)}, "[l2tp0 ppp0]"},
		{"both as wanted", map[string]IfaceValues{"ppp0": held(row), "l2tp0": held(row)}, "[]"},
		{"eth1 missing and at defaults is not a PPP client's", map[string]IfaceValues{"ppp0": held(row), "l2tp0": held(row)}, "[]"},
	} {
		if got := fmt.Sprint(d.unsettled(&SysctlActual{Ifaces: c.ifaces})); got != c.want {
			t.Errorf("%s: waits for %s, want %s", c.name, got, c.want)
		}
	}
}

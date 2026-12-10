package addon_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon/addon"
)

// A-781: the outbound status says what the chain lets out, a zone a line, with the kernel's
// interfaces: with the list empty, every interface of each granted zone; with it, only those listed,
// a zone none of whose interfaces is listed reaching nothing, and a listed interface that's missing
// or in no granted zone said to let nothing out.
func TestDescribeOutbound(t *testing.T) {
	zoneIfs := map[string][]string{"WAN": {"wan0", "wan1"}, "VPN": {"wg0"}, "LAN": {"lan0"}}
	here := func(n string) bool { return n != "wg0" }
	any := addon.DescribeOutbound("vpn", []string{"WAN", "VPN", "GONE"}, nil, zoneIfs, here)
	for _, want := range []string{"WAN: any of its interfaces: wan0, wan1", "VPN: any of its interfaces: wg0 (not on the box now", "GONE: no such zone"} {
		if !strings.Contains(any, want) {
			t.Errorf("no list: lacks %q:\n%s", want, any)
		}
	}
	if strings.Contains(any, "addon_vpn.iface") {
		t.Errorf("no list, but a drop for the list:\n%s", any)
	}
	listed := addon.DescribeOutbound("vpn", []string{"WAN", "VPN"}, []string{"wg0", "wan1", "lan0"}, zoneIfs, here)
	for _, want := range []string{"WAN: by wan1\n", "VPN: by wg0 (not on the box now", "lan0: in none of its outbound-zones", "addon_vpn.iface"} {
		if !strings.Contains(listed, want) {
			t.Errorf("listed: lacks %q:\n%s", want, listed)
		}
	}
	if strings.Contains(listed, "wan0") {
		t.Errorf("an interface not listed is shown as reachable:\n%s", listed)
	}
	if none := addon.DescribeOutbound("vpn", []string{"WAN"}, []string{"wg0"}, zoneIfs, here); !strings.Contains(none, "WAN: none of its interfaces is in outbound-interfaces, so nothing") {
		t.Errorf("a zone with nothing listed:\n%s", none)
	}
	if empty := addon.DescribeOutbound("vpn", nil, nil, zoneIfs, here); !strings.Contains(empty, "no outbound-zones") {
		t.Errorf("no zones:\n%s", empty)
	}
}

package ra

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A-3177: on a pair, the advertisements come from the IPv6 instance's link-local VIP
// (E-HA-7). With use-vmac that address is on the macvlan, and radvd sends only from an address its
// interface has, so radvd runs on the macvlan: the lab showed no advertisement at all on the parent.
// The expected file lines are written from the decision. Controls: the same pair without use-vmac
// (radvd on the parent), an ra-src-address that is not the VIP, and HA off.
func TestRAOnAVMACParentRunsOnTheMacvlan(t *testing.T) {
	rows := func(haOn, vmac bool, src string) []row {
		return []row{
			{"/system/ha", schema.SingletonID, map[string]any{"disabled": !haOn, "config-role": "primary"}},
			{"/system/ha/vrrp", "v6", map[string]any{"name": "lan6", "interface": "lan0", "virtual-router-id": 1,
				"virtual-address": []any{"fe80::1/64", "2001:db8:99:1::1/64"}, "use-vmac": vmac}},
			{"/ipv6/address", "a2", map[string]any{"address": "2001:db8:99:1::2/64", "interface": "lan0"}},
			ndRow(map[string]any{"ra-src-address": []any{src}}),
		}
	}
	conf := func(haOn, vmac bool, src string) string {
		e, s := world(t, t0, nil, rows(haOn, vmac, src)...)
		return Render(Build(e, s).Ifaces, t0)
	}
	if got := conf(true, true, "fe80::1"); !strings.Contains(got, "interface fwv1-6 {\n") || strings.Contains(got, "interface lan0") ||
		!strings.Contains(got, "AdvRASrcAddress {\n\t\tfe80::1;") || !strings.Contains(got, "prefix 2001:db8:99:1::/64") {
		t.Errorf("with use-vmac, radvd should run on fwv1-6 from fe80::1, with lan0's prefix:\n%s", got)
	}
	for _, c := range []struct {
		what       string
		haOn, vmac bool
		src        string
	}{{"control: no virtual MAC", true, false, "fe80::1"}, {"control: not the VIP", true, true, "fe80::9"}, {"control: HA off", false, true, "fe80::1"}} {
		if got := conf(c.haOn, c.vmac, c.src); !strings.Contains(got, "interface lan0 {\n") || strings.Contains(got, "fwv") {
			t.Errorf("%s: radvd should run on lan0:\n%s", c.what, got)
		}
	}
}

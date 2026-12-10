package kea

import (
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// M12-2: on an interface with a VIP, `self` is the VIP, so clients' gateway and servers move with
// the active box. The control: HA off, and it's the box's own address.
func TestSelfIsTheVIPOnAPair(t *testing.T) {
	ha := func(on bool) []rowSpec {
		return []rowSpec{
			{"/system/ha", map[string]any{"disabled": !on, "config-role": "primary"}},
			{"/system/ha/vrrp", map[string]any{"name": "lan4", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []any{"192.0.2.254/24"}}},
			{"/system/ha/vrrp", map[string]any{"name": "lan6", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []any{"fe80::1/64", "2001:db8:0:100::fe/64"}}},
		}
	}
	addrs := map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("192.0.2.1/24")}, {Prefix: netip.MustParsePrefix("2001:db8:0:100::1/64"), Static: true}}}
	for _, on := range []bool{true, false} {
		e := lan(t, ha(on)...)
		out, err := Compile(Input{Eff: e, Paths: paths(), Addrs: addrs})
		if err != nil {
			t.Fatal(err)
		}
		c4 := strings.ReplaceAll(string(out.Config4), " ", "")
		if on != strings.Contains(c4, `"data":"192.0.2.254"`) {
			t.Errorf("HA %v: the router option:\n%s", on, c4)
		}
		e6 := build(t, append(ha(on),
			rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": true, "dns-server": []any{"self"}}},
			rowSpec{"/ipv6/address", map[string]any{"address": "2001:db8:0:100::1/64", "interface": "lan0"}})...)
		out, err = Compile(Input{Eff: e6, Paths: paths(), Addrs: addrs})
		if err != nil {
			t.Fatal(err)
		}
		c6 := strings.ReplaceAll(string(out.Config6), " ", "")
		if on != strings.Contains(c6, "2001:db8:0:100::fe") || on == strings.Contains(c6, `"data":"2001:db8:0:100::1"`) {
			t.Errorf("HA %v: the DNS server option:\n%s", on, c6)
		}
	}
}

// On an HA pair the DHCP server's identity is the pair's, not the box's. DHCPv4 writes the VIP
// as option 54 where the network has one (an explicit server-identifier still wins), and DHCPv6 gives both
// boxes one server DUID worked out from what they share. The controls: HA off leaves option 54 to Kea
// (none written) and the configured DUID type (persisted), and a network with no VIP gets no option 54
// on a pair.
func TestServerIdentityIsThePairs(t *testing.T) {
	ha := func(on bool) []rowSpec {
		return []rowSpec{
			{"/system/ha", map[string]any{"disabled": !on, "config-role": "primary"}},
			{"/system/ha/vrrp", map[string]any{"name": "lan4", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []any{"192.0.2.254/24"}}},
			{"/system/ha/vrrp", map[string]any{"name": "lan6", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []any{"fe80::1/64", "2001:db8:0:100::fe/64"}}},
		}
	}
	addrs := map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("192.0.2.1/24")}, {Prefix: netip.MustParsePrefix("2001:db8:0:100::1/64"), Static: true}}}
	compile4 := func(rows ...rowSpec) string {
		out, err := Compile(Input{Eff: lan(t, rows...), Paths: paths(), Addrs: addrs})
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(out.Config4), " ", "")
	}
	if c := compile4(ha(true)...); !strings.Contains(c, `"data":"192.0.2.254","name":"dhcp-server-identifier"`) && !strings.Contains(c, `"name":"dhcp-server-identifier"`) {
		t.Errorf("on a pair, option 54 isn't the VIP:\n%s", c)
	} else if !strings.Contains(c, `"data":"192.0.2.254"`) {
		t.Errorf("option 54 isn't 192.0.2.254:\n%s", c)
	}
	if c := compile4(ha(false)...); strings.Contains(c, `"name":"dhcp-server-identifier"`) {
		t.Errorf("with HA off, option 54 is written:\n%s", c)
	}
	// Another network on the pair's interface, with no VIP in it, has none.
	noVIP := []rowSpec{
		{"/system/ha", map[string]any{"disabled": false, "config-role": "primary"}},
		{"/system/ha/vrrp", map[string]any{"name": "lan4", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []any{"198.51.100.254/24"}}},
	}
	if c := compile4(noVIP...); strings.Contains(c, `"name":"dhcp-server-identifier"`) {
		t.Errorf("a network with no VIP has option 54:\n%s", c)
	}
	// An explicit one wins.
	explicit := append([]rowSpec{
		{dhcpsrv.PoolPath, map[string]any{"name": "lanpool", "ranges": []any{"192.0.2.100-192.0.2.199"}}},
		{dhcpsrv.NetworkPath, map[string]any{"address": "192.0.2.0/24", "server-identifier": "192.0.2.9"}},
		{dhcpsrv.ServerPath, map[string]any{"name": "lan", "interface": "lan0", "address-pool": "lanpool", "lease-time": "1h"}},
		{"/ip/address", map[string]any{"address": "192.0.2.1/24", "interface": "lan0"}},
	}, ha(true)...)
	out, err := Compile(Input{Eff: build(t, explicit...), Paths: paths(), Addrs: addrs})
	if err != nil {
		t.Fatal(err)
	}
	if c := strings.Join(strings.Fields(string(out.Config4)), ""); !strings.Contains(c, `"data":"192.0.2.9","name":"dhcp-server-identifier"`) || strings.Contains(c, `"data":"192.0.2.254","name":"dhcp-server-identifier"`) {
		t.Errorf("an explicit server-identifier is not kept:\n%s", c)
	}

	duid := func(on bool, extra ...rowSpec) map[string]any {
		rows := append(ha(on), rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": true}},
			rowSpec{"/ipv6/address", map[string]any{"address": "2001:db8:0:100::1/64", "interface": "lan0"}})
		out, err := Compile(Input{Eff: build(t, append(rows, extra...)...), Paths: paths(), Addrs: addrs})
		if err != nil {
			t.Fatal(err)
		}
		return decode(t, out.Config6, "Dhcp6")["server-id"].(map[string]any)
	}
	on, off := duid(true), duid(false)
	if on["type"] != "EN" || on["persist"] != false || on["identifier"] == nil || on["enterprise-id"] != 32473.0 {
		t.Errorf("the pair's server DUID: %v", on)
	}
	if off["type"] != "LLT" || off["persist"] != true || off["identifier"] != nil {
		t.Errorf("with HA off the DUID is the configured, per-box one: %v", off)
	}
	// The same on the other box: it is worked out from what the two share, whatever else differs.
	if again := duid(true, rowSpec{"/ip/address", map[string]any{"address": "192.0.2.2/24", "interface": "lan0"}}); again["identifier"] != on["identifier"] {
		t.Errorf("the pair's DUID differs by box: %v and %v", on, again)
	}
}

// The pair's DHCPv6 server DUID is made from the virtual addresses in the config, not from the
// servers that compiled as running. The same config compiled with one served interface missing, with
// the row disabled, and with it present gives one DUID. The controls: HA off is still the per-box
// one, and a different virtual address gives a different DUID.
func TestPairDUIDDoesNotDependOnWhichInterfacesExist(t *testing.T) {
	rows := func(vip2 string, srv2 map[string]any) []rowSpec {
		return []rowSpec{
			{"/system/ha", map[string]any{"disabled": false, "config-role": "primary"}},
			{"/system/ha/vrrp", map[string]any{"name": "lan6a", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []any{"fe80::1/64", "2001:db8:0:100::fe/64"}}},
			{"/system/ha/vrrp", map[string]any{"name": "lan6b", "interface": "lan1", "virtual-router-id": 2, "virtual-address": []any{"fe80::2/64", vip2}}},
			{dhcpsrv.Server6Path, map[string]any{"name": "a", "interface": "lan0", "addresses": true}},
			{dhcpsrv.Server6Path, srv2},
			{"/ipv6/address", map[string]any{"address": "2001:db8:0:100::1/64", "interface": "lan0"}},
			{"/ipv6/address", map[string]any{"address": "2001:db8:0:200::1/64", "interface": "lan1"}},
		}
	}
	lan0 := []Addr{{Prefix: netip.MustParsePrefix("2001:db8:0:100::1/64"), Static: true}}
	lan1 := []Addr{{Prefix: netip.MustParsePrefix("2001:db8:0:200::1/64"), Static: true}}
	id := func(addrs map[string][]Addr, vip2 string, srv2 map[string]any) string {
		out, err := Compile(Input{Eff: build(t, rows(vip2, srv2)...), Paths: paths(), Addrs: addrs})
		if err != nil {
			t.Fatal(err)
		}
		sid := decode(t, out.Config6, "Dhcp6")["server-id"].(map[string]any)
		if sid["type"] != "EN" {
			t.Fatalf("not the pair's DUID: %v", sid)
		}
		s, _ := sid["identifier"].(string)
		return s
	}
	srv := map[string]any{"name": "b", "interface": "lan1", "addresses": true}
	both := id(map[string][]Addr{"lan0": lan0, "lan1": lan1}, "2001:db8:0:200::fe/64", srv)
	oneMissing := id(map[string][]Addr{"lan0": lan0}, "2001:db8:0:200::fe/64", srv)
	disabled := id(map[string][]Addr{"lan0": lan0, "lan1": lan1}, "2001:db8:0:200::fe/64", map[string]any{"name": "b", "interface": "lan1", "addresses": true, "disabled": true})
	if both == "" || oneMissing != both || disabled != both {
		t.Errorf("the DUID moved with the day: both %q, one interface missing %q, one row disabled %q", both, oneMissing, disabled)
	}
	if other := id(map[string][]Addr{"lan0": lan0, "lan1": lan1}, "2001:db8:0:200::fd/64", srv); other == both {
		t.Error("a different virtual address gives the same DUID")
	}
}

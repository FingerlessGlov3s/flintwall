package system_test

import (
	"flintwall.org/flintwall/internal/schema/ipfam"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/update/sign"
	"testing"

	"flintwall.org/flintwall/internal/schema/system"
)

// W-ADDON-1: a running addon serving a zone whose rpf is off is warned of; with rpf on the zone, or
// the addon disabled, it isn't (audit: "Spoofed sources").
func TestServedZoneNeedsASourceCheck(t *testing.T) {
	zone := func(rpf string) row {
		f := map[string]any{"name": "LAN", "interfaces": []any{"lan0"}}
		if rpf != "" {
			f["rpf"] = rpf
		}
		return row{"/firewall/zone", "01J0000000000000000000ZN01", f}
	}
	addon := func(disabled bool) row {
		return row{system.AddonPath, "01J0000000000000000000AD01", map[string]any{"name": "port-mapping", "disabled": disabled, "listen-zones": []any{"LAN"}}}
	}
	if !has(lint(t, zone(""), addon(false)), "W-ADDON-1") {
		t.Error("rpf off: no warning")
	}
	for name, rows := range map[string][]row{
		"rpf strict": {zone("strict"), addon(false)},
		"rpf loose":  {zone("loose"), addon(false)},
		"disabled":   {zone(""), addon(true)},
	} {
		if has(lint(t, rows...), "W-ADDON-1") {
			t.Errorf("%s: warned", name)
		}
	}
}

// E-ADDON-1 (A-720): listen-zones naming a zone tagged role=wan is refused, for any addon, and any
// number of zones may be WANs. The controls: the same zone untagged or role=internal isn't refused
// by E-ADDON-1, whatever it looks like, and an addon naming only an inside zone beside two WANs is
// fine.
func TestListenZonesRefuseAWAN(t *testing.T) {
	zone := func(id, name, role string, ifs ...any) row {
		f := map[string]any{"name": name, "interfaces": ifs}
		if role != "" {
			f["role"] = role
		}
		return row{"/firewall/zone", id, f}
	}
	addon := func(zones ...any) row {
		return row{system.AddonPath, "01J0000000000000000000AD01", map[string]any{"name": "port-mapping", "listen-zones": zones}}
	}
	lan := zone("01J0000000000000000000ZN01", "LAN", "", "lan0")
	wan1 := zone("01J0000000000000000000ZN02", "WAN1", "wan", "wan0")
	wan2 := zone("01J0000000000000000000ZN03", "WAN2", "wan", "wan1")
	for _, c := range []struct {
		name  string
		rows  []row
		fires bool
	}{
		{"an inside zone beside two WANs", []row{lan, wan1, wan2, addon("LAN")}, false},
		{"the first WAN", []row{lan, wan1, wan2, addon("LAN", "WAN1")}, true},
		{"the second WAN", []row{lan, wan1, wan2, addon("WAN2")}, true},
		{"LAN tagged wan", []row{zone("01J0000000000000000000ZN01", "LAN", "wan", "lan0"), addon("LAN")}, true},
		{"LAN tagged internal", []row{zone("01J0000000000000000000ZN01", "LAN", "internal", "lan0"), addon("LAN")}, false},
		// E-ADDON-1 stays on wan alone (A-720): an addon may serve a VPN's or a management port's zone.
		{"LAN tagged vpn", []row{zone("01J0000000000000000000ZN01", "LAN", "vpn", "lan0"), addon("LAN")}, false},
		{"LAN tagged management", []row{zone("01J0000000000000000000ZN01", "LAN", "management", "lan0"), addon("LAN")}, false},
		// A DHCP client on lan0 makes it look like a WAN, which is W-FW-62's, not this error's.
		{"an untagged zone that looks like a WAN", []row{lan, addon("LAN"), {"/ip/dhcp-client", "01J0000000000000000000DC01", map[string]any{"interface": "lan0"}}}, false},
	} {
		if got := has(lint(t, c.rows...), "E-ADDON-1"); got != c.fires {
			t.Errorf("%s: fired=%v", c.name, got)
		}
	}
}

// W-FW-62 (A-720): a zone that isn't tagged but looks like a WAN is warned of, for each way config
// marks one, on both families: a DHCP or DHCPv6 client, a PPPoE client (its own name or the
// Ethernet it runs over), an L2TP client (its name or its underlay), and a default route of either
// family through its gateway's prefix, its interface by name, or a link-local gateway on it. The
// near miss of each: the same on another zone's interface, or a route that isn't a default. And the
// zone with any role set, internal (the default) included, isn't warned of with the same config
// (A-720): only a role left at the default is.
func TestUntaggedWANIsWarnedOf(t *testing.T) {
	zones := func(role string) []row {
		lan := map[string]any{"name": "LAN", "interfaces": []any{"lan0", "ppp0"}}
		if role != "" {
			lan["role"] = role
		}
		return []row{
			{"/firewall/zone", "01J0000000000000000000ZN01", lan},
			{"/firewall/zone", "01J0000000000000000000ZN02", map[string]any{"name": "WAN", "interfaces": []any{"wan0"}, "role": "wan"}},
			{"/ip/address", "01J0000000000000000000AA01", map[string]any{"interface": "lan0", "address": "192.0.2.1/24"}},
			{"/ipv6/address", "01J0000000000000000000AA02", map[string]any{"interface": "lan0", "address": "2001:db8:1::1/64"}},
			{"/ip/address", "01J0000000000000000000AA03", map[string]any{"interface": "wan0", "address": "198.51.100.2/24"}},
			{"/ipv6/address", "01J0000000000000000000AA04", map[string]any{"interface": "wan0", "address": "2001:db8:2::2/64"}},
		}
	}
	tbl := row{"/routing/table", "01J0000000000000000000TB01", map[string]any{"name": "backup"}}
	with := func(role string, r ...row) []row { return append(append(zones(role), tbl), r...) }
	rt := func(dst, gw string, more map[string]any) row {
		f := map[string]any{"dst-address": dst}
		if gw != "" {
			f["gateway"] = []any{gw}
		}
		for k, v := range more {
			f[k] = v
		}
		return row{ipfam.RoutePathFor(dst), "01J0000000000000000000RT01", f}
	}
	marks := []struct {
		name  string
		r     row
		fires bool
	}{
		{"nothing marks lan0", row{"/ip/address", "01J0000000000000000000AA09", map[string]any{"interface": "lan0", "address": "203.0.113.1/24"}}, false},
		{"a DHCP client on lan0", row{"/ip/dhcp-client", "01J0000000000000000000DC01", map[string]any{"interface": "lan0"}}, true},
		{"a DHCP client on wan0", row{"/ip/dhcp-client", "01J0000000000000000000DC01", map[string]any{"interface": "wan0"}}, false},
		{"a DHCPv6 client on lan0", row{"/ipv6/dhcp-client", "01J0000000000000000000DC02", map[string]any{"interface": "lan0"}}, true},
		{"a DHCPv6 client on wan0", row{"/ipv6/dhcp-client", "01J0000000000000000000DC02", map[string]any{"interface": "wan0"}}, false},
		{"a PPPoE client named into LAN", row{"/interface/pppoe-client", "01J0000000000000000000PP01", map[string]any{"name": "ppp0", "interface": "wan0", "user": "u"}}, true},
		{"a PPPoE client over lan0", row{"/interface/pppoe-client", "01J0000000000000000000PP01", map[string]any{"name": "ppp9", "interface": "lan0", "user": "u"}}, true},
		{"a PPPoE client over wan0, named elsewhere", row{"/interface/pppoe-client", "01J0000000000000000000PP01", map[string]any{"name": "ppp9", "interface": "wan0", "user": "u"}}, false},
		{"an L2TP client named into LAN", row{"/interface/l2tp-client", "01J0000000000000000000LT01", map[string]any{"name": "ppp0", "connect-to": "203.0.113.9", "user": "u"}}, true},
		{"an L2TP client over lan0", row{"/interface/l2tp-client", "01J0000000000000000000LT01", map[string]any{"name": "ppp9", "connect-to": "203.0.113.9", "underlay-interface": "lan0", "user": "u"}}, true},
		{"the IPv4 default via lan0", rt("0.0.0.0/0", "192.0.2.254", nil), true},
		{"the IPv6 default via lan0", rt("::/0", "2001:db8:1::fe", nil), true},
		{"the IPv4 default out of lan0 by name", rt("0.0.0.0/0", "lan0", nil), true},
		{"the IPv6 default via a link-local gateway on lan0", rt("::/0", "fe80::1%lan0", nil), true},
		{"the IPv6 default via a link-local gateway on wan0", rt("::/0", "fe80::1%wan0", nil), false},
		{"the IPv4 default via wan0", rt("0.0.0.0/0", "198.51.100.1", nil), false},
		{"the IPv6 default via wan0", rt("::/0", "2001:db8:2::1", nil), false},
		{"the IPv4 default via lan0 in the main table, named", rt("0.0.0.0/0", "192.0.2.254", map[string]any{"routing-table": "main"}), true},
		{"the IPv4 default via lan0 in another table", rt("0.0.0.0/0", "192.0.2.254", map[string]any{"routing-table": "01J0000000000000000000TB01"}), false},
		{"the IPv6 default via lan0 in another table", rt("::/0", "2001:db8:1::fe", map[string]any{"routing-table": "01J0000000000000000000TB01"}), false},
		{"a narrower IPv4 route via lan0", rt("203.0.113.0/24", "192.0.2.254", nil), false},
		{"a narrower IPv6 route via lan0", rt("2001:db8:9::/48", "2001:db8:1::fe", nil), false},
	}
	for _, m := range marks {
		if got := has(lint(t, with("", m.r)...), "W-FW-62"); got != m.fires {
			t.Errorf("%s: warned=%v", m.name, got)
		}
		// Tagged either way, LAN isn't warned of, and WAN, tagged, never is.
		for _, role := range []string{"wan", "internal", "vpn", "management"} {
			if has(lint(t, with(role, m.r)...), "W-FW-62") {
				t.Errorf("%s, LAN role=%s: warned", m.name, role)
			}
		}
	}
}

// W-ADDON-2 (A-781): an enabled addon listing an interface in none of its outbound-zones is warned
// of, as nothing leaves by it. The controls: the interface in a granted zone, or the addon disabled.
func TestOutboundInterfaceOutsideItsZones(t *testing.T) {
	zones := []row{
		{"/firewall/zone", "01J0000000000000000000ZN01", map[string]any{"name": "LAN", "interfaces": []any{"lan0"}}},
		{"/firewall/zone", "01J0000000000000000000ZN02", map[string]any{"name": "VPN", "interfaces": []any{"wg0", "wg1"}}},
	}
	addon := func(disabled bool, ifs ...any) row {
		return row{system.AddonPath, "01J0000000000000000000AD01", map[string]any{"name": "vpn-manager", "disabled": disabled, "outbound-zones": []any{"VPN"}, "outbound-interfaces": ifs}}
	}
	for _, c := range []struct {
		name  string
		a     row
		fires bool
	}{
		{"in its granted zone", addon(false, "wg1"), false},
		{"in a zone it isn't granted", addon(false, "wg1", "lan0"), true},
		{"in no zone", addon(false, "wg9"), true},
		{"disabled", addon(true, "lan0"), false},
	} {
		if got := has(lint(t, append(zones, c.a)...), "W-ADDON-2"); got != c.fires {
			t.Errorf("%s: warned=%v", c.name, got)
		}
	}
}

// E-ADDON-13 (A-5121): a trusted-keys entry the box can't read is refused at commit, naming its
// position and the reason, not dropped. Controls: a good entry, for lab, passes, and so does one in
// the same list as the bad one, which is then the only one named.
func TestUnreadableTrustedKeyIsRefused(t *testing.T) {
	k, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	good := "lab:" + k.Public().String()
	settings := func(keys ...any) row {
		return row{system.AddonSettingsPath, "01J0000000000000000000AS01", map[string]any{"trusted-keys": keys}}
	}
	msgs := func(ps []schema.Problem) (out []string) {
		for _, p := range ps {
			if p.Code == "E-ADDON-13" {
				out = append(out, p.Message)
			}
		}
		return
	}
	if m := msgs(lint(t, settings(good))); len(m) != 0 {
		t.Fatalf("a good entry: %v", m)
	}
	// Well-formed to the schema's pattern, but not a key, and one naming the project's publisher.
	bad := "lab:" + strings.Repeat("A", 56)
	m := msgs(lint(t, settings(good, bad)))
	if len(m) != 1 || !strings.Contains(m[0], "entry") || !strings.Contains(m[0], "minisign") {
		t.Fatalf("a bad entry: %v", m)
	}
	m = msgs(lint(t, settings("flintwall:"+k.Public().String())))
	if len(m) != 1 || !strings.Contains(m[0], "entry 1") || !strings.Contains(m[0], "flintwall") {
		t.Fatalf("the project's publisher: %v", m)
	}
}

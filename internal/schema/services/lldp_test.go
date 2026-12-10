package services_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/services"
)

func ifRows(extra ...cfgRow) []cfgRow {
	rows := []cfgRow{
		{path: "/interface/ethernet", fields: m{"default-name": "eth0"}},
		{path: "/interface/ethernet", fields: m{"default-name": "eth1"}},
		{path: "/interface/ethernet", fields: m{"default-name": "eth2"}},
	}
	return append(rows, extra...)
}

func lldpOnly(ps []string) []string {
	var out []string
	for _, c := range ps {
		if strings.Contains(c, "LLDP") {
			out = append(out, c)
		}
	}
	return out
}

func TestLLDPValidation(t *testing.T) {
	good := ifRows(cfgRow{path: "/ip/address", fields: m{"address": "192.0.2.1/24", "interface": "eth0"}},
		cfgRow{path: "/ipv6/address", fields: m{"address": "2001:db8::1/64", "interface": "eth0"}},
		cfgRow{path: "/ipv6/address", fields: m{"address": "fe80::1/64", "interface": "eth0"}},
		cfgRow{path: "/interface/vlan", fields: m{"name": "eth0.10", "vlan-id": 10, "parent": "eth0"}},
		cfgRow{path: "/interface/bond", fields: m{"name": "bond0", "mode": "802.3ad", "slaves": []string{"eth1", "eth2"}}},
		cfgRow{path: "/interface/bridge", fields: m{"name": "br0"}},
		cfgRow{path: "/interface/bridge/port", fields: m{"interface": "eth0", "bridge": "br0"}})
	row := func(f m) cfgRow {
		r := m{"interface": "eth0", "mode": "tx-and-rx"}
		for k, v := range f {
			r[k] = v
		}
		return cfgRow{path: "/system/lldp", fields: r}
	}
	// The near miss of each code: a good row on the same config has no LLDP problem at all.
	if got := lldpOnly(codes(problems(t, append(good, row(m{"advertise-mgmt-address": []string{"192.0.2.1", "2001:db8::1", "eth0"}}))...))); len(got) != 0 {
		t.Fatalf("the control has %v", got)
	}
	// E-LLDP-2: a VLAN, a bridge, and (control above) an Ethernet port.
	for _, bad := range []string{"eth0.10", "br0"} {
		want(t, bad, problems(t, append(good, row(m{"interface": bad}))...), "E-LLDP-2", true)
	}
	// E-LLDP-3: a bond and its member, and a member with another bond's row is fine.
	want(t, "bond and member", problems(t, append(good, row(m{"interface": "bond0"}), row(m{"interface": "eth1"}))...), "E-LLDP-3", true)
	want(t, "bond alone", problems(t, append(good, row(m{"interface": "bond0"}))...), "E-LLDP-3", false)
	want(t, "two members, no bond row", problems(t, append(good, row(m{"interface": "eth1"}), row(m{"interface": "eth2"}))...), "E-LLDP-3", false)
	// E-LLDP-4: an address the box does not have, a link-local one, and a name with no address.
	for _, bad := range []string{"203.0.113.9", "fe80::1", "eth2", "nonsense"} {
		want(t, bad, problems(t, append(good, row(m{"advertise-mgmt-address": []string{bad}}))...), "E-LLDP-4", true)
	}
	for _, ok := range []string{"192.0.2.1", "2001:db8::1", "eth0"} {
		want(t, ok, problems(t, append(good, row(m{"advertise-mgmt-address": []string{ok}}))...), "E-LLDP-4", false)
	}
	// W-LLDP-1: sending on a port whose zones are all wan or vpn, against internal and no zone.
	wan := cfgRow{path: "/firewall/zone", id: iotID, fields: m{"name": "WAN", "role": "wan", "interfaces": []string{"eth0"}}}
	want(t, "tx on a wan port", problems(t, append(append(good, wan), row(nil))...), "W-LLDP-1", true)
	want(t, "rx-only on a wan port", problems(t, append(append(good, wan), row(m{"mode": "rx-only"}))...), "W-LLDP-1", false)
	want(t, "tx with no zone", problems(t, append(good, row(nil))...), "W-LLDP-1", false)
	lan := cfgRow{path: "/firewall/zone", id: lanID, fields: m{"name": "LAN", "interfaces": []string{"eth0"}}}
	want(t, "tx on an internal port", problems(t, append(append(good, lan), row(nil))...), "W-LLDP-1", false)
	vpn := cfgRow{path: "/firewall/zone", id: iotID, fields: m{"name": "V", "role": "vpn", "interfaces": []string{"eth0"}}}
	want(t, "tx on a vpn port", problems(t, append(append(good, vpn), row(nil))...), "W-LLDP-1", true)
	// W-LLDP-2: a bridge port that forwards LLDP, against one that does not.
	fwd := append([]cfgRow{}, ifRows(cfgRow{path: "/interface/bridge", fields: m{"name": "br0", "group-fwd-mask": 0x4000}},
		cfgRow{path: "/interface/bridge/port", fields: m{"interface": "eth0", "bridge": "br0"}})...)
	want(t, "forwarding bridge", problems(t, append(fwd, row(nil))...), "W-LLDP-2", true)
	want(t, "the same row, disabled", problems(t, append(fwd, row(m{"mode": "no"}))...), "W-LLDP-2", false)
	want(t, "a bridge that does not forward", problems(t, append(good, row(nil))...), "W-LLDP-2", false)
}

// A port with no row follows the roles of the zones on it and above it, and a row overrides them.
func TestLLDPPortMode(t *testing.T) {
	z := func(id, name, role string, ifs ...string) cfgRow {
		f := m{"name": name, "interfaces": ifs}
		if role != "" {
			f["role"] = role
		}
		return cfgRow{path: "/firewall/zone", id: id, fields: f}
	}
	base := ifRows(
		cfgRow{path: "/interface/vlan", fields: m{"name": "eth0.10", "vlan-id": 10, "parent": "eth0"}},
		cfgRow{path: "/interface/vlan", fields: m{"name": "eth0.20", "vlan-id": 20, "parent": "eth0"}},
		cfgRow{path: "/interface/bridge", fields: m{"name": "br0"}},
		cfgRow{path: "/interface/bridge/port", fields: m{"interface": "eth2", "bridge": "br0"}},
		cfgRow{path: "/interface/bond", fields: m{"name": "bond0", "mode": "802.3ad", "slaves": []string{"eth1", "eth3"}}},
		cfgRow{path: "/interface/ethernet", fields: m{"default-name": "eth3"}})
	cases := []struct {
		name  string
		rows  []cfgRow
		port  string
		mode  string
		why   string
		check string
	}{
		{"no zone", base, "eth0", "tx-and-rx", "default-mode", ""},
		{"the port in a wan zone", append(base, z(iotID, "WAN", "wan", "eth0")), "eth0", "no", "zone roles: all wan or vpn", ""},
		{"the port in an internal zone", append(base, z(iotID, "LAN", "", "eth0")), "eth0", "tx-and-rx", "zone roles: internal", ""},
		{"a management zone sends", append(base, z(iotID, "OOB", "management", "eth0")), "eth0", "tx-and-rx", "zone roles: internal", ""},
		{"a trunk with a wan VLAN and an internal one", append(base, z(iotID, "WAN", "wan", "eth0.10"), z(lanID, "LAN", "", "eth0.20")), "eth0", "tx-and-rx", "zone roles: internal", ""},
		{"a port carrying only a wan VLAN", append(base, z(iotID, "WAN", "wan", "eth0.10")), "eth0", "no", "zone roles: all wan or vpn", ""},
		{"a bridge port under a wan bridge", append(base, z(iotID, "WAN", "wan", "br0")), "eth2", "no", "zone roles: all wan or vpn", ""},
		{"a bond member under an internal bond", append(base, z(iotID, "LAN", "", "bond0")), "eth3", "tx-and-rx", "zone roles: internal", ""},
		{"a vpn zone", append(base, z(iotID, "V", "vpn", "eth0")), "eth0", "no", "zone roles: all wan or vpn", ""},
		{"a row overrides a wan zone", append(base, z(iotID, "WAN", "wan", "eth0"), cfgRow{path: "/system/lldp", fields: m{"interface": "eth0", "mode": "tx-only"}}), "eth0", "tx-only", "row", ""},
		{"a bond's row reaches its members", append(base, cfgRow{path: "/system/lldp", fields: m{"interface": "bond0", "mode": "rx-only"}}), "eth3", "rx-only", "row", ""},
		{"a row with no mode follows the roles", append(base, z(iotID, "WAN", "wan", "eth0"), cfgRow{path: "/system/lldp", fields: m{"interface": "eth0", "tx-interval": 60}}), "eth0", "no", "zone roles: all wan or vpn", ""},
		{"default-mode for a port with no zone", append(base, cfgRow{path: "/system/lldp/settings", fields: m{"default-mode": "rx-only"}}), "eth0", "rx-only", "default-mode", ""},
		{"default-mode does not turn a wan port on", append(base, z(iotID, "WAN", "wan", "eth0"), cfgRow{path: "/system/lldp/settings", fields: m{"default-mode": "tx-and-rx"}}), "eth0", "no", "zone roles: all wan or vpn", ""},
	}
	for _, c := range cases {
		cfg := build(t, c.rows)
		mode, why := services.PortMode(cfg, c.port)
		if mode != c.mode || why != c.why {
			t.Errorf("%s: %s, %s; want %s, %s", c.name, mode, why, c.mode, c.why)
		}
	}
}

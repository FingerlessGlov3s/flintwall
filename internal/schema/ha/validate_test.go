package ha_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

type m = map[string]any

type row struct {
	path   string
	id     string
	fields m
}

func build(t *testing.T, rows []row) (*schema.Registry, *schema.Config) {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, c := range rows {
		o := reg.Object(c.path)
		if o == nil {
			t.Fatalf("no object %s", c.path)
		}
		id := c.id
		if id == "" {
			id = fmt.Sprintf("01J00000000000000000000%03d", i)
		}
		rw := schema.NewRow(id, "")
		switch o.Kind {
		case schema.Singleton:
			rw = schema.NewRow(schema.SingletonID, "")
		case schema.Ordered:
			rw = schema.NewRow(id, fmt.Sprintf("a%03d", i))
		}
		for name, v := range c.fields {
			f := o.Field(name)
			if f == nil {
				t.Fatalf("%s has no field %s", c.path, name)
			}
			nv, err := f.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", c.path, name, err)
			}
			rw = rw.With(name, nv)
		}
		b.Put(c.path, rw)
	}
	return reg, b.Done()
}

func problems(t *testing.T, rows []row) []schema.Problem {
	t.Helper()
	reg, cfg := build(t, rows)
	return append(schema.ValidateRows(reg, cfg), schema.ValidateConfig(reg, cfg, cfg, "test")...)
}

func haCodes(ps []schema.Problem) []string {
	var out []string
	for _, p := range ps {
		if strings.Contains(p.Code, "-HA-") {
			out = append(out, p.Code)
		}
	}
	return out
}

// pair is a valid box of a pair, on both families: a LAN with an IPv4 and an IPv6 instance, a WAN
// with an IPv4 instance, and a direct sync link.
func pair() []row {
	return []row{
		{path: "/system/ha", fields: m{"disabled": false, "config-role": "primary"}},
		{path: "/system/ha/sync", fields: m{"interface": "sync0", "local-address": "198.51.100.1", "peer-address": "198.51.100.2"}},
		{path: "/ip/address", fields: m{"interface": "sync0", "address": "198.51.100.1/30"}},
		{path: "/ip/address", fields: m{"interface": "lan0", "address": "192.0.2.2/24"}},
		{path: "/ipv6/address", fields: m{"interface": "lan0", "address": "2001:db8:1::2/64"}},
		{path: "/ip/address", fields: m{"interface": "wan0", "address": "203.0.113.2/29"}},
		{path: "/system/ha/vrrp", fields: m{"name": "lan4", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []any{"192.0.2.1/24"}}},
		{path: "/system/ha/vrrp", fields: m{"name": "lan6", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []any{"fe80::1/64", "2001:db8:1::1/64"}}},
		{path: "/system/ha/vrrp", fields: m{"name": "wan4", "interface": "wan0", "virtual-router-id": 2, "virtual-address": []any{"203.0.113.1/29"}}},
		{path: "/system/ntp/client", fields: m{"disabled": false}},
		{path: "/firewall/zone", fields: m{"name": "LAN", "interfaces": []any{"lan0"}}},
		{path: "/firewall/zone", fields: m{"name": "WAN", "interfaces": []any{"wan0"}}},
	}
}

func with(rows []row, extra ...row) []row { return append(slices.Clone(rows), extra...) }

// bgpPeer is a BGP instance and one peer of it, with these fields.
func bgpPeer(fields m) []row {
	const inst = "01J0000000000000000000BGPN"
	f := m{"name": "isp", "instance": inst, "remote-as": 64496}
	for k, v := range fields {
		f[k] = v
	}
	return []row{{path: "/routing/bgp/instance", id: inst, fields: m{"name": "edge", "as": 64512}}, {path: "/routing/bgp/peer", fields: f}}
}

// set changes fields of the first row of path.
func set(rows []row, path string, fields m) []row {
	out := slices.Clone(rows)
	for i, r := range out {
		if r.path == path {
			nf := m{}
			for k, v := range r.fields {
				nf[k] = v
			}
			for k, v := range fields {
				if v == nil {
					delete(nf, k)
				} else {
					nf[k] = v
				}
			}
			out[i].fields = nf
			return out
		}
	}
	return append(out, row{path: path, fields: fields})
}

// setVRRP changes the instance of that name.
func setVRRP(rows []row, name string, fields m) []row {
	out := slices.Clone(rows)
	for i, r := range out {
		if r.path == "/system/ha/vrrp" && r.fields["name"] == name {
			nf := m{}
			for k, v := range r.fields {
				nf[k] = v
			}
			for k, v := range fields {
				if v == nil {
					delete(nf, k)
				} else {
					nf[k] = v
				}
			}
			out[i].fields = nf
		}
	}
	return out
}

func TestPositiveControl(t *testing.T) {
	if got := haCodes(problems(t, pair())); len(got) != 0 {
		t.Fatalf("a valid pair has %v: %v", got, problems(t, pair()))
	}
	// HA off: nothing is checked across objects, so a box with PPPoE and no HA is fine.
	off := with(set(pair(), "/system/ha", m{"disabled": true}), row{path: "/interface/pppoe-client", fields: m{"name": "wan", "interface": "wan0", "user": "u"}})
	for _, c := range haCodes(problems(t, off)) {
		if c != "E-HA-1" {
			t.Fatalf("HA off has %v", c)
		}
	}
}

// Each rule fires alone against the valid pair.
func TestEachRuleFires(t *testing.T) {
	cases := []struct {
		name string
		rows []row
		code string
	}{
		{"no config-role", set(pair(), "/system/ha", m{"config-role": nil}), "E-HA-1"},
		{"no sync interface", set(pair(), "/system/ha/sync", m{"interface": nil}), "E-HA-1"},
		{"bad active-only", set(pair(), "/system/ha", m{"active-only": []any{"/interface/wireguard:nope"}}), "E-HA-6"},
		{"PPPoE not active-only", with(pair(), row{path: "/interface/pppoe-client", fields: m{"name": "wan", "interface": "wan0", "user": "u"}}), "E-HA-3"},
		{"DHCPv6 client not active-only", with(pair(), row{path: "/ipv6/dhcp-client", fields: m{"interface": "wan0"}}), "E-HA-3"},
		{"RA on a VIP interface not active-only", with(pair(), row{path: "/ipv6/nd", fields: m{"interface": "lan0", "ra-src-address": []any{"fe80::1"}}}), "E-HA-4"},
		{"RA not from the VIP's link-local", with(set(pair(), "/system/ha", m{"active-only": []any{"/ipv6/nd:lan0"}}), row{path: "/ipv6/nd", fields: m{"interface": "lan0"}}), "E-HA-7"},
		{"masquerade out of a VIP interface", with(pair(), row{path: "/firewall/nat", fields: m{"action": "masquerade", "out-interface": "wan0"}}), "E-HA-5"},
		{"source-nat to the box's own address", with(pair(), row{path: "/firewall/nat", fields: m{"action": "source-nat", "out-interface": "wan0", "to-addresses": "203.0.113.2"}}), "E-HA-5"},
		{"a DHCPv4 network's gateway is the box's own address", with(pair(), row{path: "/ip/dhcp-server/network", fields: m{"address": "192.0.2.0/24", "gateway": []any{"192.0.2.2"}}}), "E-HA-9"},
		{"a DHCPv4 network's resolver is the box's own address", with(pair(), row{path: "/ip/dhcp-server/network", fields: m{"address": "192.0.2.0/24", "dns-server": []any{"192.0.2.53", "192.0.2.2"}}}), "E-HA-9"},
		{"a DHCPv6 server's resolver is the box's own address", with(set(pair(), "/system/ha", m{"active-only": []any{"/ipv6/dhcp-server:lan"}}),
			row{path: "/ipv6/dhcp-server", fields: m{"name": "lan", "interface": "lan0", "dns-server": []any{"2001:db8:1::2"}}}), "E-HA-9"},
		{"a duplicate VRID", with(pair(), row{path: "/system/ha/vrrp", fields: m{"name": "dup", "interface": "lan0", "virtual-router-id": 1, "virtual-address": []any{"192.0.2.9/24"}}}), "E-HA-20"},
		{"mixed families", setVRRP(pair(), "lan4", m{"virtual-address-extra": []any{"2001:db8:1::9/64"}}), "E-HA-21"},
		{"advert-interval off the centisecond", setVRRP(pair(), "lan4", m{"advert-interval": "1005ms"}), "E-HA-21"},
		{"IPv6 first VIP not link-local", setVRRP(pair(), "lan6", m{"virtual-address": []any{"2001:db8:1::1/64", "fe80::1/64"}}), "E-HA-22"},
		{"instance on the sync interface", setVRRP(pair(), "wan4", m{"interface": "sync0"}), "E-HA-23"},
		{"tracking a PPP interface", setVRRP(with(set(pair(), "/system/ha", m{"active-only": []any{"/interface/pppoe-client:ppp0"}}),
			row{path: "/interface/pppoe-client", fields: m{"name": "ppp0", "interface": "wan0", "user": "u"}}), "lan4", m{"track-interface": []any{"ppp0"}}), "E-HA-24"},
		{"unicast-peer without a source", setVRRP(pair(), "wan4", m{"unicast-peer": []any{"203.0.113.3"}}), "E-HA-26"},
		{"unicast-source not local", setVRRP(pair(), "wan4", m{"unicast-peer": []any{"203.0.113.3"}, "unicast-source": "203.0.113.4"}), "E-HA-26"},
		{"unicast-ttl with no peer", setVRRP(pair(), "wan4", m{"unicast-ttl": 64}), "E-HA-26"},
		{"two sync groups", setVRRP(pair(), "wan4", m{"sync-group": "other"}), "E-HA-27"},
		{"vmac-xmit-base without a VMAC", setVRRP(pair(), "wan4", m{"vmac-xmit-base": true}), "E-HA-29"},
		{"min TTL above max", setVRRP(pair(), "wan4", m{"unicast-peer": []any{"203.0.113.3"}, "unicast-source": "203.0.113.2", "unicast-min-ttl": 200, "unicast-max-ttl": 100}), "E-HA-29"},
		{"sync interface in a zone", with(pair(), row{path: "/firewall/zone", fields: m{"name": "S", "interfaces": []any{"sync0"}}}), "E-HA-40"},
		{"tracking the sync interface", setVRRP(pair(), "wan4", m{"track-interface": []any{"sync0"}}), "E-HA-41"},
		{"local-address not on the link", set(pair(), "/system/ha/sync", m{"local-address": "198.51.100.5"}), "E-HA-42"},
		{"peer outside the subnet", set(pair(), "/system/ha/sync", m{"peer-address": "198.51.100.9"}), "E-HA-42"},
		{"link-local sync address", with(set(pair(), "/system/ha/sync", m{"local-address": "fe80::1", "peer-address": "fe80::2"}), row{path: "/ipv6/address", fields: m{"interface": "sync0", "address": "fe80::1/64"}}), "E-HA-42"},
		{"mixed sync families", set(pair(), "/system/ha/sync", m{"peer-address": "2001:db8:ff::2"}), "E-HA-42"},
		{"TCP with FTFW", set(pair(), "/system/ha/sync", m{"transport": "tcp"}), "E-HA-43"},
		{"internal cache off outside NOTRACK", set(pair(), "/system/ha/sync", m{"disable-internal-cache": true}), "E-HA-44"},
		{"external cache off outside FTFW", set(pair(), "/system/ha/sync", m{"sync-mode": "alarm", "refresh-time": 15, "cache-timeout": 180, "disable-external-cache": true}), "E-HA-44"},
		{"ALARM without its timers", set(pair(), "/system/ha/sync", m{"sync-mode": "alarm"}), "E-HA-45"},
		{"ALARM's timer outside ALARM", set(pair(), "/system/ha/sync", m{"refresh-time": 15}), "E-HA-45"},
		{"a VIP in ignore-address", set(pair(), "/system/ha/sync", m{"ignore-address": []any{"192.0.2.0/24"}}), "E-HA-46"},
		{"multicast with no group", set(pair(), "/system/ha/sync", m{"transport": "multicast"}), "E-HA-48"},
		{"a group of the other family", set(pair(), "/system/ha/sync", m{"transport": "multicast", "multicast-group": "ff02::99"}), "E-HA-48"},
		{"the same two ports", set(pair(), "/system/ha/sync", m{"config-port": 3780}), "E-HA-49"},
		{"PPP active-only with preempt", setVRRP(with(set(pair(), "/system/ha", m{"active-only": []any{"/interface/pppoe-client:ppp0"}}),
			row{path: "/interface/pppoe-client", fields: m{"name": "ppp0", "interface": "wan0", "user": "u"}}), "lan4", m{"preempt": true}), "W-HA-1"},
		{"offload on", with(pair(), row{path: "/firewall/policy", fields: m{"from": "self", "to": "self", "offload": true}}), "W-HA-4"},
		{"no NTP", set(pair(), "/system/ntp/client", m{"disabled": true}), "W-HA-5"},
		{"NAT66", with(pair(), row{path: "/firewall/nat", fields: m{"action": "source-nat", "out-interface": "wan0", "to-addresses": "2001:db8:9::1"}}), "W-HA-7"},
		{"absolute tracking", setVRRP(pair(), "wan4", m{"track-check-mode": "absolute"}), "W-HA-11"},
		{"keep VIPs on stop", set(pair(), "/system/ha", m{"keep-vip-on-stop": true}), "W-HA-12"},
		{"a fast advert", setVRRP(pair(), "wan4", m{"advert-interval": "50ms"}), "W-HA-21"},
		{"one segment", setVRRP(pair(), "wan4", m{"interface": "lan0", "virtual-router-id": 3, "virtual-address": []any{"192.0.2.3/24"}}), "W-HA-22"},
		{"preempt with no delay", setVRRP(pair(), "wan4", m{"preempt": true, "preempt-delay": 0}), "W-HA-23"},
		{"a delay with no preempt", setVRRP(pair(), "wan4", m{"preempt-delay": 60}), "W-HA-24"},
		{"a VLAN sync link", with(pair(), row{path: "/interface/vlan", fields: m{"name": "sync0", "parent": "eth9", "vlan-id": 99}}), "W-HA-40"},
		{"a low commit-timeout", set(pair(), "/system/ha/sync", m{"commit-timeout": 30}), "W-HA-41"},
		{"a dual-session IPv4 peer announcing with no next hop", with(pair(), bgpPeer(m{"remote-address": "203.0.113.6", "network": []any{"198.51.100.0/24"}})...), "W-HA-8"},
		{"a dual-session IPv4 peer with its own address as next hop", with(pair(), bgpPeer(m{"remote-address": "203.0.113.6", "network": []any{"198.51.100.0/24"},
			"next-hop-address": []any{"203.0.113.2"}})...), "W-HA-8"},
		{"a dual-session IPv6 peer with only an IPv4 VIP as next hop", with(pair(), bgpPeer(m{"remote-address": "2001:db8:1::6", "network": []any{"2001:db8:5::/48"},
			"next-hop-address": []any{"203.0.113.1"}})...), "W-HA-8"},
		{"a dual-session peer of both families with an IPv4 VIP only", with(pair(), bgpPeer(m{"remote-address": "203.0.113.6", "address-families": []any{"ipv4", "ipv6"},
			"default-originate": "always", "next-hop-address": []any{"203.0.113.1"}})...), "W-HA-8"},
		{"ha-router-id is this box's BGP router id", with(pair(), row{path: "/routing/bgp/instance", fields: m{"name": "edge", "as": 64512,
			"router-id": "192.0.2.10", "ha-router-id": "192.0.2.10"}}), "W-HA-10"},
		{"ha-router-id is BIRD's router id", with(pair(), row{path: "/routing/bird", fields: m{"router-id": "192.0.2.10"}},
			row{path: "/routing/bgp/instance", fields: m{"name": "edge", "as": 64512, "ha-router-id": "192.0.2.10"}}), "W-HA-10"},
		{"ha-router-id is an OSPF instance's router id", with(pair(), row{path: "/routing/ospf/instance", fields: m{"name": "v3", "version": "3", "router-id": "192.0.2.10"}},
			row{path: "/routing/bgp/instance", fields: m{"name": "edge", "as": 64512, "ha-router-id": "192.0.2.10"}}), "W-HA-10"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := haCodes(problems(t, c.rows))
			if !slices.Contains(got, c.code) {
				t.Errorf("want %s, got %v", c.code, got)
			}
		})
	}
}

// The near misses: each rule's boundary on the passing side.
func TestNearMisses(t *testing.T) {
	cases := []struct {
		name string
		rows []row
	}{
		{"PPPoE in active-only", with(set(pair(), "/system/ha", m{"active-only": []any{"/interface/pppoe-client:wan"}}), row{path: "/interface/pppoe-client", fields: m{"name": "wan", "interface": "wan0", "user": "u"}})},
		{"RA from the VIP's link-local, active-only", with(set(pair(), "/system/ha", m{"active-only": []any{"/ipv6/nd:lan0"}}), row{path: "/ipv6/nd", fields: m{"interface": "lan0", "ra-src-address": []any{"fe80::1"}}})},
		{"source-nat to the VIP", with(pair(), row{path: "/firewall/nat", fields: m{"action": "source-nat", "out-interface": "wan0", "to-addresses": "203.0.113.1"}})},
		{"a DHCPv4 network with self, which is the VIP", with(pair(), row{path: "/ip/dhcp-server/network", fields: m{"address": "192.0.2.0/24"}})},
		{"a DHCPv4 network naming the VIP and another host", with(pair(), row{path: "/ip/dhcp-server/network", fields: m{"address": "192.0.2.0/24", "gateway": []any{"192.0.2.1"}, "dns-server": []any{"192.0.2.53"}}})},
		{"a DHCPv4 network naming a VIP that is also written as an address row", with(pair(), row{path: "/ip/address", fields: m{"interface": "lan0", "address": "192.0.2.1/24"}},
			row{path: "/ip/dhcp-server/network", fields: m{"address": "192.0.2.0/24", "gateway": []any{"192.0.2.1"}}})},
		{"a DHCPv4 network handing out an own address of an interface with no VIP", with(pair(), row{path: "/ip/dhcp-server/network", fields: m{"address": "198.51.100.0/30", "gateway": []any{"198.51.100.1"}}})},
		{"a DHCPv6 server naming the VIP", with(set(pair(), "/system/ha", m{"active-only": []any{"/ipv6/dhcp-server:lan"}}),
			row{path: "/ipv6/dhcp-server", fields: m{"name": "lan", "interface": "lan0", "dns-server": []any{"2001:db8:1::1"}}})},
		{"a DHCPv6 server on an interface with no IPv6 VIP", with(set(with(pair(), row{path: "/ipv6/address", fields: m{"interface": "wan0", "address": "2001:db8:2::2/64"}}), "/system/ha", m{"active-only": []any{"/ipv6/dhcp-server:wan"}}),
			row{path: "/ipv6/dhcp-server", fields: m{"name": "wan", "interface": "wan0", "dns-server": []any{"2001:db8:2::2"}}})},
		{"the same VRID on another interface", with(pair(), row{path: "/system/ha/vrrp", fields: m{"name": "x", "interface": "wan0", "virtual-router-id": 1, "virtual-address": []any{"203.0.113.5/29"}}})},
		{"unicast done right", setVRRP(pair(), "wan4", m{"unicast-peer": []any{"203.0.113.3"}, "unicast-source": "203.0.113.2", "unicast-min-ttl": 250, "unicast-max-ttl": 255})},
		{"an IPv6 sync link", with(set(pair(), "/system/ha/sync", m{"local-address": "2001:db8:ff::1", "peer-address": "2001:db8:ff::2"}), row{path: "/ipv6/address", fields: m{"interface": "sync0", "address": "2001:db8:ff::1/64"}})},
		{"ALARM with its timers", set(pair(), "/system/ha/sync", m{"sync-mode": "alarm", "refresh-time": 15, "cache-timeout": 180})},
		{"NOTRACK over TCP", set(pair(), "/system/ha/sync", m{"sync-mode": "notrack-replication", "transport": "tcp", "disable-internal-cache": true})},
		{"multicast with a group", set(pair(), "/system/ha/sync", m{"transport": "multicast", "multicast-group": "225.0.0.50"})},
		{"preempt with a delay", setVRRP(pair(), "wan4", m{"preempt": true, "preempt-delay": 300})},
		{"a dual-session IPv4 peer with the VIP as next hop", with(pair(), bgpPeer(m{"remote-address": "203.0.113.6", "network": []any{"198.51.100.0/24"},
			"next-hop-address": []any{"203.0.113.1"}})...)},
		{"a dual-session IPv6 peer with the VIP as next hop", with(pair(), bgpPeer(m{"remote-address": "2001:db8:1::6", "network": []any{"2001:db8:5::/48"},
			"next-hop-address": []any{"2001:db8:1::1"}})...)},
		{"a peer of both families with a VIP of each", with(pair(), bgpPeer(m{"remote-address": "203.0.113.6", "address-families": []any{"ipv4", "ipv6"},
			"default-originate": "always", "next-hop-address": []any{"203.0.113.1", "2001:db8:1::1"}})...)},
		{"a dual-session peer that announces nothing", with(pair(), bgpPeer(m{"remote-address": "203.0.113.6"})...)},
		{"an active-only peer", with(set(pair(), "/system/ha", m{"active-only": []any{"/routing/bgp/peer:isp"}}),
			bgpPeer(m{"remote-address": "203.0.113.6", "network": []any{"198.51.100.0/24"}})...)},
		{"an ha-router-id no router here has", with(pair(), row{path: "/routing/bird", fields: m{"router-id": "192.0.2.11"}},
			row{path: "/routing/ospf/instance", fields: m{"name": "v3", "version": "3", "router-id": "192.0.2.12"}},
			row{path: "/routing/bgp/instance", fields: m{"name": "edge", "as": 64512, "router-id": "192.0.2.10", "ha-router-id": "192.0.2.250"}})},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := haCodes(problems(t, c.rows)); len(got) != 0 {
				t.Errorf("got %v", got)
			}
		})
	}
}

func TestNodeScope(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"/system/ha":      {"config-role", "peer-certificate"},
		"/system/ha/vrrp": {"priority", "unicast-source", "unicast-peer"},
		"/system/ha/sync": {"local-address", "peer-address"},
		// M11's review: router ids, BIRD's hostname and source addresses are each box's own.
		"/routing/bird":           {"router-id", "hostname"},
		"/routing/bgp/instance":   {"router-id"},
		"/routing/bgp/peer":       {"local-address"},
		"/routing/bgp/template":   {"local-address"},
		"/routing/ospf/instance":  {"router-id"},
		"/routing/rpki":           {"local-address"},
		"/routing/bfd":            {"neighbor-local-address"},
		"/routing/filter":         nil,
		"/routing/prefix-list":    nil,
		"/routing/community-list": nil,
		"/routing/as-path-list":   nil,
		"/routing/ospf/interface": nil,
		"/routing/ospf/area":      nil,
		"/routing/bgp/ao-key":     nil,
		"/routing/ospf/auth-key":  nil,
		"/routing/rpki/roa":       nil,
	}
	for path, names := range want {
		o := reg.Object(path)
		var got []string
		for _, f := range o.Fields {
			if f.NodeSpecific {
				got = append(got, f.Name)
			}
		}
		slices.Sort(got)
		slices.Sort(names)
		if !slices.Equal(got, names) {
			t.Errorf("%s node-scoped %v, want %v", path, got, names)
		}
	}
}

// The sync link is in the built-in zone ha-sync, so the firewall doesn't call it unzoned; with HA
// off it is unzoned like any interface.
func TestSyncLinkIsZoned(t *testing.T) {
	unzoned := func(rows []row) bool {
		for _, p := range problems(t, rows) {
			if p.Code == "W-FW-01" && strings.Contains(p.Message, `"sync0"`) {
				return true
			}
		}
		return false
	}
	if unzoned(pair()) {
		t.Error("the sync link is called unzoned")
	}
	if !unzoned(set(pair(), "/system/ha", m{"disabled": true})) {
		t.Error("with HA off, sync0 should be unzoned like any interface")
	}
}

// Found on the lab (T-CT-9): the standby holds an active-only row's disabled, and that write is
// checked as config, so E-HA-6 wanting the row enabled refused every stop. A row that exists counts,
// enabled or not, as the catalogue says; one that doesn't is still E-HA-6, which is the control.
func TestActiveOnlyNamesARowEnabledOrNot(t *testing.T) {
	ao := set(pair(), "/system/ha", m{"active-only": []any{"/interface/pppoe-client:wan"}})
	ppp := row{path: "/interface/pppoe-client", fields: m{"name": "wan", "interface": "wan0", "user": "u"}}
	held := ppp
	held.fields = m{"name": "wan", "interface": "wan0", "user": "u", "disabled": true}
	for _, rows := range [][]row{with(ao, ppp), with(ao, held)} {
		if got := haCodes(problems(t, rows)); slices.Contains(got, "E-HA-6") {
			t.Errorf("E-HA-6 for a row that's there: %v", got)
		}
	}
	if got := haCodes(problems(t, ao)); !slices.Contains(got, "E-HA-6") {
		t.Errorf("no E-HA-6 for a row that isn't there: %v", got)
	}
}

// W-HA-43: an instance on an interface in no zone gets no advert rows, so both boxes go active (OS
// test 47's first pair). The positive control is the pair itself, both interfaces zoned.
func TestAnUnzonedInstanceIsWarned(t *testing.T) {
	rows := slices.DeleteFunc(pair(), func(r row) bool { return r.path == "/firewall/zone" && r.fields["name"] == "WAN" })
	got := haCodes(problems(t, rows))
	if !slices.Equal(got, []string{"W-HA-43"}) {
		t.Errorf("wan0 in no zone: %v", got)
	}
}

// A virtual MAC is allowed, with and without the adverts on the parent (A-3023): the refusal the
// firewall's lack of knowledge of the macvlan needed is gone. The control is the same rows with a
// duplicated macvlan name, which is still refused, so the check ran.
func TestVMACIsAllowed(t *testing.T) {
	for name, f := range map[string]m{"macvlan": {"use-vmac": true}, "macvlan with adverts on the parent": {"use-vmac": true, "vmac-xmit-base": true}} {
		if got := haCodes(problems(t, setVRRP(pair(), "wan4", f))); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
	dup := with(setVRRP(pair(), "wan4", m{"use-vmac": true}), row{path: "/system/ha/vrrp", fields: m{"name": "wan4b", "interface": "lan0", "virtual-router-id": 2, "virtual-address": []any{"192.0.2.9/24"}, "use-vmac": true}})
	if got := haCodes(problems(t, dup)); len(got) != 1 || got[0] != "E-HA-29" {
		t.Errorf("a duplicate macvlan name: %v", got)
	}
}

// W-HA-44 (A-3175): an inverted routing rule on a virtual MAC's parent can't be written for the
// macvlan, so the traffic arriving by the virtual MAC matches it as "not the parent": said at commit,
// on the rule's field, oif too. Controls: the same rule without invert, the inverted rule without
// use-vmac, and an inverted rule on an interface with no virtual MAC, all say nothing.
func TestAnInvertedRuleOnAVMACParentIsWarned(t *testing.T) {
	vm := setVRRP(pair(), "lan4", m{"use-vmac": true})
	rule := func(fields m) row { return row{path: "/routing/rule", fields: fields} }
	for _, c := range []struct {
		what string
		rows []row
		want []string
	}{
		{"inverted, interface", with(vm, rule(m{"interface": "lan0", "invert": true, "action": "prohibit"})), []string{"W-HA-44"}},
		{"inverted, oif", with(vm, rule(m{"oif": "lan0", "invert": true, "action": "prohibit"})), []string{"W-HA-44"}},
		{"control: not inverted", with(vm, rule(m{"interface": "lan0", "action": "prohibit"})), nil},
		{"control: no virtual MAC", with(pair(), rule(m{"interface": "lan0", "invert": true, "action": "prohibit"})), nil},
		{"control: another interface", with(vm, rule(m{"interface": "wan0", "invert": true, "action": "prohibit"})), nil},
	} {
		if got := haCodes(problems(t, c.rows)); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.what, got, c.want)
		}
	}
}

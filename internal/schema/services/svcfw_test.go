package services_test

import "testing"

// W-FW-11: a service listening in a zone whose pair to the box doesn't let it in warns. The same
// config with a rule for the service (or an accepting pair), another service's rule, and a server in a
// zone that is open are the controls. The resolver is what it covers, on both families: a resolver listening
// on an IPv6 address. The DHCP servers do not warn, with no rule of their own, because the firewall opens
// their ports on their own interface by an implicit row (an OS test read a DHCPv6
// server answer a Solicit with its zone's pair closed; the control is the resolver, which warns).
func TestServiceFirewallWarning(t *testing.T) {
	zone := cfgRow{path: "/firewall/zone", id: "01J00000000000000000000Z01", fields: m{"name": "lan", "interfaces": []string{"lan0"}}}
	dhcp4 := cfgRow{path: "/ip/dhcp-server", fields: m{"name": "lan", "interface": "lan0"}}
	dhcp6 := cfgRow{path: "/ipv6/dhcp-server", fields: m{"name": "lan6", "interface": "lan0"}}
	rule := func(svc string) cfgRow {
		return cfgRow{path: "/firewall/rule", fields: m{"from": "01J00000000000000000000Z01", "to": "self", "dst-service": []string{svc}}}
	}
	has := func(rows ...cfgRow) bool {
		for _, p := range problems(t, rows...) {
			if p.Code == "W-FW-11" {
				return true
			}
		}
		return false
	}
	if has(zone, dhcp4) {
		t.Error("a DHCPv4 server with no rule of its own: warned, though the firewall opens it")
	}
	if has(zone, dhcp6) {
		t.Error("a DHCPv6 server with no rule of its own: warned, though the firewall opens it")
	}
	if has(zone, dhcp4, dhcp6, rule("dns")) {
		t.Error("DHCP servers beside a dns rule: warned")
	}
	if has(zone, dhcp4, cfgRow{path: "/firewall/policy", fields: m{"from": "01J00000000000000000000Z01", "to": "self", "default-action": "accept"}}) {
		t.Error("an accepting pair: warned")
	}
	if has(dhcp4) {
		t.Error("an interface in no zone: warned (it is another rule's)")
	}
	addr6 := cfgRow{path: "/ipv6/address", fields: m{"address": "2001:db8:1::1/64", "interface": "lan0"}}
	dns := func(listen ...string) cfgRow { return cfgRow{path: "/ip/dns", fields: m{"listen-address": listen}} }
	if !has(zone, addr6, dns("2001:db8:1::1")) || has(zone, addr6, dns("2001:db8:1::1"), rule("dns")) {
		t.Error("the resolver on an IPv6 address: warns with no rule, and not with its rule")
	}
	if !has(zone, dns("lan0")) || has(zone, dns("lan0"), rule("dns")) {
		t.Error("the resolver on an interface name: warns with no rule, and not with its rule")
	}
	if has(zone, dns()) {
		t.Error("a resolver on loopback only: warned")
	}
}

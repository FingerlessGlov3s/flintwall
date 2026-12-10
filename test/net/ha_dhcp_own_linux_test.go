//go:build linux

package nettest

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// E-HA-9 (A-750), both families, on a pair whose boxes have 192.0.2.2 / 2001:db8:1::2 (A) and .3
// (B) on lan0, with the VIPs 192.0.2.1 and 2001:db8:1::1. A DHCP network or server that hands its
// clients A's own address there as the gateway or the resolver would send them to A after A has
// gone, so the commit is refused and says what to use. Each refusal has its control in the same
// shape: the VIP, `self` (the field left out), and another host's address all commit. Nothing is
// read from the product but the commit's own report and the rows it then holds.
func TestHADHCPOwnAddress(t *testing.T) {
	p := newHAPair(t, nil)
	for _, b := range []*Box{p.a, p.b} {
		os.Chmod(b.dir, 0o711) // kea drops to its own user
	}
	refused := func(what, path string, fields obj, active ...string) {
		t.Helper()
		x := p.a.Begin()
		defer x.Discard()
		if len(active) > 0 {
			x.Set("/system/ha", "", obj{"active-only": active})
		}
		x.Add(path, fields)
		r := x.CommitRaw()
		if r.Status == "applied" || !r.hasProblem("E-HA-9", "error") || !strings.Contains(r.String(), "VIP") {
			t.Errorf("%s: should be refused with E-HA-9, saying to use self or the VIP: %s", what, r)
		}
	}
	commits := func(what, path string, fields obj, active ...string) {
		t.Helper()
		x := p.a.Begin()
		if len(active) > 0 {
			x.Set("/system/ha", "", obj{"active-only": active})
		}
		x.Add(path, fields)
		r := x.commitAcked()
		if r.Status != "applied" || r.hasProblem("E-HA-9", "") {
			t.Errorf("%s: the control should commit without E-HA-9: %s", what, r)
		}
	}
	// IPv4: the box's own address as the gateway, then as a resolver among others.
	refused("IPv4 gateway is A's own address", "/ip/dhcp-server/network", obj{"address": "192.0.2.0/24", "gateway": []string{"192.0.2.2"}})
	refused("IPv4 resolver is A's own address", "/ip/dhcp-server/network", obj{"address": "192.0.2.0/24", "dns-server": []string{"192.0.2.53", "192.0.2.2"}})
	// IPv6: the DHCPv6 server's resolver is A's own address.
	v6 := func(dns string) obj {
		return obj{"name": "lan6", "interface": "lan0", "addresses": true, "address-prefixes": "global", "dns-server": []string{dns}}
	}
	refused("IPv6 resolver is A's own address", "/ipv6/dhcp-server", v6("2001:db8:1::2"), "/ipv6/dhcp-server:lan6")
	// Controls, the same shapes: the VIP and another host commit. Then the pair's B address is not
	// A's own, so it does not trip the rule either way, which is what the unit tests cover.
	commits("IPv6 resolver is the VIP", "/ipv6/dhcp-server", v6("2001:db8:1::1"), "/ipv6/dhcp-server:lan6")
	commits("IPv4 gateway is the VIP and the resolver another host", "/ip/dhcp-server/network",
		obj{"address": "192.0.2.0/24", "gateway": []string{"192.0.2.1"}, "dns-server": []string{"192.0.2.53"}})
	// self: the gateway left out. A second network on a different subnet with no VIP interface
	// would be unchecked, so the control stays on the VIP's subnet: it replaces the first by being
	// the only one, after the first is removed.
	rows := p.a.Rows("/rest/ip/dhcp-server/network")
	x := p.a.Begin()
	for _, r := range rows {
		x.Del("/ip/dhcp-server/network", fmt.Sprint(r["id"]))
	}
	x.Add("/ip/dhcp-server/network", obj{"address": "192.0.2.0/24"})
	if r := x.commitAcked(); r.Status != "applied" || r.hasProblem("E-HA-9", "") {
		t.Errorf("a network with the gateway left out (self) should commit: %s", r)
	}
	// The refusals changed nothing: only the rows the controls added are there.
	if n := len(p.a.Rows("/rest/ip/dhcp-server/network")); n != 1 {
		t.Errorf("A should hold the one network the controls left, and holds %d", n)
	}
}

package kea

import (
	"net/netip"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// A-535: a network with no domain or search list of its own takes its interface's domain, on both
// families; one that sets its own keeps it, the control; and an interface with no domain gives
// neither. A-534: a network's lease-max is ahead of its server's.
func TestInterfaceDomainAndNetworkLimits(t *testing.T) {
	ifDomain := rowSpec{"/ip/settings/interface", map[string]any{"interface": "lan0", "domain": "lan.example.net"}}
	ifDomain6 := rowSpec{"/ipv6/settings/interface", map[string]any{"interface": "lan0", "domain": "lan.example.net"}}
	bare := func(extra ...rowSpec) []rowSpec {
		return append([]rowSpec{
			{dhcpsrv.PoolPath, map[string]any{"name": "lanpool", "ranges": []any{"192.0.2.100-192.0.2.199"}}},
			{dhcpsrv.NetworkPath, map[string]any{"address": "192.0.2.0/24"}},
			{dhcpsrv.ServerPath, map[string]any{"name": "lan", "interface": "lan0", "address-pool": "lanpool", "lease-max": 50}},
			{"/ip/address", map[string]any{"address": "192.0.2.1/24", "interface": "lan0"}},
			{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": true}},
			{"/ipv6/address", map[string]any{"address": "2001:db8:0:100::1/64", "interface": "lan0"}},
		}, extra...)
	}
	addrs := map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("2001:db8:0:100::1/64"), Static: true}}}
	compile := func(rows []rowSpec) (string, string) {
		t.Helper()
		out, err := Compile(Input{Eff: build(t, rows...), Paths: paths(), Addrs: addrs})
		if err != nil {
			t.Fatal(err)
		}
		return string(out.Config4), string(out.Config6)
	}
	has := func(text, name, data string) bool {
		return strings.Contains(text, `"name": "`+name+`"`) && strings.Contains(text, `"data": "`+data+`"`)
	}

	c4, c6 := compile(bare())
	if strings.Contains(c4, `"name": "domain-name"`) || strings.Contains(c4, `"name": "domain-search"`) || strings.Contains(c6, `"name": "domain-search"`) {
		t.Errorf("no domain anywhere, and still one sent:\n%s\n%s", c4, c6)
	}
	c4, c6 = compile(bare(ifDomain, ifDomain6))
	if !has(c4, "domain-name", "lan.example.net") || !has(c4, "domain-search", "lan.example.net") {
		t.Errorf("DHCPv4 didn't take the interface's domain:\n%s", c4)
	}
	if !has(c6, "domain-search", "lan.example.net") {
		t.Errorf("DHCPv6 didn't take the interface's domain:\n%s", c6)
	}
	// Another interface's domain is not this one's.
	c4, _ = compile(bare(rowSpec{"/ip/settings/interface", map[string]any{"interface": "dmz0", "domain": "dmz.example.net"}}))
	if strings.Contains(c4, "dmz.example.net") {
		t.Errorf("lan0 took dmz0's domain:\n%s", c4)
	}
	// Its own beats the interface's.
	rows := bare(ifDomain, ifDomain6)
	rows[1].fields = map[string]any{"address": "192.0.2.0/24", "domain": "own.example.net", "domain-search": []any{"a.example.net"}, "lease-max": 5}
	rows[4].fields = map[string]any{"name": "lan6", "interface": "lan0", "addresses": true, "domain-search": []any{"b.example.net"}}
	c4, c6 = compile(rows)
	if !has(c4, "domain-name", "own.example.net") || !has(c4, "domain-search", "a.example.net") || strings.Contains(c4, "lan.example.net") {
		t.Errorf("DHCPv4 with its own domain:\n%s", c4)
	}
	if !has(c6, "domain-search", "b.example.net") || strings.Contains(c6, "lan.example.net") {
		t.Errorf("DHCPv6 with its own search list:\n%s", c6)
	}
	// lease-max: the network's 5 over the server's 50, and the server's without it.
	if !strings.Contains(c4, `"address-limit": 5`) || strings.Contains(c4, `"address-limit": 50`) {
		t.Errorf("the network's lease-max:\n%s", c4)
	}
	if c4, _ = compile(bare()); !strings.Contains(c4, `"address-limit": 50`) {
		t.Errorf("the server's lease-max:\n%s", c4)
	}
	rows = bare()
	rows[1].fields = map[string]any{"address": "192.0.2.0/24", "lease-max": "unlimited"}
	if c4, _ = compile(rows); strings.Contains(c4, `"address-limit"`) {
		t.Errorf("lease-max=unlimited on the network and still a limit:\n%s", c4)
	}
}

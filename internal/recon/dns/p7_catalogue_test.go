package dns

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	dnss "flintwall.org/flintwall/internal/schema/dns"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/liveaddr"
)

func effFor(t *testing.T, c *schema.Config) *schema.Effective {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	return &schema.Effective{Registry: reg, Config: c}
}

func renderWith(t *testing.T, rows map[string][]map[string]any) string {
	t.Helper()
	c := cfg(t, rows)
	return Render(c, Paths{Dir: "/run/u", User: "unbound"}, time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC), Inputs{Eff: effFor(t, c)}).Text
}

// A record that names an alias gets one AAAA for each address the alias holds, and a PTR for each with
// add-ptr: the host parts on each global prefix of the alias's interface, and nothing for a prefix of
// another interface or a link-local one. The record's own address, with no alias, is the control.
func TestStaticAddressAlias(t *testing.T) {
	alias := map[string]any{"name": "hosts", "type": "dynamic-ipv6-host", "interface": "lan0", "entries": []string{"::10", "::20"}}
	rows := func(addrs ...string) map[string][]map[string]any {
		var as4, as6 []map[string]any
		for _, a := range addrs {
			if ipfam.AddressPathFor(a) == ipfam.Address6 {
				as6 = append(as6, map[string]any{"address": a, "interface": "lan0"})
			} else {
				as4 = append(as4, map[string]any{"address": a, "interface": "lan0"})
			}
		}
		as6 = append(as6, map[string]any{"address": "2001:db8:9::1/64", "interface": "wan0"})
		return map[string][]map[string]any{
			"/firewall/alias-list": {alias}, "/ip/address": as4, "/ipv6/address": as6,
			dnss.StaticPath: {
				{"name": "h.example.com", "type": "AAAA", "address-alias": "hosts", "add-ptr": true, "ttl": "5m"},
				{"name": "fixed.example.com", "type": "AAAA", "address": "2001:db8::7"},
			},
		}
	}
	saved := kernelAddrs
	t.Cleanup(func() { kernelAddrs = saved })
	kernelAddrs = func(string) []liveaddr.KernelAddr { return nil }
	text := renderWith(t, rows("2001:db8:1::1/64", "2001:db8:2::1/64", "fe80::1/64", "192.0.2.1/24"))
	for _, want := range []string{
		`local-data: "h.example.com. 300 IN AAAA 2001:db8:1::10"`, `local-data: "h.example.com. 300 IN AAAA 2001:db8:1::20"`,
		`local-data: "h.example.com. 300 IN AAAA 2001:db8:2::10"`, `local-data: "h.example.com. 300 IN AAAA 2001:db8:2::20"`,
		`local-data-ptr: "2001:db8:1::10 300 h.example.com."`, `local-data-ptr: "2001:db8:2::20 300 h.example.com."`,
		`local-data: "fixed.example.com. 86400 IN AAAA 2001:db8::7"`, // the control: an address still renders
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %s in:\n%s", want, text)
		}
	}
	for _, not := range []string{"2001:db8:9::", "fe80::", "192.0.2."} {
		if strings.Contains(text, "h.example.com. 300 IN AAAA "+not) {
			t.Errorf("an address of %s is in an answer:\n%s", not, text)
		}
	}
	// The prefix goes away (no commit, only the address): the answers go with it, and the fixed one stays.
	after := renderWith(t, rows("2001:db8:2::1/64"))
	if strings.Contains(after, "2001:db8:1::10") || !strings.Contains(after, "2001:db8:2::10") || !strings.Contains(after, "fixed.example.com. 86400 IN AAAA 2001:db8::7") {
		t.Errorf("a prefix change was not followed:\n%s", after)
	}
	// No prefix at all: the record is dormant, with no data and no local zone.
	none := renderWith(t, rows())
	if strings.Contains(none, "h.example.com") || !strings.Contains(none, "fixed.example.com") {
		t.Errorf("an alias with no prefix made a record:\n%s", none)
	}
}

// An access entry on a DHCP network allows that network's prefix, and a network of another prefix
// stays out (the control).
func TestAccessNetwork(t *testing.T) {
	c := cfg(t, map[string][]map[string]any{
		"/ip/dhcp-server/network": {{"address": "192.0.2.0/24"}, {"address": "198.51.100.0/24"}},
	})
	var id string
	for _, r := range c.Rows("/ip/dhcp-server/network") {
		if r.Get("address").Str() == "192.0.2.0/24" {
			id = r.ID
		}
	}
	b := c.Edit()
	row := schema.NewRow(schema.NewID(), "")
	for k, v := range map[string]string{"src-type": "network", "network": id, "action": "allow"} {
		val, err := dnss.Access.Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatal(err)
		}
		row = row.With(k, val)
	}
	b.Put(dnss.AccessPath, row)
	c = b.Done()
	text := Render(c, Paths{Dir: "/run/u", User: "unbound"}, time.Now(), Inputs{Eff: effFor(t, c)}).Text
	if !strings.Contains(text, "access-control: 192.0.2.0/24 allow") {
		t.Errorf("the network's prefix is not allowed:\n%s", text)
	}
	if strings.Contains(text, "198.51.100.0/24") {
		t.Errorf("a network no entry names is in the access list:\n%s", text)
	}
	// A deleted network leaves the entry with nothing to allow, which opens nothing.
	b = c.Edit()
	b.Delete("/ip/dhcp-server/network", id)
	text = Render(b.Done(), Paths{Dir: "/run/u", User: "unbound"}, time.Now(), Inputs{}).Text
	if strings.Contains(text, "192.0.2.0/24") {
		t.Errorf("an entry whose network is gone still allows its prefix:\n%s", text)
	}
}

// A-3733: an AAAA record's address-alias reads the interface's addresses as the kernel has them, so a
// SLAAC address (one no /ip/address row holds) is answered, and a deprecated one only with
// include-deprecated. The controls: an IPv4 address and a link-local one on the same interface are not
// answered; an address of another interface is not; with the kernel reading nothing, the answer is the
// config's alone.
func TestStaticAddressAliasAnswersASLAACAddress(t *testing.T) {
	saved := kernelAddrs
	t.Cleanup(func() { kernelAddrs = saved })
	slaac := netip.MustParseAddr("2001:db8:5:0:a8bb:ccff:fedd:ee11")
	deprecated := netip.MustParseAddr("2001:db8:6:0:a8bb:ccff:fedd:ee11")
	kernel := map[string][]liveaddr.KernelAddr{
		"lan0": {
			{Addr: slaac, Bits: 64, Global: true},
			{Addr: deprecated, Bits: 64, Global: true, Deprecated: true},
			{Addr: netip.MustParseAddr("192.0.2.1"), Bits: 24, Global: true},
			{Addr: netip.MustParseAddr("fe80::a8bb:ccff:fedd:ee11"), Bits: 64},
		},
		"wan0": {{Addr: netip.MustParseAddr("2001:db8:7::1"), Bits: 64, Global: true}},
	}
	kernelAddrs = func(i string) []liveaddr.KernelAddr { return kernel[i] }
	rows := func(alias map[string]any) map[string][]map[string]any {
		base := map[string]any{"name": "hosts", "type": "dynamic-ipv6-host", "interface": "lan0", "entries": []string{"::10"}}
		for k, v := range alias {
			base[k] = v
		}
		return map[string][]map[string]any{
			"/firewall/alias-list": {base},
			dnss.StaticPath:        {{"name": "h.example.com", "type": "AAAA", "address-alias": "hosts", "ttl": "5m"}},
		}
	}
	text := renderWith(t, rows(nil))
	if !strings.Contains(text, `h.example.com. 300 IN AAAA 2001:db8:5::10`) {
		t.Errorf("the SLAAC address's prefix is not answered:\n%s", text)
	}
	for _, not := range []string{"2001:db8:7::10", "fe80::", "192.0.2.", "::10", "::20"} {
		if strings.Contains(text, "h.example.com. 300 IN AAAA "+not) {
			t.Errorf("%s is answered:\n%s", not, text)
		}
	}
	// include-deprecated is on unless turned off, as the firewall's alias has it: the old prefix is
	// answered, and with it off it is not.
	if !strings.Contains(text, "2001:db8:6::10") {
		t.Errorf("a deprecated address is not answered by default:\n%s", text)
	}
	if off := renderWith(t, rows(map[string]any{"include-deprecated": false})); strings.Contains(off, "2001:db8:6::10") || !strings.Contains(off, "2001:db8:5::10") {
		t.Errorf("include-deprecated=no:\n%s", off)
	}
	// The control: the kernel reads nothing, and the config has no address, so the record is dormant.
	kernelAddrs = func(string) []liveaddr.KernelAddr { return nil }
	if none := renderWith(t, rows(nil)); strings.Contains(none, "h.example.com") {
		t.Errorf("a record answered with no address anywhere:\n%s", none)
	}
}

package dns_test

import (
	"net/netip"
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	dnss "flintwall.org/flintwall/internal/schema/dns"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

func effOf(t *testing.T, rows []cfgRow) *schema.Effective {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	return &schema.Effective{Registry: reg, Config: build(t, rows)}
}

func addrStrings(as []netip.Addr) []string {
	var out []string
	for _, a := range as {
		out = append(out, a.String())
	}
	return out
}

// An alias's host parts go on each global prefix of its interface, and only that: a link-local and
// a unique local prefix are not used unless asked (a near miss each), IPv4 never is.
func TestAliasAddrs(t *testing.T) {
	alias := func(f m) cfgRow {
		g := m{"name": "hosts", "type": "dynamic-ipv6-host", "interface": "lan0", "entries": []string{"::10", "::20"}}
		for k, v := range f {
			g[k] = v
		}
		return row("/firewall/alias-list", g)
	}
	addr := func(a string) cfgRow { return row(ipfam.AddressPathFor(a), m{"address": a, "interface": "lan0"}) }
	for _, c := range []struct {
		name string
		rows []cfgRow
		want []string
	}{
		{"one prefix, two hosts", []cfgRow{alias(nil), addr("2001:db8:1::1/64")}, []string{"2001:db8:1::10", "2001:db8:1::20"}},
		{"a second prefix follows", []cfgRow{alias(nil), addr("2001:db8:1::1/64"), addr("2001:db8:2::1/64")}, []string{"2001:db8:1::10", "2001:db8:1::20", "2001:db8:2::10", "2001:db8:2::20"}},
		{"IPv4 and link-local are no prefix", []cfgRow{alias(nil), addr("192.0.2.1/24"), addr("fe80::1/64")}, nil},
		{"unique local only when asked", []cfgRow{alias(nil), addr("fd00:db8::1/64")}, nil},
		{"unique local asked for", []cfgRow{alias(map[string]any{"include-ula": true}), addr("fd00:db8::1/64")}, []string{"fd00:db8::10", "fd00:db8::20"}},
		{"another interface's prefix is not used", []cfgRow{alias(nil), row("/ipv6/address", m{"address": "2001:db8:3::1/64", "interface": "lan1"})}, nil},
		{"a disabled alias holds nothing", []cfgRow{alias(map[string]any{"disabled": true}), addr("2001:db8:1::1/64")}, nil},
		{"a host part that reaches into the prefix is dropped", []cfgRow{alias(map[string]any{"entries": []string{"::10"}}), addr("2001:db8:1::1/127")}, nil},
	} {
		got := addrStrings(dnss.AliasAddrs(effOf(t, c.rows), "hosts"))
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	// A different name, or an alias of another type, is nothing.
	e := effOf(t, []cfgRow{row("/firewall/alias-list", m{"name": "hosts", "type": "host", "entries": []string{"2001:db8:1::10"}}), row("/ipv6/address", m{"address": "2001:db8:1::1/64", "interface": "lan0"})})
	if got := dnss.AliasAddrs(e, "hosts"); got != nil {
		t.Errorf("a host alias gave %v", got)
	}
}

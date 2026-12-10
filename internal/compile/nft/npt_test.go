package nft

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A-173: nptv6 is a prefix translation each way on out-interface, IPv6 alone, leaving the box's own
// addresses alone, and proxy-ndp asks the control plane to answer for what it uses.
func TestNPTv6Compiles(t *testing.T) {
	o := compile(t, map[string][]map[string]any{
		fw.ZonePath: zones(),
		fw.NATPath: {
			{"action": "nptv6", "family": "ipv6", "inside-prefix": "fd00:db8:1::/64", "outside-prefix": "2001:db8:71::/64", "out-interface": "wan0", "proxy-ndp": true},
		},
	})
	post, pre := chain(t, o, "nat_post"), chain(t, o, "nat_pre")
	if !strings.Contains(post, `oifname "wan0" ip6 saddr fd00:db8:1::/64 `) || !strings.Contains(post, "snat ip6 prefix to ip6 saddr map { fd00:db8:1::/64 : 2001:db8:71::/64 }") {
		t.Errorf("outbound:\n%s", post)
	}
	if !strings.Contains(pre, `iifname "wan0" ip6 daddr 2001:db8:71::/64 fib daddr type != local `) || !strings.Contains(pre, "dnat ip6 prefix to ip6 daddr map { 2001:db8:71::/64 : fd00:db8:1::/64 }") {
		t.Errorf("inbound:\n%s", pre)
	}
	if strings.Contains(post+pre, "ip saddr") || strings.Contains(post+pre, "snat ip ") {
		t.Errorf("an IPv4 form is in it:\n%s%s", post, pre)
	}
	want := NPTProxy{Iface: "wan0", Inside: netip.MustParsePrefix("fd00:db8:1::/64"), Outside: netip.MustParsePrefix("2001:db8:71::/64"), Hold: 5 * time.Minute, Max: 8192}
	if len(o.NPTProxy) != 1 || !o.NPTProxy[0].Equal(want) {
		t.Errorf("proxy-ndp: %+v", o.NPTProxy)
	}
}

// A-339: the hold is the row's, forever is no hold at all, and the hosts always answered for are
// given by their outside addresses, an inside one mapped as the row maps it, each once and in order.
// The control is the row above, with neither set: five minutes and no host.
func TestNPTv6ProxyHoldAndAddresses(t *testing.T) {
	row := func(more map[string]any) *Output {
		r := map[string]any{"action": "nptv6", "family": "ipv6", "inside-prefix": "fd00:db8:1::/64", "outside-prefix": "2001:db8:71::/64", "out-interface": "wan0", "proxy-ndp": true}
		for k, v := range more {
			r[k] = v
		}
		return compile(t, map[string][]map[string]any{fw.ZonePath: zones(), fw.NATPath: {r}})
	}
	o := row(map[string]any{"proxy-ndp-hold": "30m", "proxy-ndp-addresses": []any{"2001:db8:71::80", "fd00:db8:1::25", "fd00:db8:1::80"}})
	if len(o.NPTProxy) != 1 {
		t.Fatalf("%+v", o.NPTProxy)
	}
	p := o.NPTProxy[0]
	if p.Hold != 30*time.Minute || p.Forever {
		t.Errorf("hold: %s, forever %v", p.Hold, p.Forever)
	}
	if want := []netip.Addr{netip.MustParseAddr("2001:db8:71::25"), netip.MustParseAddr("2001:db8:71::80")}; !slices.Equal(p.Always, want) {
		t.Errorf("always: %v, wanted %v", p.Always, want)
	}
	if p := row(map[string]any{"proxy-ndp-hold": "unlimited"}).NPTProxy[0]; !p.Forever || p.Hold != 0 || len(p.Always) != 0 {
		t.Errorf("forever: %+v", p)
	}
}

func TestMapPrefixKeepsTheHostPart(t *testing.T) {
	for _, c := range []struct{ a, from, to, want string }{
		{"fd00:db8:1::5", "fd00:db8:1::/64", "2001:db8:71::/64", "2001:db8:71::5"},
		{"fd00:db8:1:0:aaaa:bbbb:cccc:dddd", "fd00:db8:1::/64", "2001:db8:71::/64", "2001:db8:71:0:aaaa:bbbb:cccc:dddd"},
		{"fd00:db8:1:ff::1", "fd00:db8:1::/56", "2001:db8:7100::/56", "2001:db8:7100:ff::1"},
		{"fd00:db8:1:5::1", "fd00:db8:1::/60", "2001:db8:71:a0::/60", "2001:db8:71:a5::1"},
	} {
		got := fw.MapPrefix(netip.MustParseAddr(c.a), netip.MustParsePrefix(c.from), netip.MustParsePrefix(c.to))
		if got.String() != c.want {
			t.Errorf("%s from %s to %s: %s, wanted %s", c.a, c.from, c.to, got, c.want)
		}
	}
}

// A-2382: the row's proxy-ndp-max reaches the control plane, 8192 where it isn't set, and a row that asks
// for another number is not the same row.
func TestNPTv6ProxyMaxIsCompiled(t *testing.T) {
	row := func(more map[string]any) NPTProxy {
		r := map[string]any{"action": "nptv6", "family": "ipv6", "inside-prefix": "fd00:db8:1::/64", "outside-prefix": "2001:db8:71::/64", "out-interface": "wan0", "proxy-ndp": true}
		for k, v := range more {
			r[k] = v
		}
		o := compile(t, map[string][]map[string]any{fw.ZonePath: zones(), fw.NATPath: {r}})
		if len(o.NPTProxy) != 1 {
			t.Fatalf("%+v", o.NPTProxy)
		}
		return o.NPTProxy[0]
	}
	def, big := row(nil), row(map[string]any{"proxy-ndp-max": 100000})
	if def.Max != 8192 {
		t.Errorf("default: %d", def.Max)
	}
	if big.Max != 100000 {
		t.Errorf("set: %d", big.Max)
	}
	if def.Equal(big) {
		t.Error("two rows with different caps are the same")
	}
}

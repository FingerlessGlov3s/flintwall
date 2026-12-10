package kea

import (
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// subnets6 is a compiled DHCPv6 config's subnets, shared network or not, by prefix.
func subnets6(t *testing.T, cfg []byte) map[string]map[string]any {
	t.Helper()
	c6 := decode(t, cfg, "Dhcp6")
	subs, _ := c6["subnet6"].([]any)
	if sn, ok := c6["shared-networks"].([]any); ok {
		subs = sn[0].(map[string]any)["subnet6"].([]any)
	}
	out := map[string]map[string]any{}
	for _, s := range subs {
		m := s.(map[string]any)
		out[m["subnet"].(string)] = m
	}
	return out
}

// A delegation's lifetimes (the ISP deprecating it, RFC 9096's caps) fall on the subnet that
// holds its pd-pools, which is a subnet of its own, and not on a static ULA /64's addresses. The
// controls: the ULA keeps the configured lifetimes with the delegation deprecated, and the delegation's
// own subnet carries the deprecation, so the cap is not lost.
func TestDelegationLifetimesStayOffTheULA(t *testing.T) {
	e := build(t,
		rowSpec{"/ipv6/pool", map[string]any{"name": "isp", "prefix-length": 56}},
		rowSpec{"/ipv6/address", map[string]any{"address": "fd00:1:2:3::1/64", "interface": "lan0"}},
		rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": true, "delegate-pool": "isp", "delegate-length": 60}},
	)
	addrs := map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("fd00:1:2:3::1/64"), Static: true}}}
	pools := func(name string) (netip.Prefix, time.Duration, time.Duration, bool) {
		return netip.MustParsePrefix("2001:db8:7700::/56"), 0, 1000 * time.Second, name == "isp"
	}
	out, err := Compile(Input{Eff: e, Paths: paths(), Addrs: addrs, Pools: pools})
	if err != nil {
		t.Fatal(err)
	}
	subs := subnets6(t, out.Config6)
	ula, pd := subs["fd00:1:2:3::/64"], subs["2001:db8:7700::/56"]
	if ula == nil || pd == nil {
		t.Fatalf("want the ULA /64 and the delegation's subnet, got %v", subs)
	}
	if ula["pd-pools"] != nil || pd["pd-pools"] == nil {
		t.Errorf("the pd-pools are on the ULA's subnet, or not on the delegation's: %v", subs)
	}
	if ula["preferred-lifetime"] != 2700.0 || ula["valid-lifetime"] != 5400.0 {
		t.Errorf("the ULA's lifetimes %v and %v, want the configured 2700 and 5400", ula["preferred-lifetime"], ula["valid-lifetime"])
	}
	if pd["preferred-lifetime"] != 0.0 || pd["valid-lifetime"] != 900.0 {
		t.Errorf("the delegation's lifetimes %v and %v, want 0 and 900", pd["preferred-lifetime"], pd["valid-lifetime"])
	}
	if !strings.Contains(string(out.Config6), `"shared-networks"`) {
		t.Error("the subnets of one interface share a network, or Kea allocates from one alone")
	}
}

// A static lease's prefix-id is not delegated where it covers a /64 that delegate-exclude
// keeps back, or one the box uses itself, and the server's status says which reservation was left out.
// The controls: a reservation clear of both is delegated, and the pools' own carve is unchanged.
func TestReservedPrefixKeepsToTheExclusions(t *testing.T) {
	// A named pool, whose prefix is known only when compiling: validation can't check it (a pool
	// written as a prefix is refused at commit, see the dhcpsrv test).
	e := build(t,
		rowSpec{"/ipv6/pool", map[string]any{"name": "isp", "prefix-length": 56}},
		rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": false, "delegate-pool": "isp", "delegate-length": 60, "delegate-exclude": []any{"0"}}},
		rowSpec{dhcpsrv.Lease6Path, map[string]any{"server": "lan6", "duid": "00:03:00:01:02:00:00:00:00:01", "prefix-id": "0"}}, // covers excluded /64 0
		rowSpec{dhcpsrv.Lease6Path, map[string]any{"server": "lan6", "duid": "00:03:00:01:02:00:00:00:00:02", "prefix-id": "1"}}, // covers the box's own /64 0x10
		rowSpec{dhcpsrv.Lease6Path, map[string]any{"server": "lan6", "duid": "00:03:00:01:02:00:00:00:00:03", "prefix-id": "2"}}, // clear of both
	)
	addrs := map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("fd00:1:2:3::1/64"), Static: true}}, "lan1": {{Prefix: netip.MustParsePrefix("2001:db8:0:110::1/64"), Static: true}}}
	pools := func(name string) (netip.Prefix, time.Duration, time.Duration, bool) {
		return netip.MustParsePrefix("2001:db8:0:100::/56"), math.MaxInt64, math.MaxInt64, name == "isp"
	}
	out, err := Compile(Input{Eff: e, Paths: paths(), Addrs: addrs, Pools: pools})
	if err != nil {
		t.Fatal(err)
	}
	text := string(out.Config6)
	for _, bad := range []string{`"2001:db8:0:100::/60"`, `"2001:db8:0:110::/60"`} {
		if strings.Contains(text, bad) {
			t.Errorf("the reserved prefix %s covers an excluded or own /64 and is delegated:\n%s", bad, text)
		}
	}
	if !strings.Contains(text, `"2001:db8:0:120::/60"`) {
		t.Errorf("the reservation clear of both is not delegated:\n%s", text)
	}
	var why string
	for _, st := range out.Servers {
		why += st.Why
	}
	if !strings.Contains(why, "2001:db8:0:100::/60") || !strings.Contains(why, "2001:db8:0:110::/60") || strings.Contains(why, "2001:db8:0:120::/60") {
		t.Errorf("the status names the withheld prefixes: %q", why)
	}
}

// A DHCPv6 block by MAC finds the client where Kea finds a MAC with mac-sources any: its
// EUI-64 link-local address, as the source or as the relay's peer address, as well as the DUID forms
// and option 79. The expected interface identifier is worked out by hand (00:11:22:33:44:55 flips the
// universal bit of the first byte: 02:11:22:ff:fe:33:44:55). The control: a block by DUID names no
// address, and a MAC's neighbour is not matched.
func TestBlockByMACFindsTheLinkLocal(t *testing.T) {
	block := func(f map[string]any) string {
		f["server"], f["block-access"] = "lan6", true
		e := build(t,
			rowSpec{"/ipv6/address", map[string]any{"address": "2001:db8:0:100::1/64", "interface": "lan0"}},
			rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": true}},
			rowSpec{dhcpsrv.Lease6Path, f})
		addrs := map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("2001:db8:0:100::1/64"), Static: true}}}
		out, err := Compile(Input{Eff: e, Paths: paths(), Addrs: addrs})
		if err != nil {
			t.Fatal(err)
		}
		return dropTest(t, out.Config6, "Dhcp6")
	}
	got := block(map[string]any{"mac-address": "00:11:22:33:44:55"})
	for _, want := range []string{
		"substring(pkt.src,0,8) == 0xfe80000000000000 and substring(pkt.src,8,8) == 0x021122fffe334455",
		"substring(relay6[0].peeraddr,8,8) == 0x021122fffe334455",
		"substring(option[1].hex,4,6) == 0x001122334455", "relay6[0].option[79]",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the block by MAC lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "0x021122fffe334456") {
		t.Errorf("another MAC's identifier is in the test: %s", got)
	}
	if d := block(map[string]any{"duid": "00:03:00:01:00:11:22:33:44:55"}); strings.Contains(d, "pkt.src") {
		t.Errorf("a block by DUID reads an address: %s", d)
	}
}

package kea

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

type rowSpec struct {
	path   string
	fields map[string]any
}

func id(n int) string { return fmt.Sprintf("01HZZZZZZZZZZZZZZZZZZZZ%03d", n) }

// build makes an Effective from rows, each given a subnet id as the allocator would.
func build(t *testing.T, rows ...rowSpec) *schema.Effective {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	ids := map[schema.PoolName]map[string]uint32{schema.PoolDHCPSubnet: {}}
	for i, rs := range rows {
		o := reg.Object(rs.path)
		if o == nil {
			t.Fatalf("no object %s", rs.path)
		}
		rid := id(i + 1)
		if o.Kind == schema.Singleton {
			rid = schema.SingletonID
		}
		r := schema.NewRow(rid, "")
		for k, v := range rs.fields {
			f := o.Field(k)
			if f == nil {
				t.Fatalf("%s has no field %s", rs.path, k)
			}
			nv, err := f.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s=%v: %v", rs.path, k, v, err)
			}
			r = r.With(k, nv)
		}
		b.Put(rs.path, r)
		ids[schema.PoolDHCPSubnet][rid] = uint32(10 + i)
	}
	c := b.Done()
	for _, p := range schema.Errors(schema.ValidateRows(reg, c)) {
		t.Fatalf("the test's config doesn't validate: %v", p)
	}
	return &schema.Effective{Registry: reg, Config: c, IDs: ids}
}

func decode(t *testing.T, b []byte, family string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc[family].(map[string]any)
}

func paths() Paths {
	return Paths{HooksDir: "/usr/lib/kea/hooks", RunDir: "/run/flintwall/kea", DataDir: "/var/lib/kea", LegalDir: "/var/log/flintwall/dhcp",
		HookScript4: "/run/flintwall/kea/hook4", HookScript6: "/run/flintwall/kea/hook6"}
}

func lan(t *testing.T, extra ...rowSpec) *schema.Effective {
	rows := []rowSpec{
		{dhcpsrv.PoolPath, map[string]any{"name": "lanpool", "ranges": []any{"192.0.2.100-192.0.2.199"}}},
		{dhcpsrv.NetworkPath, map[string]any{"address": "192.0.2.0/24", "domain": "lan.example.net", "routes": []any{"198.51.100.0/24,192.0.2.254", "0.0.0.0/0,192.0.2.1"}, "routes-legacy": true}},
		{dhcpsrv.ServerPath, map[string]any{"name": "lan", "interface": "lan0", "address-pool": "lanpool", "lease-time": "1h"}},
		{"/ip/address", map[string]any{"address": "192.0.2.1/24", "interface": "lan0"}},
	}
	return build(t, append(rows, extra...)...)
}

func TestIPv4Server(t *testing.T) {
	e := lan(t,
		rowSpec{dhcpsrv.LeasePath, map[string]any{"server": "lan", "mac-address": "02:00:00:00:00:01", "address": "192.0.2.50", "host-name": "printer", "lease-time": "10m"}},
		rowSpec{dhcpsrv.LeasePath, map[string]any{"server": "lan", "mac-address": "02:00:00:00:00:99", "block-access": true}},
		rowSpec{dhcpsrv.ClassPath, map[string]any{"name": "phones", "vendor-class": "Aastra", "dhcp-options": []any{"tftp"}}},
		rowSpec{dhcpsrv.OptionPath, map[string]any{"name": "tftp", "code": 66, "value": "192.0.2.10"}},
		rowSpec{dhcpsrv.OptionPath, map[string]any{"name": "wpad", "code": 252, "type": "string", "value": "http://wpad.example.net/wpad.dat"}},
	)
	out, err := Compile(Input{Eff: e, Paths: paths()})
	if err != nil {
		t.Fatal(err)
	}
	if out.Config6 != nil {
		t.Error("no IPv6 server, so no kea-dhcp6 config")
	}
	c := decode(t, out.Config4, "Dhcp4")
	subs := c["subnet4"].([]any)
	if len(subs) != 1 {
		t.Fatalf("%v", subs)
	}
	sub := subs[0].(map[string]any)
	if sub["subnet"] != "192.0.2.0/24" || sub["interface"] != "lan0" || sub["valid-lifetime"] != 3600.0 || sub["id"] != 11.0 {
		t.Errorf("%v", sub)
	}
	text := string(out.Config4)
	for _, want := range []string{`"pool": "192.0.2.100 - 192.0.2.199"`, `"name": "routers"`, `"data": "192.0.2.1"`, `"hw-address": "02:00:00:00:00:01"`,
		`"ip-address": "192.0.2.50"`, `"name": "fw-lt-600"`, `"valid-lifetime": 600`, `pkt4.mac == 0x020000000099`,
		`"name": "fw-c-phones"`, `substring(option[60].hex,0,6) == 0x416173747261`, `"code": 66`,
		`"name": "fw-o-wpad"`, `"type": "string"`, `198.51.100.0/24 - 192.0.2.254, 0.0.0.0/0 - 192.0.2.1`,
		`"name": "fw-ms-classless-static-route"`, `"data": "18c63364c00002fe00c0000201"`, `"interfaces": [`, `"lan0"`,
		`"socket-name": "/run/flintwall/kea/kea4.sock"`, `"name": "/var/lib/kea/kea-leases4.csv"`, `libdhcp_run_script.so`,
		`"name": "/run/flintwall/kea/hook4"`, `libdhcp_ping_check.so`, `"enable-ping-check": true`, `libdhcp_bootp.so`} {
		if !strings.Contains(text, want) {
			t.Errorf("the config lacks %s", want)
		}
	}
	if st := out.Servers[id(3)]; st.State != "running" || len(st.Subnets) != 1 || st.Subnets[0].ID != 11 {
		t.Errorf("%+v", st)
	}
}

// A server waits, saying why, when its interface is missing, and the config leaves it out.
func TestWaitingServer(t *testing.T) {
	e := lan(t)
	out, err := Compile(Input{Eff: e, Paths: paths(), Addrs: map[string][]Addr{"lan1": nil}})
	if err != nil {
		t.Fatal(err)
	}
	if out.Config4 != nil {
		t.Errorf("with lan0 missing nothing should run: %s", out.Config4)
	}
	if st := out.Servers[id(3)]; st.State != "waiting-for-interface" {
		t.Errorf("%+v", st)
	}
	// Positive control: with lan0 there, it runs, and self is the config's address on it, ahead of one
	// the kernel has from elsewhere.
	out, _ = Compile(Input{Eff: e, Paths: paths(), Addrs: map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("192.0.2.2/24"), Valid: time.Hour}}}})
	if out.Config4 == nil || !strings.Contains(string(out.Config4), `"name": "routers"`) || !strings.Contains(string(out.Config4), `"data": "192.0.2.1"`) {
		t.Errorf("%s", out.Config4)
	}
}

func TestPolicyClasses(t *testing.T) {
	e := build(t,
		rowSpec{dhcpsrv.PoolPath, map[string]any{"name": "p", "ranges": []any{"192.0.2.0/25"}, "classes": []any{"pxe"}}},
		rowSpec{dhcpsrv.NetworkPath, map[string]any{"address": "192.0.2.0/24"}},
		rowSpec{dhcpsrv.ServerPath, map[string]any{"name": "s", "interface": "lan0", "address-pool": "p", "unknown-client-policy": "deny", "bootp-support": "none", "relay": []any{"198.51.100.1"}}},
		rowSpec{dhcpsrv.ClassPath, map[string]any{"name": "pxe", "client-arch": []any{7, 9}, "boot-file-name": "x64.efi"}},
	)
	out, err := Compile(Input{Eff: e, Paths: paths(), Addrs: map[string][]Addr{"lan0": nil}})
	if err != nil {
		t.Fatal(err)
	}
	text := string(out.Config4)
	for _, want := range []string{`"pool": "192.0.2.0 - 192.0.2.127"`, `(member('KNOWN') and member('fw-c-pxe'))`,
		`substring(option[93].hex,0,2) == 0x0007`, `"ip-addresses": [`, `"198.51.100.1"`,
		`member('BOOTP') and (pkt.iface == 'lan0' and pkt4.giaddr == 198.51.100.1)`} {
		if !strings.Contains(text, want) {
			t.Errorf("the config lacks %s\n%s", want, text)
		}
	}
	if strings.Contains(text, "libdhcp_bootp.so") {
		t.Error("bootp-support=none needs no BOOTP hook")
	}
}

func TestCarve(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:0:100::/56")
	got := carve(p, 60, []netip.Prefix{netip.MustParsePrefix("2001:db8:0:100::/64"), netip.MustParsePrefix("2001:db8:0:1f3::/64")})
	var s []string
	for _, q := range got {
		s = append(s, q.String())
	}
	want := []string{"2001:db8:0:110::/60", "2001:db8:0:120::/59", "2001:db8:0:140::/58", "2001:db8:0:180::/58", "2001:db8:0:1c0::/59", "2001:db8:0:1e0::/60"}
	if !slices.Equal(s, want) {
		t.Errorf("%v", s)
	}
	// Nothing excluded is in what's left, and everything else is.
	for i := 0; i < 256; i++ {
		q, _ := nth(p, 64, uint64(i))
		in := slices.ContainsFunc(got, func(g netip.Prefix) bool { return g.Overlaps(q) })
		excluded := i == 0 || i == 0xf3 || i>>4 == 0 || i>>4 == 0xf
		if in == excluded {
			t.Errorf("%s: in=%v", q, in)
		}
	}
}

func TestIPv6Server(t *testing.T) {
	e := build(t,
		rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": true, "delegate-pool": "2001:db8:0:100::/56", "delegate-length": 60, "domain-search": []any{"lan.example.net"}}},
		rowSpec{dhcpsrv.Lease6Path, map[string]any{"server": "lan6", "duid": "00:03:00:01:02:00:00:00:00:01", "address": "::50", "prefix-id": "3"}},
		rowSpec{"/ipv6/address", map[string]any{"address": "fd00:1:2:3::1/64", "interface": "lan0"}},
	)
	// The ULA is the config's, and the GUA came from a delegation, with lifetimes. The link-local, and a
	// permanent address the config no longer has, are left out.
	addrs := map[string][]Addr{"lan0": {
		{Prefix: netip.MustParsePrefix("2001:db8:0:100::1/64"), Preferred: 2000 * time.Second, Valid: 9000 * time.Second},
		{Prefix: netip.MustParsePrefix("fe80::1/64"), Static: true},
		{Prefix: netip.MustParsePrefix("2001:db8:9::1/64"), Static: true},
	}}
	out, err := Compile(Input{Eff: e, Paths: paths(), Addrs: addrs})
	if err != nil {
		t.Fatal(err)
	}
	c := decode(t, out.Config6, "Dhcp6")
	sn := c["shared-networks"].([]any)[0].(map[string]any)
	subs := sn["subnet6"].([]any)
	// The two /64s, and the delegation's own subnet after them.
	if len(subs) != 3 {
		t.Fatalf("%v", subs)
	}
	ulaSub, gua, pd := subs[0].(map[string]any), subs[1].(map[string]any), subs[2].(map[string]any)
	if pd["subnet"] != "2001:db8:0:100::/56" || pd["pd-pools"] == nil || ulaSub["pd-pools"] != nil || gua["pd-pools"] != nil {
		t.Errorf("the delegation's pools belong in a subnet of their own: %v", subs)
	}
	if ulaSub["subnet"] != "fd00:1:2:3::/64" || gua["subnet"] != "2001:db8:0:100::/64" || ulaSub["id"] != 80.0 || gua["id"] != 81.0 {
		t.Errorf("%v %v", ulaSub["subnet"], gua["subnet"])
	}
	// The static ULA keeps the configured lifetimes; the delegated /64 is capped by RFC 9096 and by
	// what's left of it, rounded down to five minutes.
	if ulaSub["preferred-lifetime"] != 2700.0 || ulaSub["valid-lifetime"] != 5400.0 {
		t.Errorf("ULA: %v %v", ulaSub["preferred-lifetime"], ulaSub["valid-lifetime"])
	}
	if gua["preferred-lifetime"] != 1800.0 || gua["valid-lifetime"] != 5400.0 {
		t.Errorf("GUA: %v %v", gua["preferred-lifetime"], gua["valid-lifetime"])
	}
	text := string(out.Config6)
	for _, want := range []string{`"pool": "fd00:1:2:3::1000 - fd00:1:2:3::ffff"`, `"pool": "2001:db8:0:100::1000 - 2001:db8:0:100::ffff"`,
		`"ip-addresses": [`, `"2001:db8:0:100::50"`, `"fd00:1:2:3::50"`, `"prefixes": [`, `"2001:db8:0:130::/60"`,
		`"delegated-len": 60`, `"prefix": "2001:db8:0:110::"`, `"dns-servers"`, `fd00:1:2:3::1, 2001:db8:0:100::1`,
		`"information-refresh-time"`, `"addr-reg-enable"`, `"socket-name": "/run/flintwall/kea/kea6.sock"`, `libdhcp_subnet_cmds.so`} {
		if !strings.Contains(text, want) {
			t.Errorf("the config lacks %s", want)
		}
	}
	// The box's own /64 is never delegated: no pd-pool covers it.
	if strings.Contains(text, `"prefix": "2001:db8:0:100::"`) {
		t.Error("the box's own /64 is in a pd-pool")
	}
}

// A delegate-pool naming a delegated /ipv6/pool delegates what the WAN has now, with what's left
// of it: capped by RFC 9096 while it has time, 0 preferred once deprecated, and nothing once the
// runtime has no prefix for it.
func TestDelegatedPool(t *testing.T) {
	e := build(t,
		rowSpec{"/ipv6/pool", map[string]any{"name": "isp", "prefix-length": 56}},
		rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": false, "delegate-pool": "isp", "delegate-length": 60}},
	)
	addrs := map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("fd00:1:2:3::1/64"), Static: true}}}
	cases := []struct {
		what        string
		pref, valid time.Duration
		has         bool
		wantP       float64
		wantV       float64
	}{
		{"endless", math.MaxInt64, math.MaxInt64, true, 2700, 5400},
		{"running down", 1000 * time.Second, 4000 * time.Second, true, 900, 3900},
		{"deprecated", 0, 1000 * time.Second, true, 0, 900},
		{"gone", 0, 0, false, 0, 0},
	}
	for _, c := range cases {
		pools := func(name string) (netip.Prefix, time.Duration, time.Duration, bool) {
			if name != "isp" || !c.has {
				return netip.Prefix{}, 0, 0, false
			}
			return netip.MustParsePrefix("2001:db8:7700::/56"), c.pref, c.valid, true
		}
		out, err := Compile(Input{Eff: e, Paths: paths(), Addrs: addrs, Pools: pools})
		if err != nil {
			t.Fatal(err)
		}
		text := string(out.Config6)
		if got := strings.Contains(text, `"prefix": "2001:db8:7700::"`); got != c.has {
			t.Errorf("%s: a pd-pool from the delegation: %v, not %v", c.what, got, c.has)
			continue
		}
		if !c.has {
			continue
		}
		// One subnet stands alone, and more share a network.
		c6 := decode(t, out.Config6, "Dhcp6")
		subs, _ := c6["subnet6"].([]any)
		if sn, ok := c6["shared-networks"].([]any); ok {
			subs = sn[0].(map[string]any)["subnet6"].([]any)
		}
		if len(subs) != 1 {
			t.Fatalf("%s: %v", c.what, subs)
		}
		sub := subs[0].(map[string]any)
		if sub["preferred-lifetime"] != c.wantP || sub["valid-lifetime"] != c.wantV {
			t.Errorf("%s: lifetimes %v and %v, not %v and %v", c.what, sub["preferred-lifetime"], sub["valid-lifetime"], c.wantP, c.wantV)
		}
	}
}

// T-DHCP6-3's first finding: a LAN numbered only from a delegation, its address in the kernel with no
// lifetime of its own, as the pool's address is put there. That reads as static, and isn't a static
// row, so it was left out: the server got the delegation's /56 as its only subnet, with no address
// pool. Now the address is the pool's, with the pool's lifetimes, and addresses come from its /64.
// The controls: a permanent address in no pool and no row is still left out, and so is the pool's
// address on another interface.
func TestPoolAddressWithNoLifetimeIsServed(t *testing.T) {
	e := build(t,
		rowSpec{"/ipv6/pool", map[string]any{"name": "isp"}},
		rowSpec{"/ipv6/address", map[string]any{"address": "::1/64", "interface": "lan0", "from-pool": "isp", "subnet-id": "1"}},
		rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": true, "delegate-pool": "isp", "delegate-length": 60, "address-prefixes": "global"}},
	)
	pools := func(name string) (netip.Prefix, time.Duration, time.Duration, bool) {
		if name != "isp" {
			return netip.Prefix{}, 0, 0, false
		}
		return netip.MustParsePrefix("2001:db8:a00::/56"), 600 * time.Second, 1200 * time.Second, true
	}
	addrs := map[string][]Addr{
		"lan0": {
			{Prefix: netip.MustParsePrefix("2001:db8:a00:1::1/64"), Static: true},
			{Prefix: netip.MustParsePrefix("2001:db8:9::1/64"), Static: true},
		},
		"lan1": {{Prefix: netip.MustParsePrefix("2001:db8:a00:2::1/64"), Static: true}},
	}
	out, err := Compile(Input{Eff: e, Paths: paths(), Addrs: addrs, Pools: pools})
	if err != nil {
		t.Fatal(err)
	}
	c6 := decode(t, out.Config6, "Dhcp6")
	subs, _ := c6["subnet6"].([]any)
	if sn, ok := c6["shared-networks"].([]any); ok {
		subs = sn[0].(map[string]any)["subnet6"].([]any)
	}
	subs = withoutPD(subs)
	if len(subs) != 1 {
		t.Fatalf("one subnet, the pool's /64, was expected: %v", subs)
	}
	sub := subs[0].(map[string]any)
	if sub["subnet"] != "2001:db8:a00:1::/64" || !strings.Contains(string(out.Config6), `"pool": "2001:db8:a00:1::1000 - 2001:db8:a00:1::ffff"`) {
		t.Errorf("the pool's /64 should be the subnet, with addresses: %v\n%s", sub["subnet"], out.Config6)
	}
	// The pool's lifetimes cap it, rounded down to five minutes: 600 s and 1200 s.
	if sub["preferred-lifetime"] != 600.0 || sub["valid-lifetime"] != 1200.0 {
		t.Errorf("lifetimes %v and %v, not the pool's 600 and 1200", sub["preferred-lifetime"], sub["valid-lifetime"])
	}
	if strings.Contains(string(out.Config6), "2001:db8:9::") || strings.Contains(string(out.Config6), "2001:db8:a00:2::/64") {
		t.Errorf("an address in no pool and no row, or another interface's, was served:\n%s", out.Config6)
	}
}

// T-DHCP6-3's second finding: after the ISP replaced the delegation, the server still had the old
// prefix's piece of the LAN as a subnet ahead of the new one, so a new client could be numbered from a
// prefix the ISP no longer routes here. A replaced piece, the pool row's host part in a prefix no pool
// has now, isn't served, whatever the kernel's lifetimes say yet (A-227). The controls: the current
// piece is, a dynamic /64 that isn't a pool's piece is, and with the pool waiting for a prefix, as
// with the WAN down, the old piece is still served, as nothing has replaced it.
func TestReplacedPoolPieceIsNotServed(t *testing.T) {
	e := build(t,
		rowSpec{"/ipv6/pool", map[string]any{"name": "isp"}},
		rowSpec{"/ipv6/address", map[string]any{"address": "::1/64", "interface": "lan0", "from-pool": "isp", "subnet-id": "1"}},
		rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": true, "address-prefixes": "global"}},
	)
	addrs := map[string][]Addr{"lan0": {
		{Prefix: netip.MustParsePrefix("2001:db8:b00:1::1/64"), Static: true},
		{Prefix: netip.MustParsePrefix("2001:db8:a00:1::1/64"), Preferred: 600 * time.Second, Valid: 1200 * time.Second},
		{Prefix: netip.MustParsePrefix("2001:db8:c00:1::5/64"), Preferred: 600 * time.Second, Valid: 1200 * time.Second},
	}}
	subnets := func(has bool) []string {
		pools := func(name string) (netip.Prefix, time.Duration, time.Duration, bool) {
			if name != "isp" || !has {
				return netip.Prefix{}, 0, 0, false
			}
			return netip.MustParsePrefix("2001:db8:b00::/56"), 600 * time.Second, 1200 * time.Second, true
		}
		out, err := Compile(Input{Eff: e, Paths: paths(), Addrs: addrs, Pools: pools})
		if err != nil {
			t.Fatal(err)
		}
		c6 := decode(t, out.Config6, "Dhcp6")
		subs, _ := c6["subnet6"].([]any)
		if sn, ok := c6["shared-networks"].([]any); ok {
			subs = sn[0].(map[string]any)["subnet6"].([]any)
		}
		var got []string
		for _, s := range subs {
			got = append(got, s.(map[string]any)["subnet"].(string))
		}
		return got
	}
	if got := subnets(true); !slices.Equal(got, []string{"2001:db8:b00:1::/64", "2001:db8:c00:1::/64"}) {
		t.Errorf("the current piece and the other dynamic /64, not the replaced piece: %v", got)
	}
	if got := subnets(false); !slices.Contains(got, "2001:db8:a00:1::/64") {
		t.Errorf("with the pool waiting for a prefix, nothing has replaced the old piece: %v", got)
	}
}

// T-DHCP6-3's third finding, read from round four's printout: the WAN layer keeps a replaced piece
// of a pool on the LAN as a row of its own, with no from-pool, a preferred lifetime of 0 and the
// valid lifetime it has left (A-104, A-227). The compiler took every row with no from-pool as
// static, so the old /64 was the first subnet, with the delegation's pd-pools, and its address a DNS
// server. A row with a preferred lifetime of 0 is deprecated, and isn't served. The control is the
// same row still preferred, which is served, its lifetime capped by its own valid lifetime.
func TestDeprecatedRowIsNotServed(t *testing.T) {
	compile := func(pref int) (subnets []string, text string) {
		e := build(t,
			rowSpec{"/ipv6/pool", map[string]any{"name": "isp"}},
			rowSpec{"/ipv6/address", map[string]any{"address": "::1/64", "interface": "lan0", "from-pool": "isp", "subnet-id": "1"}},
			rowSpec{"/ipv6/address", map[string]any{"address": "2001:db8:a00:1::1/64", "interface": "lan0", "preferred-lifetime": pref, "valid-lifetime": 1165, "no-dad": true}},
			rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": true, "delegate-pool": "isp", "delegate-length": 60, "address-prefixes": "global"}},
		)
		pools := func(name string) (netip.Prefix, time.Duration, time.Duration, bool) {
			return netip.MustParsePrefix("2001:db8:b00::/56"), 600 * time.Second, 1200 * time.Second, name == "isp"
		}
		addrs := map[string][]Addr{"lan0": {
			{Prefix: netip.MustParsePrefix("2001:db8:b00:1::1/64"), Static: true},
			{Prefix: netip.MustParsePrefix("2001:db8:a00:1::1/64"), Valid: 1165 * time.Second, Preferred: time.Duration(pref) * time.Second, Deprecated: pref == 0},
		}}
		out, err := Compile(Input{Eff: e, Paths: paths(), Addrs: addrs, Pools: pools})
		if err != nil {
			t.Fatal(err)
		}
		c6 := decode(t, out.Config6, "Dhcp6")
		subs, _ := c6["subnet6"].([]any)
		if sn, ok := c6["shared-networks"].([]any); ok {
			subs = sn[0].(map[string]any)["subnet6"].([]any)
		}
		for _, s := range withoutPD(subs) {
			subnets = append(subnets, s.(map[string]any)["subnet"].(string))
		}
		return subnets, string(out.Config6)
	}
	got, text := compile(0)
	if !slices.Equal(got, []string{"2001:db8:b00:1::/64"}) || strings.Contains(text, "2001:db8:a00:1::1") {
		t.Errorf("the deprecated row's /64 was served, or its address named: %v\n%s", got, text)
	}
	if !strings.Contains(text, `"prefix": "2001:db8:b00:10::"`) {
		t.Errorf("the delegation should go on from the new prefix:\n%s", text)
	}
	got, _ = compile(600)
	if !slices.Contains(got, "2001:db8:a00:1::/64") {
		t.Errorf("the control, the same row still preferred, should be served: %v", got)
	}
}

// With KEA_DUMP set, configs using most of what the compiler writes are put there, for kea-dhcp4
// -t and kea-dhcp6 -t to check, which TestKeaTakesEverySetting in test/net does on the real
// binaries.
func TestDump(t *testing.T) {
	dir := os.Getenv("KEA_DUMP")
	if dir == "" {
		t.Skip("KEA_DUMP isn't set")
	}
	c4, c6 := SampleConfigs(t, dir)
	to := os.Getenv("KEA_DUMP_TO")
	if err := os.WriteFile(to+"/k4.json", c4, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to+"/k6.json", c6, 0o644); err != nil {
		t.Fatal(err)
	}
}

// SampleConfigs compiles a config of each family that uses most of what the compiler writes.
func SampleConfigs(t *testing.T, dir string) ([]byte, []byte) {
	p := Paths{HooksDir: "/usr/lib/kea/hooks", RunDir: dir + "/run", DataDir: dir + "/db", LegalDir: dir + "/db", HookScript4: dir + "/hook.sh", HookScript6: dir + "/hook.sh"}
	e := lan(t,
		rowSpec{dhcpsrv.LeasePath, map[string]any{"server": "lan", "mac-address": "02:00:00:00:00:01", "address": "192.0.2.50", "host-name": "printer", "lease-time": "10m"}},
		rowSpec{dhcpsrv.LeasePath, map[string]any{"server": "lan", "agent-circuit-id": "eth1", "address": "192.0.2.51"}},
		rowSpec{dhcpsrv.LeasePath, map[string]any{"server": "lan", "mac-address": "02:00:00:00:00:99", "block-access": true}},
		rowSpec{dhcpsrv.ClassPath, map[string]any{"name": "phones", "vendor-class": "Aastra", "dhcp-options": []any{"tftp", "v43"}, "packet-rate-limit": 100}},
		rowSpec{dhcpsrv.OptionPath, map[string]any{"name": "tftp", "code": 66, "value": "192.0.2.10"}},
		rowSpec{dhcpsrv.OptionPath, map[string]any{"name": "wpad", "code": 252, "type": "string", "value": "http://wpad.example.net/wpad.dat", "force": true}},
		rowSpec{dhcpsrv.OptionPath, map[string]any{"name": "v43", "code": 1, "type": "ipv4-address", "value": "192.0.2.9", "space": "vendor-encapsulated", "vendor-class": "Aastra"}},
		rowSpec{dhcpsrv.OptionPath, map[string]any{"name": "v125", "code": 2, "type": "string", "value": "hello", "space": "vivso", "vendor-id": 4491}},
		rowSpec{dhcpsrv.SettingsPath, map[string]any{"forensic-log": true, "log-dhcp": true}},
	)
	out, err := Compile(Input{Eff: e, Paths: p, Addrs: map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("192.0.2.1/24")}}}})
	if err != nil {
		t.Fatal(err)
	}
	c4 := out.Config4
	e6 := build(t,
		rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": true, "delegate-pool": "2001:db8:0:100::/56", "ntp-server": []any{"self"}, "captive-portal-url": "https://portal.example.net/", "preference": 10}},
		rowSpec{dhcpsrv.Lease6Path, map[string]any{"server": "lan6", "duid": "00:03:00:01:02:00:00:00:00:01", "address": "::50", "prefix-id": "3"}},
		rowSpec{dhcpsrv.Lease6Path, map[string]any{"server": "lan6", "mac-address": "02:00:00:00:00:02", "block-access": true}},
		rowSpec{dhcpsrv.Class6Path, map[string]any{"name": "cpe", "vendor-class": "cpe", "remote-id": "r1", "mac-prefix": []any{"00:1b:63"}}},
		rowSpec{dhcpsrv.Option6Path, map[string]any{"name": "v17", "code": 1, "type": "string", "value": "x", "space": "vendor", "vendor-id": 4491}},
		rowSpec{dhcpsrv.Settings6Path, map[string]any{"server-duid-type": "EN", "server-duid-enterprise-id": 32473}},
	)
	out, err = Compile(Input{Eff: e6, Paths: p, Addrs: map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("2001:db8:0:100::1/64"), Static: true}}}})
	if err != nil {
		t.Fatal(err)
	}
	return c4, out.Config6
}

// block-access on a DHCPv6 static lease puts its client in the DROP class however the server is
// addressed. A server with no /64 on its interface (delegation only, link-local alone) once
// dropped nothing, and the blocked router was delegated a prefix. The
// expected test is written by hand from the DUID 00:03:00:01:02:00:00:00:00:01.
func TestBlockAccess6WithoutSixtyFour(t *testing.T) {
	const wantTest = `option[1].hex == 0x00030001020000000001`
	blocked := rowSpec{dhcpsrv.Lease6Path, map[string]any{"server": "lan6", "duid": "00:03:00:01:02:00:00:00:00:01", "block-access": true}}
	srv := func(addresses bool) rowSpec {
		return rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": addresses, "delegate-pool": "2001:db8:0:100::/56", "delegate-length": 60}}
	}
	ll := map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("fe80::1/64"), Static: true}}}
	gua := map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("2001:db8:0:100::1/64"), Static: true}}}
	for _, c := range []struct {
		what  string
		rows  []rowSpec
		addrs map[string][]Addr
		want  bool
	}{
		{"delegation only, link-local alone", []rowSpec{srv(false), blocked}, ll, true},
		{"control: a /64 on the interface", []rowSpec{srv(true), blocked}, gua, true},
		{"control: delegation only, no block", []rowSpec{srv(false), {dhcpsrv.Lease6Path, map[string]any{"server": "lan6", "duid": "00:03:00:01:02:00:00:00:00:01", "prefix-id": "3"}}}, ll, false},
	} {
		out, err := Compile(Input{Eff: build(t, c.rows...), Paths: paths(), Addrs: c.addrs})
		if err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		got := strings.Contains(string(out.Config6), wantTest)
		if got != c.want {
			t.Errorf("%s: DROP test for the blocked DUID present=%v, wanted %v\n%s", c.what, got, c.want, out.Config6)
		}
	}
}

func dropTest(t *testing.T, cfg []byte, family string) string {
	t.Helper()
	for _, c := range decode(t, cfg, family)["client-classes"].([]any) {
		if m := c.(map[string]any); m["name"] == "DROP" {
			return m["test"].(string)
		}
	}
	return ""
}

// block-access drops a client on its own server's packets only: the same MAC or DUID on
// another server, or relayed, is not dropped. Expected tests are written by hand.
func TestBlockAccessIsScopedToItsServer(t *testing.T) {
	e4 := lan(t,
		rowSpec{dhcpsrv.PoolPath, map[string]any{"name": "otherpool", "ranges": []any{"198.51.100.100-198.51.100.199"}}},
		rowSpec{dhcpsrv.NetworkPath, map[string]any{"address": "198.51.100.0/24"}},
		rowSpec{dhcpsrv.ServerPath, map[string]any{"name": "other", "interface": "lan1", "address-pool": "otherpool"}},
		rowSpec{"/ip/address", map[string]any{"address": "198.51.100.1/24", "interface": "lan1"}},
		rowSpec{dhcpsrv.LeasePath, map[string]any{"server": "lan", "mac-address": "02:00:00:00:00:99", "block-access": true}},
	)
	out, err := Compile(Input{Eff: e4, Paths: paths()})
	if err != nil {
		t.Fatal(err)
	}
	const want4 = `(pkt4.mac == 0x020000000099 and (pkt.iface == 'lan0' and pkt4.giaddr == 0.0.0.0))`
	if got := dropTest(t, out.Config4, "Dhcp4"); got != want4 {
		t.Errorf("v4 DROP test %q, want %q", got, want4)
	}
	e6 := build(t,
		rowSpec{"/ipv6/address", map[string]any{"address": "2001:db8:0:100::1/64", "interface": "lan0"}},
		rowSpec{"/ipv6/address", map[string]any{"address": "2001:db8:0:200::1/64", "interface": "lan1"}},
		rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": true}},
		rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "other6", "interface": "lan1", "addresses": true}},
		rowSpec{dhcpsrv.Lease6Path, map[string]any{"server": "lan6", "duid": "00:03:00:01:02:00:00:00:00:01", "block-access": true}},
	)
	addrs := map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("2001:db8:0:100::1/64"), Static: true}},
		"lan1": {{Prefix: netip.MustParsePrefix("2001:db8:0:200::1/64"), Static: true}}}
	out, err = Compile(Input{Eff: e6, Paths: paths(), Addrs: addrs})
	if err != nil {
		t.Fatal(err)
	}
	const want6 = `(option[1].hex == 0x00030001020000000001 and pkt.iface == 'lan0')`
	if got := dropTest(t, out.Config6, "Dhcp6"); got != want6 {
		t.Errorf("v6 DROP test %q, want %q", got, want6)
	}
}

// A server that serves its /64s while its delegation waits for a prefix is running, with
// the wait in Why; and an exclude beyond the pool is said to be ignored, not dropped silently.
func TestDelegationWaitAndIgnoredExclude(t *testing.T) {
	addr := rowSpec{"/ipv6/address", map[string]any{"address": "2001:db8:0:100::1/64", "interface": "lan0"}}
	addrs := map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("2001:db8:0:100::1/64"), Static: true}}}
	state := func(rows ...rowSpec) Served {
		out, err := Compile(Input{Eff: build(t, append([]rowSpec{addr}, rows...)...), Paths: paths(), Addrs: addrs})
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range out.Servers {
			return s
		}
		t.Fatal("no server")
		return Served{}
	}
	wait := rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": true, "delegate-pool": "later"}}
	pool := rowSpec{"/ipv6/pool", map[string]any{"name": "later"}}
	s := state(wait, pool)
	if s.State != "running" || !strings.Contains(s.Why, "later has no prefix yet") {
		t.Errorf("serving /64s with a waiting delegation: state %q why %q, want running and the wait in why", s.State, s.Why)
	}
	// Control: no /64 and a waiting delegation is waiting.
	noAddr := rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": false, "delegate-pool": "later"}}
	out, err := Compile(Input{Eff: build(t, noAddr, pool), Paths: paths(), Addrs: map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("fe80::1/64"), Static: true}}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, sv := range out.Servers {
		if sv.State != "waiting-for-prefix" {
			t.Errorf("no /64, waiting delegation: state %q, want waiting-for-prefix", sv.State)
		}
	}
	// An exclude past the /56's 256 /64s.
	ex := rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": true, "delegate-pool": "named", "delegate-length": 60, "delegate-exclude": []any{"1ff", "3"}}}
	s = state(ex, rowSpec{"/ipv6/pool", map[string]any{"name": "named", "prefix": "2001:db8:0:200::/56"}})
	if s.State != "running" || !strings.Contains(s.Why, "1ff") || strings.Contains(s.Why, "3 is") {
		t.Errorf("exclude 1ff is past the pool: state %q why %q, want 1ff named as ignored and 3 not", s.State, s.Why)
	}
}

// Static leases with the same lease-time share one Kea class, named by the lifetime.
func TestLeaseTimeClassesAreShared(t *testing.T) {
	var rows []rowSpec
	for i, lt := range []string{"10m", "10m", "10m", "20m"} {
		rows = append(rows, rowSpec{dhcpsrv.LeasePath, map[string]any{"server": "lan", "mac-address": fmt.Sprintf("02:00:00:00:00:%02x", i+1), "address": fmt.Sprintf("192.0.2.%d", 50+i), "lease-time": lt}})
	}
	out, err := Compile(Input{Eff: lan(t, rows...), Paths: paths()})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]float64{"fw-lt-600": 600, "fw-lt-1200": 1200}
	got := map[string]float64{}
	for _, c := range decode(t, out.Config4, "Dhcp4")["client-classes"].([]any) {
		m := c.(map[string]any)
		if n, _ := m["name"].(string); strings.HasPrefix(n, "fw-lt-") || strings.HasPrefix(n, "fw-lease-") {
			got[n], _ = m["valid-lifetime"].(float64)
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("lease-time classes %v, want %v", got, want)
	}
	// Each reservation names the class of its own lifetime.
	for _, s := range decode(t, out.Config4, "Dhcp4")["subnet4"].([]any) {
		for _, r := range s.(map[string]any)["reservations"].([]any) {
			m := r.(map[string]any)
			cls := m["client-classes"].([]any)
			wantCls := "fw-lt-600"
			if m["ip-address"] == "192.0.2.53" {
				wantCls = "fw-lt-1200"
			}
			if len(cls) != 1 || cls[0] != wantCls {
				t.Errorf("%v has classes %v, want %s", m["ip-address"], cls, wantCls)
			}
		}
	}
}

// withoutPD is the subnets that serve addresses: the delegation's own subnet carries the pd-pools alone.
func withoutPD(subs []any) []any {
	var out []any
	for _, s := range subs {
		if s.(map[string]any)["pd-pools"] == nil {
			out = append(out, s)
		}
	}
	return out
}

// A delegation with no prefix of delegate-length left after the box's own /64 says so in
// the server's reason; a /56 that delegates fifteen /60s says nothing (the control).
func TestDelegationTooSmallSaysSo(t *testing.T) {
	addr := rowSpec{"/ipv6/address", map[string]any{"address": "2001:db8:0:100::1/64", "interface": "lan0"}}
	addrs := map[string][]Addr{"lan0": {{Prefix: netip.MustParsePrefix("2001:db8:0:100::1/64"), Static: true}}}
	state := func(prefix string) (Served, *Output) {
		srv := rowSpec{dhcpsrv.Server6Path, map[string]any{"name": "lan6", "interface": "lan0", "addresses": true, "delegate-pool": "named", "delegate-length": 60}}
		out, err := Compile(Input{Eff: build(t, addr, srv, rowSpec{"/ipv6/pool", map[string]any{"name": "named", "prefix": prefix}}), Paths: paths(), Addrs: addrs})
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range out.Servers {
			return s, out
		}
		t.Fatal("no server")
		return Served{}, nil
	}
	for _, p := range []string{"2001:db8:0:100::/60", "2001:db8:0:100::/62", "2001:db8:0:100::/64"} {
		s, out := state(p)
		if !strings.Contains(s.Why, "nothing can be delegated") || strings.Contains(string(out.Config6), "pd-pools") {
			t.Errorf("%s: state %q why %q", p, s.State, s.Why)
		}
	}
	s, out := state("2001:db8:0:100::/56")
	if strings.Contains(s.Why, "nothing can be delegated") || !strings.Contains(string(out.Config6), "pd-pools") {
		t.Errorf("control, a /56: why %q", s.Why)
	}
}

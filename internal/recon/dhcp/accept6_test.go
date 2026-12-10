package dhcp

import (
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/wan"
	"flintwall.org/flintwall/internal/wan/hook"
)

// reply6 is a DHCPv6 hook environment with one IA_NA address and one IA_PD prefix.
func reply6(addr, prefix string, bits int) map[string]string {
	env := map[string]string{"reason": "BOUND6", "protocol": "dhcp6", "new_dhcp6_server_id": "00:01:02"}
	if addr != "" {
		env["new_dhcp6_ia_na1_ia_addr1"] = addr
		env["new_dhcp6_ia_na1_ia_addr1_pltime"], env["new_dhcp6_ia_na1_ia_addr1_vltime"] = "3600", "7200"
	}
	if prefix != "" {
		env["new_dhcp6_ia_pd1_prefix1"] = prefix
		env["new_dhcp6_ia_pd1_prefix1_length"] = fmt.Sprint(bits)
		env["new_dhcp6_ia_pd1_prefix1_pltime"], env["new_dhcp6_ia_pd1_prefix1_vltime"] = "3600", "7200"
	}
	return env
}

// A DHCPv6 server on the WAN segment is held to the same policy as a DHCPv4 one. Every
// refusal has an accepted delegation beside it in the same table, so a policy that refused
// everything fails.
func TestDelegationIsChecked(t *testing.T) {
	// The box has a LAN 2001:db8:1::/64 by config and a WAN address 2001:db8:ff::2.
	lan := []netip.Prefix{pfx("2001:db8:1::1/64")}
	own := []netip.Prefix{pfx("2001:db8:ff::2/128"), pfx("2001:db8:1::1/64")}
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name, prefix string
		bits         int
		ok           bool
	}{
		{"an ordinary /56", "2001:db8:100::", 56, true},
		{"a /48", "2001:db8:200::", 48, true},
		{"a /64", "2001:db8:300::", 64, true},
		{"a ULA /56", "fd00:1234:5600::", 56, true},
		{"the default prefix", "::", 0, false},
		{"all of ::/8", "::", 8, false},
		{"unspecified at /56", "::", 56, false},
		{"loopback at /64", "::1", 64, false},
		{"IPv4-mapped", "::ffff:192.0.2.0", 120, false},
		{"link-local", "fe80::", 10, false},
		{"link-local at /56", "fe80::", 56, false},
		{"multicast", "ff00::", 8, false},
		{"multicast at /16", "ff02::", 16, false},
		{"longer than the limit", "2001:db8:400::", 72, false},
		{"shorter than the limit", "2000::", 8, false},
		{"half the LAN", "2001:db8:1::", 65, false},
		{"the LAN itself", "2001:db8:1::", 64, false},
		{"a block that holds the LAN", "2001:db8::", 32, false},
		{"a block that holds the LAN at /48", "2001:db8:1::", 48, false},
		{"the neighbouring /64 of the LAN", "2001:db8:2::", 64, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l, err := ParseLease6(reply6("", c.prefix, c.bits), now)
			if err != nil {
				// An unparsable prefix is already refused: that is a pass for a refusal case.
				if c.ok {
					t.Fatal(err)
				}
				return
			}
			got, why := Accepted6(l, DefaultDelegationMin, DefaultDelegationMax, lan, own)
			if c.ok && (!got.Prefix.IsValid() || len(why) != 0) {
				t.Errorf("refused %s/%d: %v", c.prefix, c.bits, why)
			}
			if !c.ok && (got.Prefix.IsValid() || len(why) == 0) {
				t.Errorf("accepted %s/%d as %s", c.prefix, c.bits, got.Prefix)
			}
		})
	}
}

func TestIANAAddressIsChecked(t *testing.T) {
	own := []netip.Prefix{pfx("2001:db8:ff::2/128")}
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name, addr string
		ok         bool
	}{
		{"a global address", "2001:db8:ff::10", true},
		{"a ULA", "fd00::10", true},
		{"loopback", "::1", false},
		{"link-local", "fe80::10", false},
		{"multicast", "ff02::1", false},
		{"unspecified", "::", false},
		{"the box's own address", "2001:db8:ff::2", false},
		{"IPv4-mapped", "::ffff:192.0.2.9", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			// A prefix beside it keeps the lease non-empty either way.
			l, err := ParseLease6(reply6(c.addr, "2001:db8:100::", 56), now)
			if err != nil {
				t.Fatal(err)
			}
			got, why := Accepted6(l, DefaultDelegationMin, DefaultDelegationMax, nil, own)
			if got.Addr.IsValid() != c.ok || (len(why) == 0) != c.ok {
				t.Errorf("%s: kept %v, refused %v", c.addr, got.Addr, why)
			}
			if !got.Prefix.IsValid() {
				t.Error("a good prefix was lost with the address")
			}
		})
	}
}

func newTestClients(t *testing.T) *Clients {
	t.Helper()
	dir, err := store.OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	reg := effective(t, nil).Registry
	c, err := NewClients(wan.New(reg, log, func() time.Time { return now }), dir, log)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Through the hook, as dhcpcd's script reaches the core: a refused delegation never reaches the
// pool, the alias source, the null route or the status; an honest one beside it does.
func TestRefusedDelegationNeverReachesThePool(t *testing.T) {
	rows := map[string][]map[string]any{
		"/ipv6/dhcp-client": {{"interface": "wan0", "pool-name": "isp"}},
		"/ipv6/pool":        {{"name": "isp"}},
		"/ipv6/address":     {{"address": "2001:db8:1::1/64", "interface": "ether2"}},
	}
	e := effective(t, rows)
	for _, c := range []struct {
		name, prefix string
		bits         int
		fed          bool
	}{
		{"a normal /56 (control)", "2001:db8:100::", 56, true},
		{"the default prefix", "::", 0, false},
		{"half the LAN", "2001:db8:1::", 65, false},
		{"link-local", "fe80::", 10, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cl := newTestClients(t)
			cl.mu.Lock()
			cl.learn(e, e.Config)
			cl.mu.Unlock()
			cl.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("2001:db8:ff::10", c.prefix, c.bits)})
			now := time.Date(2026, 11, 18, 12, 0, 1, 0, time.UTC)
			// The lease as the hook left it, before any pass has looked at it again.
			snap, _ := cl.Snapshot(Key("wan0", 6))
			if !c.fed && snap.L6 != nil && snap.L6.Prefix.IsValid() {
				t.Errorf("the refused prefix %v is in the lease the hook kept", snap.L6.Prefix)
			}
			var fed netip.Prefix
			for _, p := range cl.Feeds(e.Config, now, true) {
				fed = p.Prefix
			}
			if c.fed != fed.IsValid() {
				t.Errorf("pool prefix %v, want fed=%v", fed, c.fed)
			}
			if c.fed && snap.L6.Prefix != pfx("2001:db8:100::/56") {
				t.Errorf("the lease kept %v", snap.L6.Prefix)
			}
			if !c.fed {
				if snap.L6 == nil || snap.L6.Prefix.IsValid() {
					t.Errorf("the refused prefix is in the lease: %+v", snap.L6)
				}
				rows := Rows6(e.Rows("/ipv6/dhcp-client")[0], snap.L6, now)
				for _, r := range rows {
					if r.Fields["type"] == "unreachable" {
						t.Errorf("a null route for the refused prefix: %v", r.Fields)
					}
				}
				if got := strings.Join(cl.Refused(Key("wan0", 6)), ";"); got != "" {
					// Refused is rebuilt by a pass; the intake's own list is checked here.
					t.Logf("refused after a pass: %s", got)
				}
				if len(cl.refused6[Key("wan0", 6)]) == 0 {
					t.Error("nothing says the prefix was refused")
				}
			}
		})
	}
}

// A delegation held already is dropped when the config comes to hold part of it.
func TestHeldDelegationIsDroppedWhenTheConfigOverlaps(t *testing.T) {
	before := effective(t, map[string][]map[string]any{"/ipv6/dhcp-client": {{"interface": "wan0", "pool-name": "isp"}}, "/ipv6/pool": {{"name": "isp"}}})
	after := effective(t, map[string][]map[string]any{"/ipv6/dhcp-client": {{"interface": "wan0", "pool-name": "isp"}}, "/ipv6/pool": {{"name": "isp"}},
		"/ipv6/address": {{"address": "2001:db8:100:5::1/64", "interface": "ether2"}}})
	cl := newTestClients(t)
	cl.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("", "2001:db8:100::", 56)})
	now := time.Date(2026, 11, 18, 12, 0, 1, 0, time.UTC)
	if p := cl.Feeds(before.Config, now, true); len(p) != 1 || !p[0].Prefix.IsValid() {
		t.Fatalf("the control: pool %+v", p)
	}
	if p := cl.Feeds(after.Config, now, true); len(p) != 1 || p[0].Prefix.IsValid() {
		t.Errorf("a delegation overlapping a configured address still feeds the pool: %+v", p)
	}
}

// The destination of a static route is a network the box has, so a server cannot delegate
// over it. The /56 beside it is the positive control, and a default route (::/0) holds nothing back.
func TestDelegationCannotCoverAStaticRoute(t *testing.T) {
	rows := map[string][]map[string]any{
		"/ipv6/dhcp-client": {{"interface": "wan0", "pool-name": "isp"}},
		"/ipv6/pool":        {{"name": "isp"}},
		"/ipv6/route": {
			{"dst-address": "2001:db8:5::/48", "gateway": []any{"2001:db8:1::2"}},
			{"dst-address": "::/0", "gateway": []any{"2001:db8:1::3"}},
		},
		"/ip/route": {
			{"dst-address": "198.51.100.0/24", "gateway": []any{"192.0.2.2"}},
		},
	}
	e := effective(t, rows)
	for _, c := range []struct {
		name, prefix string
		bits         int
		ok           bool
	}{
		{"a normal /56 (control)", "2001:db8:100::", 56, true},
		{"inside the routed /48", "2001:db8:5:100::", 56, false},
		{"the routed /48 itself", "2001:db8:5::", 48, false},
		{"holding the routed /48", "2001:db8::", 32, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cl := newTestClients(t)
			cl.mu.Lock()
			cl.learn(e, e.Config)
			cl.mu.Unlock()
			cl.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("", c.prefix, c.bits)})
			snap, _ := cl.Snapshot(Key("wan0", 6))
			got := snap.L6 != nil && snap.L6.Prefix.IsValid()
			if got != c.ok {
				t.Errorf("%s/%d: kept %v, want %v (refused: %v)", c.prefix, c.bits, got, c.ok, cl.refused6[Key("wan0", 6)])
			}
		})
	}
}

// The default is a prefix an access network would give one customer: a /32 is not one.
func TestDelegationDefaultMinimumIsAnAccessNetworksBlock(t *testing.T) {
	if DefaultDelegationMin != 48 {
		t.Fatalf("the default shortest delegation is /%d", DefaultDelegationMin)
	}
	for _, c := range []struct {
		bits int
		ok   bool
	}{{32, false}, {44, false}, {48, true}, {56, true}, {64, true}} {
		l, err := ParseLease6(reply6("", "2001:db8:100::", c.bits), time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		got, _ := Accepted6(l, DefaultDelegationMin, DefaultDelegationMax, nil, nil)
		if got.Prefix.IsValid() != c.ok {
			t.Errorf("/%d: kept %v", c.bits, got.Prefix.IsValid())
		}
	}
}

// One WAN's wide block does not take the other WAN's real delegation, whichever came first.
// Of two that overlap the longer stays; two equal ones keep the earlier. The two WANs here have
// delegations that don't overlap as the control.
func TestOverlappingDelegationsKeepTheLonger(t *testing.T) {
	rows := map[string][]map[string]any{
		"/ipv6/dhcp-client": {
			{"interface": "wan0", "pool-name": "isp", "delegation-min-length": 32},
			{"interface": "wan1", "pool-name": "isp2", "delegation-min-length": 32},
		},
		"/ipv6/pool": {{"name": "isp"}, {"name": "isp2"}},
	}
	e := effective(t, rows)
	now := time.Date(2026, 11, 18, 12, 0, 1, 0, time.UTC)
	held := func(cl *Clients, iface string) bool {
		s, _ := cl.Snapshot(Key(iface, 6))
		return s.L6 != nil && s.L6.Prefix.IsValid()
	}
	setup := func() *Clients {
		cl := newTestClients(t)
		cl.mu.Lock()
		cl.learn(e, e.Config)
		cl.mu.Unlock()
		return cl
	}
	t.Run("the wide block first", func(t *testing.T) {
		cl := setup()
		cl.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("", "2001:db8::", 32)})
		cl.Hook(hook.Message{Owner: Key("wan1", 6), Env: reply6("", "2001:db8:b::", 56)})
		if !held(cl, "wan1") {
			t.Fatalf("the real delegation was refused: %v", cl.refused6[Key("wan1", 6)])
		}
		cl.Feeds(e.Config, now, true)
		if held(cl, "wan0") {
			t.Error("the wide block is still held beside the longer one")
		}
		if !held(cl, "wan1") {
			t.Error("the real delegation was lost")
		}
	})
	t.Run("the real block first", func(t *testing.T) {
		cl := setup()
		cl.Hook(hook.Message{Owner: Key("wan1", 6), Env: reply6("", "2001:db8:b::", 56)})
		cl.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("", "2001:db8::", 32)})
		if held(cl, "wan0") || !held(cl, "wan1") {
			t.Errorf("wide held %v, real held %v", held(cl, "wan0"), held(cl, "wan1"))
		}
	})
	t.Run("equal blocks keep the earlier", func(t *testing.T) {
		cl := setup()
		cl.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("", "2001:db8:c::", 56)})
		cl.Hook(hook.Message{Owner: Key("wan1", 6), Env: reply6("", "2001:db8:c::", 56)})
		cl.Feeds(e.Config, now, true)
		if !held(cl, "wan0") || held(cl, "wan1") {
			t.Errorf("first held %v, second held %v", held(cl, "wan0"), held(cl, "wan1"))
		}
	})
	t.Run("no overlap, both held (control)", func(t *testing.T) {
		cl := setup()
		cl.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("", "2001:db8:c::", 56)})
		cl.Hook(hook.Message{Owner: Key("wan1", 6), Env: reply6("", "2001:db8:d::", 56)})
		cl.Feeds(e.Config, now, true)
		if !held(cl, "wan0") || !held(cl, "wan1") {
			t.Errorf("held %v and %v", held(cl, "wan0"), held(cl, "wan1"))
		}
	})
	t.Run("a lapsed delegation holds nothing back", func(t *testing.T) {
		cl := setup()
		cl.Hook(hook.Message{Owner: Key("wan0", 6), Env: reply6("", "2001:db8::", 32)})
		cl.Hook(hook.Message{Owner: Key("wan1", 6), Env: reply6("", "2001:db8:b::", 56)})
		later := now.Add(48 * time.Hour)
		if p := cl.peersFor(Key("wan1", 6), later); len(p) != 0 {
			t.Errorf("a lapsed lease is still a peer: %v", p)
		}
	})
}

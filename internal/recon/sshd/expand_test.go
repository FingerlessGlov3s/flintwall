package sshd

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// A range is the fewest prefixes that cover it exactly, worked out by hand.
func TestRangePrefixes(t *testing.T) {
	for _, c := range []struct {
		first, last string
		want        []string
	}{
		{"192.0.2.0", "192.0.2.255", []string{"192.0.2.0/24"}},
		{"192.0.2.1", "192.0.2.1", []string{"192.0.2.1/32"}},
		{"192.0.2.1", "192.0.2.6", []string{"192.0.2.1/32", "192.0.2.2/31", "192.0.2.4/31", "192.0.2.6/32"}},
		{"2001:db8::", "2001:db8::ffff", []string{"2001:db8::/112"}},
		{"2001:db8::fffe", "2001:db8::1:1", []string{"2001:db8::fffe/127", "2001:db8::1:0/127"}},
	} {
		var got []string
		for _, p := range RangePrefixes(netip.MustParseAddr(c.first), netip.MustParseAddr(c.last)) {
			got = append(got, p.String())
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s-%s: %v, want %v", c.first, c.last, got, c.want)
		}
	}
}

// allowed-from by alias is the alias's prefixes in sshd's Match, re-rendered as they change; an
// alias holding nothing lets nobody in; and one too large leaves sshd's Match out, with an alarm.
// password-auth-from by an alias too large turns passwords off rather than on everywhere.
func TestAllowedFromByAlias(t *testing.T) {
	held := map[string][]string{"admins": {"203.0.113.0/26", "2001:db8:5::/48"}, "empty": nil}
	s := New(Options{ConfigFile: "/x/sshd_config", Dir: "/d", Helper: "/h",
		AliasPrefixes: func(_ *schema.Config, n string) []string { return held[n] }})
	render := func(f map[string]any) State {
		t.Helper()
		st, err := s.Desired(effective(t, f))
		if err != nil {
			t.Fatal(err)
		}
		return st.(State)
	}
	st := render(map[string]any{"allowed-from": []any{"192.0.2.0/24", "admins"}})
	has(t, st.Config, "Match Address *,!192.0.2.0/24,!2001:db8:5::/48,!203.0.113.0/26")
	held["admins"] = []string{"198.51.100.7/32"}
	has(t, render(map[string]any{"allowed-from": []any{"admins"}}).Config, "Match Address *,!198.51.100.7/32")
	has(t, render(map[string]any{"allowed-from": []any{"empty"}}).Config, "Match Address *,!0.0.0.0/32")
	var big []string
	for i := 0; i < matchMax+1; i++ {
		big = append(big, fmt.Sprintf("2001:db8:%x::/48", i))
	}
	held["huge"] = big
	st = render(map[string]any{"allowed-from": []any{"huge"}, "password-auth-from": []any{"huge"}})
	if strings.Contains(st.Config, "Match Address") || !strings.Contains(st.Config, "PasswordAuthentication no") || len(st.Alerts) != 2 {
		t.Errorf("an alias too large: alerts %v\n%s", st.Alerts, st.Config)
	}
}

// listen-address by interface binds what the interface has, and loopback, with an alarm, while it
// has nothing, so sshd keeps running and is reachable from nowhere it wasn't asked to be.
func TestListenAddressByInterface(t *testing.T) {
	addrs := map[string][]netip.Addr{"mgmt0": {netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}}
	s := New(Options{ConfigFile: "/x/sshd_config", Dir: "/d", Helper: "/h",
		InterfaceAddrs: func(n string) []netip.Addr { return addrs[n] }, HasAddr: func(netip.Addr) bool { return true }})
	st, _ := s.Desired(effective(t, map[string]any{"listen-address": []any{"mgmt0", "198.51.100.5"}}))
	has(t, st.(State).Config, "ListenAddress 192.0.2.1", "ListenAddress [2001:db8::1]", "ListenAddress 198.51.100.5")
	addrs["mgmt0"] = nil
	st, _ = s.Desired(effective(t, map[string]any{"listen-address": []any{"mgmt0"}}))
	d := st.(State)
	has(t, d.Config, "ListenAddress 127.0.0.1", "ListenAddress [::1]")
	if strings.Contains(d.Config, "192.0.2.1") || len(d.Alerts) != 1 {
		t.Errorf("an interface with nothing: %v\n%s", d.Alerts, d.Config)
	}
}

package fw

import (
	"strings"
	"testing"

	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// Trace writes src and dst into a script that nft reads as root, so it writes an address or
// a prefix it has parsed, never the text it was given. Expected text is written out by hand.
func TestTraceMatchWritesOnlyParsedAddresses(t *testing.T) {
	ok := []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"src": "192.0.2.1"}, "ip saddr 192.0.2.1 "},
		{map[string]any{"dst": "198.51.100.0/24"}, "ip daddr 198.51.100.0/24 "},
		{map[string]any{"src": "2001:db8::1", "dst": "2001:db8:1::/48"}, "ip6 saddr 2001:db8::1 ip6 daddr 2001:db8:1::/48 "},
		{map[string]any{"src": " 2001:DB8::1 "}, "ip6 saddr 2001:db8::1 "},
		{map[string]any{"src": "192.0.2.1", "proto": "tcp", "dport": 443}, "ip saddr 192.0.2.1 meta l4proto tcp th dport 443 "},
	}
	for _, c := range ok {
		got, err := traceMatch(c.args)
		if err != nil || got != c.want {
			t.Errorf("%v: got %q, %v; want %q", c.args, got, err, c.want)
		}
	}
	for _, bad := range []string{
		"192.0.2.1\nflush ruleset", "192.0.2.1; flush ruleset", "192.0.2.1 accept", "any", "192.0.2.1-192.0.2.9",
		"fe80::1%eth0", "!192.0.2.1", "192.0.2.0/33", "2001:db8::/129", "{ 192.0.2.1 }", "$x", "@l_v4",
	} {
		for _, k := range []string{"src", "dst"} {
			if got, err := traceMatch(map[string]any{k: bad}); err == nil {
				t.Errorf("%s=%q was written into a script: %q", k, bad, got)
			}
		}
	}
	// The control for the refusal: the same keys with a good value are not refused.
	if _, err := traceMatch(map[string]any{"src": "192.0.2.1", "dst": "203.0.113.1"}); err != nil {
		t.Error(err)
	}
	if _, err := traceMatch(map[string]any{"proto": "tcp; drop"}); err == nil {
		t.Error("a protocol with a semicolon was accepted")
	}
}

// Two traces at once would remove each other's table, since the name is fixed, so the second is
// refused with the reason instead.
func TestOnlyOneTraceRuns(t *testing.T) {
	var s Firewall
	if !s.tracing.CompareAndSwap(false, true) {
		t.Fatal("not free at first")
	}
	_, err := s.trace(t.Context(), map[string]any{})
	if err == nil || !strings.Contains(err.Error(), "already running") {
		t.Errorf("a second trace: %v", err)
	}
}

// A trace names a protocol as the compiler does: the names the image's C library lacks or gives
// another number go as numbers, and icmp is ipv6-icmp beside an IPv6 address. The numbers are written
// out by hand from the protocol registry, not read from the compiler.
func TestTraceWritesProtocolsAsTheCompilerDoes(t *testing.T) {
	numbers := map[string]string{"gre": "47", "esp": "50", "ah": "51", "ipip": "4", "ipv6": "41", "ospf": "89", "vrrp": "112", "pim": "103", "igmp": "2", "l2tp": "115"}
	for _, name := range fwschema.ProtoNames() {
		want := name
		if n, ok := numbers[name]; ok {
			want = n
		}
		got, err := traceMatch(map[string]any{"proto": name})
		if name == "icmp" {
			want = "{ icmp, ipv6-icmp }" // no address to say which family
		}
		if err != nil || got != "meta l4proto "+want+" " {
			t.Errorf("proto=%s: %q, %v; want protocol %s", name, got, err, want)
		}
	}
	for _, c := range []struct{ src, want string }{
		{"2001:db8::1", "ip6 saddr 2001:db8::1 meta l4proto ipv6-icmp "},
		{"192.0.2.1", "ip saddr 192.0.2.1 meta l4proto icmp "}, // control: IPv4 stays icmp
	} {
		if got, _ := traceMatch(map[string]any{"src": c.src, "proto": "icmp"}); got != c.want {
			t.Errorf("src=%s proto=icmp: %q, want %q", c.src, got, c.want)
		}
	}
}

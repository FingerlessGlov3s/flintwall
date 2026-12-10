package chrony

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// A pool name that answers with other members at each lookup does not replace the sources in
// use while the answer still holds them. Control: a member that has left the answer is replaced.
func TestAPoolLookupKeepsTheSourcesInUse(t *testing.T) {
	answers := [][]string{
		{"192.0.2.3", "192.0.2.7", "192.0.2.9"},
		{"192.0.2.1", "192.0.2.3", "192.0.2.7"}, // two kept, one new member sorted first
		{"192.0.2.1", "192.0.2.2", "192.0.2.4"}, // both in use gone
	}
	var n int
	s := New(Options{Dir: t.TempDir(), Resolve: func(context.Context, string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range answers[n] {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}})
	ctx := context.Background()
	get := func() []string { return s.familyAddrs("pool.example", "ipv4", 2, true, true) }
	get() // registers the name
	s.lookupDue(ctx)
	first := get()
	if !slices.Equal(first, []string{"192.0.2.3", "192.0.2.7"}) {
		t.Fatalf("first: %v", first)
	}
	n = 1
	s.mu.Lock()
	s.lookups["pool.example"].at = time.Now().Add(-time.Hour)
	s.mu.Unlock()
	s.lookupDue(ctx)
	if got := get(); !slices.Equal(got, first) {
		t.Errorf("sources in use were replaced: %v, was %v", got, first)
	}
	n = 2
	s.mu.Lock()
	s.lookups["pool.example"].at = time.Now().Add(-time.Hour)
	s.mu.Unlock()
	s.lookupDue(ctx)
	if got := get(); slices.Contains(got, "192.0.2.3") || len(got) != 2 {
		t.Errorf("control: members that left the answer are kept: %v", got)
	}

	// IPv6 as well.
	answers = [][]string{{"2001:db8::5", "2001:db8::9"}, {"2001:db8::1", "2001:db8::5", "2001:db8::9"}}
	n = 0
	s2 := New(Options{Dir: t.TempDir(), Resolve: func(context.Context, string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range answers[n] {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}})
	g6 := func() []string { return s2.familyAddrs("pool6.example", "ipv6", 2, true, true) }
	g6()
	s2.lookupDue(ctx)
	f6 := g6()
	n = 1
	s2.mu.Lock()
	s2.lookups["pool6.example"].at = time.Now().Add(-time.Hour)
	s2.mu.Unlock()
	s2.lookupDue(ctx)
	if got := g6(); !slices.Equal(got, f6) || len(f6) != 2 {
		t.Errorf("IPv6 sources in use were replaced: %v, was %v", got, f6)
	}
}

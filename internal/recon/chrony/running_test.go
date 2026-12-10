package chrony

import (
	"context"
	"net/netip"
	"sync"
	"testing"
)

// A-4008: only the running config's names are looked up, and only what the running config gives
// chronyd is kept for status. A candidate's Desired with a new name, between two builds of the running
// config, asks for no lookup; the control is the same config built as the running one, IPv4 and IPv6.
func TestACandidatesNameIsNotLookedUp(t *testing.T) {
	for _, fam := range []string{"ipv4", "ipv6"} {
		var mu sync.Mutex
		var asked []string
		s := New(Options{Dir: "/var/lib/flintwall/ntp", Resolve: func(_ context.Context, name string) ([]netip.Addr, error) {
			mu.Lock()
			defer mu.Unlock()
			asked = append(asked, name)
			return []netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("2001:db8::7")}, nil
		}})
		srv := func(name string) row {
			return row{path: "/system/ntp/client/server", fields: map[string]any{"address": name, "family": fam}}
		}
		running := effective(t, srv("time.example.net"))
		if _, err := s.Desired(running); err != nil {
			t.Fatal(err)
		}
		s.lookupDue(context.Background())
		cand := effective(t, srv("other.example.net"))
		cand.Running = false
		if _, err := s.Desired(cand); err != nil {
			t.Fatal(err)
		}
		s.lookupDue(context.Background())
		mu.Lock()
		for _, n := range asked {
			if n == "other.example.net" {
				t.Errorf("%s: a candidate's name was looked up: %v", fam, asked)
			}
		}
		if len(asked) == 0 {
			t.Errorf("%s: the control: the running config's name was never looked up", fam)
		}
		mu.Unlock()
		cand.Running = true
		if _, err := s.Desired(cand); err != nil {
			t.Fatal(err)
		}
		s.lookupDue(context.Background())
		mu.Lock()
		found := false
		for _, n := range asked {
			found = found || n == "other.example.net"
		}
		mu.Unlock()
		if !found {
			t.Errorf("%s: the control: the same config built as the running one was not looked up", fam)
		}
	}
}

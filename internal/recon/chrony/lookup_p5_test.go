package chrony

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// A name that has never answered is looked up again on the next wake, not after lookupEvery;
// one that has answered keeps the long interval. Both families.
func TestFailedFirstLookupIsRetried(t *testing.T) {
	for _, fam := range []string{"ipv4", "ipv6"} {
		t.Run(fam, func(t *testing.T) {
			var mu sync.Mutex
			var looked int
			var fail = errors.New("the resolver is not up yet")
			s := New(Options{Dir: "/var/lib/flintwall/ntp", Resolve: func(context.Context, string) ([]netip.Addr, error) {
				mu.Lock()
				defer mu.Unlock()
				looked++
				if fail != nil {
					return nil, fail
				}
				return []netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("2001:db8::7")}, nil
			}})
			e := effective(t, row{path: "/system/ntp/client/server", fields: map[string]any{"address": "time.example.net", "family": fam}})
			st, _ := s.Desired(e)
			if len(st.(State).Unresolved) != 0 {
				t.Fatalf("before any lookup the name is not yet one with no address: %v", st.(State).Unresolved)
			}
			// The first lookup fails: that is a change, as the pass that held the alarm back is asked for
			// again, and now the name has no address of the family.
			if !s.lookupDue(context.Background()) || looked != 1 {
				t.Fatalf("the first lookup failed and asked for no new pass: looked %d", looked)
			}
			if st, _ = s.Desired(e); len(st.(State).Unresolved) != 1 {
				t.Fatalf("after a failed first lookup the name has no address: %v", st.(State).Unresolved)
			}
			// Straight after: not asked again (no hammering).
			if s.lookupDue(context.Background()) || looked != 1 {
				t.Fatalf("asked again at once: %d", looked)
			}
			// One wake later (30 s), far short of lookupEvery: asked again, and now it answers.
			s.mu.Lock()
			s.lookups["time.example.net"].at = time.Now().Add(-30 * time.Second)
			s.mu.Unlock()
			mu.Lock()
			fail = nil
			mu.Unlock()
			if !s.lookupDue(context.Background()) || looked != 2 {
				t.Fatalf("a name with no answer was not retried at the next wake: looked %d", looked)
			}
			got, _ := s.Desired(e)
			want, other := "192.0.2.7 ", "2001:db8::7 "
			if fam == "ipv6" {
				want, other = other, want
			}
			if !strings.Contains(got.(State).Sources, "server "+want) || strings.Contains(got.(State).Sources, other) {
				t.Errorf("sources after the retry:\n%s", got.(State).Sources)
			}
			// Control: a name that has an answer waits lookupEvery.
			s.mu.Lock()
			s.lookups["time.example.net"].at = time.Now().Add(-time.Minute)
			s.mu.Unlock()
			if s.lookupDue(context.Background()) || looked != 2 {
				t.Errorf("a name with an answer was looked up again after a minute: %d", looked)
			}
		})
	}
}

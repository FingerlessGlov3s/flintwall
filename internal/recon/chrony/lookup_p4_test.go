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

// Desired looks nothing up. The lookups are Run's, and a failed one keeps the last answer.
func TestDesiredDoesNoLookups(t *testing.T) {
	var mu sync.Mutex
	var looked int
	answer := []netip.Addr{netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("2001:db8::9"), netip.MustParseAddr("2001:db8::7")}
	var fail error
	s := New(Options{Dir: "/var/lib/flintwall/ntp", Resolve: func(context.Context, string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		looked++
		if fail != nil {
			return nil, fail
		}
		return answer, nil
	}})
	srv := func(fam string) row {
		return row{path: "/system/ntp/client/server", fields: map[string]any{"address": "time.example.net", "family": fam, "pool": true, "maxsources": 4}}
	}
	e4, e6 := effective(t, srv("ipv4")), effective(t, srv("ipv6"))
	st, _ := s.Desired(e4)
	if looked != 0 {
		t.Fatalf("Desired made %d lookups", looked)
	}
	// Not asked yet is not "no address" (NTP-FAMILY-FIRST-1): no alarm, and the file says why.
	if len(st.(State).Unresolved) != 0 || !strings.Contains(st.(State).Sources, "not looked up yet") {
		t.Errorf("before the first lookup: unresolved %v, sources %q", st.(State).Unresolved, st.(State).Sources)
	}
	if !s.lookupDue(context.Background()) || looked != 1 {
		t.Fatalf("the first lookup: %d", looked)
	}
	got4, _ := s.Desired(e4)
	got6, _ := s.Desired(e6)
	// Sorted, whatever order the resolver answered in, and of the one family.
	if g := got4.(State).Sources; !strings.Contains(g, "server 192.0.2.7 ") || strings.Index(g, "192.0.2.7 ") > strings.Index(g, "192.0.2.9 ") || strings.Contains(g, "2001:db8") {
		t.Errorf("IPv4 sources:\n%s", g)
	}
	if g := got6.(State).Sources; strings.Index(g, "2001:db8::7 ") < 0 || strings.Index(g, "2001:db8::7 ") > strings.Index(g, "2001:db8::9 ") || strings.Contains(g, "192.0.2") {
		t.Errorf("IPv6 sources:\n%s", g)
	}
	if looked != 1 {
		t.Errorf("reading the answer looked up again: %d", looked)
	}
	// Not due again: no lookup, no change.
	if s.lookupDue(context.Background()) || looked != 1 {
		t.Errorf("a lookup before its time: %d", looked)
	}
	// A failed lookup, when due, keeps the answer and the source stays.
	mu.Lock()
	fail = errors.New("the resolver is down")
	mu.Unlock()
	s.mu.Lock()
	s.lookups["time.example.net"].at = time.Now().Add(-time.Hour)
	s.mu.Unlock()
	if s.lookupDue(context.Background()) || looked != 2 {
		t.Errorf("a failed lookup: %d", looked)
	}
	after, _ := s.Desired(e4)
	if after.(State).Sources != got4.(State).Sources || len(after.(State).Unresolved) != 0 {
		t.Errorf("a failed lookup dropped the source:\n%s", after.(State).Sources)
	}
	// An answer that changed is reported, and read.
	mu.Lock()
	fail, answer = nil, []netip.Addr{netip.MustParseAddr("192.0.2.5")}
	mu.Unlock()
	s.mu.Lock()
	s.lookups["time.example.net"].at = time.Now().Add(-time.Hour)
	s.mu.Unlock()
	if !s.lookupDue(context.Background()) {
		t.Error("a changed answer was not reported")
	}
	if g, _ := s.Desired(e4); !strings.Contains(g.(State).Sources, "192.0.2.5 ") || strings.Contains(g.(State).Sources, "192.0.2.7") {
		t.Errorf("the new answer wasn't read:\n%s", g.(State).Sources)
	}
}

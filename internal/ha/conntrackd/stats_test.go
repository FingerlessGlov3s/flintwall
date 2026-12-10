package conntrackd

import (
	"os"
	"strings"
	"testing"
)

// The fixtures are conntrackd 1.4.9's own output on the lab (M12's second round), with a pair up
// and a few flows synced: testdata/s-<section>.txt is conntrackd -s <section>.
func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/s-" + name + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestCacheEntries(t *testing.T) {
	out := fixture(t, "cache")
	// The external cache's count changed, so the two can't be confused.
	out = strings.Replace(out, "cache:external\tactive objects:\t\t           4", "cache:external\tactive objects:\t\t          40", 1)
	in, ex := CacheEntries(out)
	if in != 4 || ex != 40 {
		t.Errorf("internal %d, external %d", in, ex)
	}
	if in, ex := CacheEntries("garbage\n"); in != -1 || ex != -1 {
		t.Errorf("garbage read as %d, %d", in, ex)
	}
	s := ParseStats(out)
	for _, c := range []struct {
		section, label string
		want           int64
	}{
		{"cache internal", "creation ok", 7},
		{"cache internal", "creation failed", 0},
		{"cache internal", "update ok", 6},
		{"cache internal", "deletion created", 3},
		{"cache internal", "active entries", 4},
		{"cache internal", "total entries", 4},
		{"cache external", "update ok", 4},
		{"cache external", "creation: no memory available", 0},
	} {
		if n, ok := s.Get(c.section, c.label); !ok || n != c.want {
			t.Errorf("%s %q: %d %v, want %d", c.section, c.label, n, ok, c.want)
		}
	}
}

func TestErrors(t *testing.T) {
	net := fixture(t, "network")
	if n := Errors(net); n != 0 {
		t.Errorf("a clean link's errors: %d", n)
	}
	// Each fault, in each place it's printed, is counted once: receive and send both say "Malformed
	// messages", and the link's own error counts are on a line of two.
	for _, c := range []struct{ from, to string }{
		{"\trecv:\n\t\tMalformed messages:\t                   0", "\trecv:\n\t\tMalformed messages:\t                   1"},
		{"\tsend:\n\t\tMalformed messages:\t                   0", "\tsend:\n\t\tMalformed messages:\t                   1"},
		{"Packets lost:\t\t                   0", "Packets lost:\t\t                   1"},
		{"0 Error send", "1 Error send"},
		{"0 Error recv", "1 Error recv"},
	} {
		if !strings.Contains(net, c.from) {
			t.Fatalf("the fixture hasn't %q", c.from)
		}
		if n := Errors(strings.Replace(net, c.from, c.to, 1)); n != 1 {
			t.Errorf("%q: %d errors, want 1", c.to, n)
		}
	}
	if n := Errors(strings.Replace(fixture(t, "cache"), "creation OK/failed:\t\t           7/           0", "creation OK/failed:\t\t           7/           2", 1)); n != 2 {
		t.Errorf("cache failures %d", n)
	}
	if n := Errors(""); n != -1 {
		t.Errorf("nothing read as %d", n)
	}
}

func TestRuntimeAndLink(t *testing.T) {
	s := ParseStats(fixture(t, "runtime"))
	if n, ok := s.Get("netlink stats", "netlink overrun"); !ok || n != 0 {
		t.Errorf("netlink overrun: %d %v", n, ok)
	}
	if n, ok := s.Get("netlink stats", "events received"); !ok || n != 12 {
		t.Errorf("events received: %d %v", n, ok)
	}
	if n, ok := s.Get("runtime stats", "child: child process segfault"); !ok || n != 0 {
		t.Errorf("segfaults: %d %v %v", n, ok, s)
	}
	l := ParseStats(fixture(t, "link"))
	if n, ok := l.Get("udp traffic", "bytes sent"); !ok || n != 2576 {
		t.Errorf("bytes sent: %d %v", n, ok)
	}
	if n, ok := l.Get("udp traffic", "pckts recv"); !ok || n != 68 {
		t.Errorf("packets received: %d %v", n, ok)
	}
	q := ParseStats(fixture(t, "queue"))
	if n, ok := q.Get("queue errorq", "maximum elements"); !ok || n != 128 {
		t.Errorf("errorq's maximum: %d %v", n, ok)
	}
}

func TestCommitted(t *testing.T) {
	if n := Committed("[Sat Nov  7 10:00:00 2026] (pid=1) [notice] committing all external caches\n[Sat Nov  7 10:00:00 2026] (pid=1) [notice] Committed 1234 new entries\n"); n != 1234 {
		t.Errorf("%d", n)
	}
	if n := Committed("nothing"); n != -1 {
		t.Errorf("%d", n)
	}
}

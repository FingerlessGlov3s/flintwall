package tool

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

// A count's default is continuous for a caller watching and four or ten for one waiting for the answer
// (A-4912), and what the default gives is what the command runs: no -c for the watched ping.
func TestWatchedCountDefaults(t *testing.T) {
	w, _ := watched()
	if got := watchedDefault(w, 4); got != 0 {
		t.Errorf("watched: %d, want 0 (until stopped)", got)
	}
	if got := watchedDefault(context.Background(), 4); got != 4 {
		t.Errorf("unwatched: %d, want 4", got)
	}
	if got := num(map[string]any{"count": 4.0}, "count", watchedDefault(w, 4)); got != 4 {
		t.Errorf("a count given is kept when watched: %d", got)
	}
	for _, a := range []string{"192.0.2.1", "2001:db8::1"} {
		p := pingSpec{Target: netip.MustParseAddr(a), Count: watchedDefault(w, 4), Interval: time.Second, Timeout: time.Second}
		if got := strings.Join(pingArgv(p), " "); strings.Contains(got, "-c") {
			t.Errorf("%s watched by default: %s", a, got)
		}
		p.Count = watchedDefault(context.Background(), 4)
		if got := strings.Join(pingArgv(p), " "); !strings.Contains(got, "-c 4") {
			t.Errorf("%s unwatched by default: %s", a, got)
		}
	}
}

// watchedAll is watched that also keeps the structured lines.
func watchedAll() (context.Context, func() []map[string]any) {
	var mu sync.Mutex
	var got []map[string]any
	ctx := recon.WithStream(context.Background(), func(l map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, l)
	})
	return ctx, func() []map[string]any {
		mu.Lock()
		defer mu.Unlock()
		return append([]map[string]any(nil), got...)
	}
}

// With use-dns each hop's name is looked up as the hop is found and sent to the caller watching as it comes,
// after the hop's line; a slow resolver never holds the probing up, a lookup that never answers is cut at its
// timeout, an address seen at two hops is looked up once, and the result has every name found (A-4913). Both
// families. The control: without use-dns nothing is looked up and no name line is sent.
func TestTraceNamesComeAsTheHopsAreFound(t *testing.T) {
	old := nameTimeout
	nameTimeout = 300 * time.Millisecond
	defer func() { nameTimeout = old }()
	for _, fam := range []struct {
		name               string
		slow, fast, target netip.Addr
	}{
		{"IPv4", netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.9")},
		{"IPv6", netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("2001:db8:9::9")},
	} {
		t.Run(fam.name, func(t *testing.T) {
			ctx, lines := watchedAll()
			release := make(chan struct{})
			var mu sync.Mutex
			asked := map[string]int{}
			look := func(c context.Context, a string) ([]string, error) {
				mu.Lock()
				asked[a]++
				mu.Unlock()
				switch a {
				case fam.slow.String():
					select { // slow, then answers
					case <-release:
						return []string{"slow.example.net."}, nil
					case <-c.Done():
						return nil, c.Err()
					}
				case fam.fast.String():
					return []string{"fast.example.net."}, nil
				}
				<-c.Done() // the target's resolver never answers
				return nil, c.Err()
			}
			s := New(Options{LookupAddr: look})
			// hop 1 slow, hop 2 fast, hop 3 slow again (the same address), hop 4 the target.
			probe := func(_ context.Context, _ traceSpec, ttl, _ int) probeResult {
				switch ttl {
				case 1, 3:
					return probeResult{Addr: fam.slow, RTT: time.Millisecond, Status: "ok"}
				case 2:
					return probeResult{Addr: fam.fast, RTT: time.Millisecond, Status: "ok"}
				}
				return probeResult{Addr: fam.target, RTT: time.Millisecond, Status: "reached", Reached: true}
			}
			sp := traceSpec{Target: fam.target, FirstHop: 1, MaxHops: 10, Queries: 2, Simul: 4, names: s.newNamer(ctx)}
			start := time.Now()
			got := traceOnce(ctx, sp, probe)
			if took := time.Since(start); took > 200*time.Millisecond || len(got) != 8 {
				t.Fatalf("the probing should not wait for names: %s, %d lines", took, len(got))
			}
			// The fast name arrives while the slow one is still out, after its hop's line.
			deadline := time.Now().Add(2 * time.Second)
			hopLine, nameLine := -1, -1
			for nameLine < 0 && time.Now().Before(deadline) {
				for i, l := range lines() {
					if s, _ := l["text"].(string); strings.HasPrefix(s, " 2 ") && hopLine < 0 {
						hopLine = i
					}
					if n, ok := l["name"].(map[string]any); ok && n["address"] == fam.fast.String() {
						if n["name"] != "fast.example.net" || n["hop"] != 2 || l["text"] != nameText(fam.fast.String(), "fast.example.net") {
							t.Errorf("the name line: %v", l)
						}
						nameLine = i
					}
				}
				time.Sleep(5 * time.Millisecond)
			}
			if nameLine < 0 || hopLine < 0 || nameLine < hopLine {
				t.Fatalf("the fast name should come after its hop's line, before the slow one: hop %d name %d %v", hopLine, nameLine, lines())
			}
			close(release)
			// The target's lookup never answers: its timeout (300ms here) ends it, so the wait ends soon after.
			// A wait with no timeout fails here rather than hanging the test.
			waited := make(chan map[string]string, 1)
			go func() { waited <- sp.names.wait() }()
			var names map[string]string
			select {
			case names = <-waited:
			case <-time.After(3 * time.Second):
				t.Fatal("the lookups were still out 3s on: a lookup that never answers should be cut at its timeout")
			}
			if names[fam.slow.String()] != "slow.example.net" || names[fam.fast.String()] != "fast.example.net" {
				t.Errorf("every name found should be in the result: %v", names)
			}
			if _, ok := names[fam.target.String()]; ok {
				t.Errorf("a lookup that never answered has no name: %v", names)
			}
			mu.Lock()
			if asked[fam.slow.String()] != 1 || asked[fam.target.String()] != 1 {
				t.Errorf("each address is looked up once: %v", asked)
			}
			mu.Unlock()
			// The text line of a name is never read as a hop.
			for _, l := range lines() {
				if _, ok := l["name"]; ok && hopLineRE(l["text"].(string)) {
					t.Errorf("a name's text reads as a hop: %q", l["text"])
				}
			}

			// The control: no use-dns, no lookups and no name lines.
			ctx2, lines2 := watchedAll()
			sp.names = nil
			traceOnce(ctx2, sp, probe)
			for _, l := range lines2() {
				if _, ok := l["name"]; ok {
					t.Errorf("a name line without use-dns: %v", l)
				}
			}
		})
	}
}

// hopLineRE is how the web interface reads a hop's line (toolparse.ts hopLine).
func hopLineRE(s string) bool {
	s = strings.TrimLeft(s, " ")
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i > 0 && i < len(s) && (s[i] == ' ' || s[i] == '\t')
}

// In repeat mode an address first seen in a later round is looked up then, and named in the result.
func TestTraceRepeatNamesNewAddresses(t *testing.T) {
	ctx, _ := watchedAll()
	r1, r2, target := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("2001:db8:9::9")
	s := New(Options{LookupAddr: func(_ context.Context, a string) ([]string, error) { return []string{"h-" + strings.ReplaceAll(a, ":", "-") + ".example.net."}, nil }})
	var mu sync.Mutex
	calls := 0
	probe := func(_ context.Context, _ traceSpec, ttl, _ int) probeResult {
		if ttl == 1 {
			mu.Lock()
			calls++
			c := calls
			mu.Unlock()
			if c > 1 {
				return probeResult{Addr: r2, RTT: time.Millisecond, Status: "ok"}
			}
			return probeResult{Addr: r1, RTT: time.Millisecond, Status: "ok"}
		}
		return probeResult{Addr: target, RTT: time.Millisecond, Status: "reached", Reached: true}
	}
	sp := traceSpec{Target: target, FirstHop: 1, MaxHops: 5, Queries: 1, Simul: 4, names: s.newNamer(ctx)}
	traceRepeat(ctx, sp, probe, 2, time.Millisecond)
	names := sp.names.wait()
	for _, a := range []netip.Addr{r1, r2, target} {
		if names[a.String()] == "" {
			t.Errorf("%s should be named: %v", a, names)
		}
	}
}

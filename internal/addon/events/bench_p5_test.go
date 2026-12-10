package events

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// Measured: one pass of a stream over a source of a full lease table (50,000 rows of
// the shape the box's lease view gives), nothing changed. The cost is what every addon that
// subscribes pays every 5 seconds and after every commit and managed write.
func BenchmarkChangesFullLeaseTable(b *testing.B) {
	items := map[string]any{}
	for i := 0; i < 50000; i++ {
		items[fmt.Sprintf("192.0.2.%d-%d", i%250, i)] = map[string]any{
			"address": fmt.Sprintf("198.51.100.%d", i%250), "mac": fmt.Sprintf("02:00:5e:00:%02x:%02x", i/256%256, i%256), "hostname": fmt.Sprintf("host-%d", i),
			"expires": "2026-11-23T10:00:00Z", "server": "lan", "state": "active", "family": "ipv4", "client-id": fmt.Sprintf("01-02-00-5e-%d", i),
		}
	}
	h := NewHub()
	h.Source("dhcp.lease", func(context.Context, string) (map[string]any, error) { return items, nil })
	st := h.Open("port-mapping", []string{"dhcp.lease"})
	send := func(Message) error { return nil }
	ctx := context.Background()
	if err := st.state(ctx, send); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := st.changes(ctx, send); err != nil {
			b.Fatal(err)
		}
	}
}

// A storm of pokes (each commit and managed write is one) and of resyncs makes a few
// passes, not one for each. Counted at the source. The control: a change made after the storm still
// arrives, and a lone poke is acted on.
func TestPokeStormIsPaced(t *testing.T) {
	var mu sync.Mutex
	reads := 0
	val := "a"
	h := NewHub()
	h.Interval = time.Hour
	h.MinGap = 150 * time.Millisecond
	h.Source("interface.state", func(context.Context, string) (map[string]any, error) {
		mu.Lock()
		defer mu.Unlock()
		reads++
		return map[string]any{"wan0": map[string]any{"v": val}}, nil
	})
	st := h.Open("demo", []string{"interface.state"})
	defer st.Close()
	rec := &recorder{got: make(chan struct{}, 1<<16)} // roomy: a storm sends more than newRecorder's 100
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go st.Run(ctx, rec.send)
	rec.wait(t, 1) // the state
	start := time.Now()
	for i := 0; i < 200; i++ {
		h.Poke()
		st.Resync()
		time.Sleep(time.Millisecond)
	}
	time.Sleep(400 * time.Millisecond)
	mu.Lock()
	n, elapsed := reads-1, time.Since(start)
	val = "b"
	mu.Unlock()
	if max := int(elapsed/(150*time.Millisecond)) + 3; n > max {
		t.Errorf("%d passes in %v for 200 pokes and resyncs, want at most %d", n, elapsed, max)
	}
	if n < 1 {
		t.Error("the storm made no pass")
	}
	h.Poke()
	deadline := time.Now().Add(5 * time.Second)
	for {
		rec.mu.Lock()
		got := false
		for _, m := range rec.msgs {
			// A resync still waiting out the gap sends the new value whole, as a state, which is as good.
			if (m.Type == "change" && strings.Contains(string(m.Value), `"b"`)) || (m.Type == "state" && strings.Contains(string(m.Items["wan0"]), `"b"`)) {
				got = true
			}
		}
		rec.mu.Unlock()
		if got {
			break
		}
		if time.Now().After(deadline) {
			rec.mu.Lock()
			t.Fatalf("the change after the storm never arrived; %d messages, last %+v", len(rec.msgs), rec.msgs[len(rec.msgs)-1])
		}
		time.Sleep(10 * time.Millisecond)
	}
}

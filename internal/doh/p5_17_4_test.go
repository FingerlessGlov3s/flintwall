package doh

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

// Queries no upstream answers are logged once a minute with their count, not once each.
func TestUnansweredQueriesLogOncePerMinute(t *testing.T) {
	a := newGate(t, 0)
	a.block.Store(true)
	var buf bytes.Buffer
	f, err := New(Config{Upstreams: []Upstream{a.upstream()}, Timeout: "20ms", Backoff: "1h", CAFiles: []string{caFor(t, a)}},
		slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		if rc(f.answer(context.Background(), query(1))) != 2 { // SERVFAIL
			t.Fatal("a query nobody answered did not get SERVFAIL")
		}
	}
	got := strings.Count(buf.String(), "no DoH upstream answered")
	if got != 1 {
		t.Errorf("%d lines for 40 failed queries, want 1:\n%s", got, buf.String())
	}
	if f.noAnswer != 39 { // the first was logged and reset the count
		t.Errorf("counted %d since the line, want 39", f.noAnswer)
	}
	// The control: a working upstream logs no such line.
	b := newGate(t, 0)
	var buf2 bytes.Buffer
	f2, _ := New(Config{Upstreams: []Upstream{b.upstream()}, Timeout: "2s", CAFiles: []string{caFor(t, b)}}, slog.New(slog.NewTextHandler(&buf2, nil)))
	if rc(f2.answer(context.Background(), query(1))) != 0 || strings.Contains(buf2.String(), "no DoH upstream answered") {
		t.Errorf("a healthy upstream: %s", buf2.String())
	}
}

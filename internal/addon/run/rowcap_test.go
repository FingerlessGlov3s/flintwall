package run

import (
	"fmt"
	"io"
	"log/slog"
	"testing"
)

// S-4: an addon's row status is kept for at most MaxRowStatus rows, whatever it sends; a row already
// kept still updates past the cap (the control).
func TestRowStatusIsCapped(t *testing.T) {
	r := New(Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	r.procs["demo"] = &proc{name: "demo", running: true}
	for i := 0; i < MaxRowStatus+100; i++ {
		r.RowStatus("demo", "/addon/demo/x", fmt.Sprint(i), map[string]any{"n": i})
	}
	if n := len(r.procs["demo"].rows); n != MaxRowStatus {
		t.Fatalf("%d rows kept, want %d", n, MaxRowStatus)
	}
	if r.ReportedRow("demo", "/addon/demo/x", fmt.Sprint(MaxRowStatus+1)) != nil {
		t.Fatal("a row past the cap was kept")
	}
	r.RowStatus("demo", "/addon/demo/x", "0", map[string]any{"n": "again"})
	if got := r.ReportedRow("demo", "/addon/demo/x", "0"); got["n"] != "again" {
		t.Fatalf("the control, a kept row updated: %v", got)
	}
}

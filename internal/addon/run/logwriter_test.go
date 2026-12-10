package run

import (
	"bytes"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// An output line over the bound is cut and says so, the writer stays open, and a later line is
// logged. Control: a short line is logged whole.
func TestLogWriterSurvivesLongLine(t *testing.T) {
	var out lockedBuf
	w := logWriter(slog.New(slog.NewTextHandler(&out, nil)), "demo", "stdout")
	if _, err := w.Write([]byte("short before\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(strings.Repeat("x", 20000) + "\n")); err != nil {
		t.Fatalf("the long line closed the pipe: %v", err)
	}
	if _, err := w.Write([]byte("short after\n")); err != nil {
		t.Fatalf("a line after the long one: %v", err)
	}
	w.Close()
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(out.String(), "short after") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	s := out.String()
	for _, want := range []string{"short before", "line cut at 16384 bytes", "short after"} {
		if !strings.Contains(s, want) {
			t.Errorf("log lacks %q:\n%.400s", want, s)
		}
	}
	if strings.Contains(s, strings.Repeat("x", 16385)) {
		t.Error("the cut line was logged whole")
	}
}

package chronylog

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func line(secs string) string {
	return "2026-11-06T07:00:05Z System clock wrong by " + secs + " seconds\n"
}

// The count is of the log as it grows, and the file is cut back in place without the count
// ever going down. Controls: a log under the limit is not touched, and a line half written is not
// counted until it is whole.
func TestLogIsCountedIncrementallyAndCutBack(t *testing.T) {
	p := filepath.Join(t.TempDir(), "chronyd.log")
	if err := os.WriteFile(p, []byte("chronyd starting\n"+line("2.500000")), 0o600); err != nil {
		t.Fatal(err)
	}
	l := &Log{path: p}
	if n, kind, secs := l.Steps(); n != 1 || kind != "wrong by" || secs != "2.500000" {
		t.Fatalf("first read: %d %q %q", n, kind, secs)
	}
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	defer f.Close()
	f.WriteString("2026-11-06T07:01:05Z System clock was step")
	if n, _, _ := l.Steps(); n != 1 {
		t.Errorf("a half-written line was counted: %d", n)
	}
	f.WriteString("ped by -0.750000 seconds\n")
	if n, kind, secs := l.Steps(); n != 2 || kind != "was stepped by" || secs != "-0.750000" {
		t.Errorf("second step: %d %q %q", n, kind, secs)
	}
	if fi, _ := os.Stat(p); fi.Size() > Max {
		t.Fatal("setup: under the limit")
	}
	// Grow it past the limit with noise and 100 steps: it is cut back, and every step is still counted.
	var b strings.Builder
	for i := 0; i < 100; i++ {
		b.WriteString(line(fmt.Sprintf("%d.000000", i)))
	}
	f.WriteString(b.String())
	f.WriteString(strings.Repeat("2026-11-06T07:00:05Z Selected source 192.0.2.7 (time.example)\n", Max/60))
	n, _, secs := l.Steps()
	if n != 102 || secs != "99.000000" {
		t.Errorf("after growing: %d %q", n, secs)
	}
	fi, _ := os.Stat(p)
	if fi.Size() > Keep+200 {
		t.Errorf("the file was not cut back: %d bytes", fi.Size())
	}
	// chronyd's descriptor is still good: a step written after the cut is counted.
	f.WriteString(line("7.000000"))
	if n, _, secs := l.Steps(); n != 103 || secs != "7.000000" {
		t.Errorf("after the cut: %d %q", n, secs)
	}
	// The cut starts at a line: nothing cut in half.
	data, _ := os.ReadFile(p)
	if !strings.HasPrefix(string(data), "2026-") {
		t.Errorf("the file starts mid-line: %.40q", data)
	}
}

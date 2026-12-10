//go:build linux

package tool

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/clockguard"
	"flintwall.org/flintwall/internal/testclock"
)

// The lab's check of the capture age with the real clock: a saved capture of an hour ago, the clock stepped two days
// forward, and the sweep at the time the box now reads. The guard that watched the clock holds it; control: with
// no step, a capture 25 hours old goes by the same sweep.
func TestLabSweepAcrossARealClockStep(t *testing.T) {
	s, dir, _, _ := captureBox(t, "count")
	al := &auditLog{}
	s.o.Audit = al.write
	g := clockguard.NewReal()
	s.o.Guard = g
	g.Check()
	write := func(name string, end time.Time) {
		c := sidecar{Name: name, User: "alice", Interface: "any", Command: "tcpdump", Start: end.Add(-time.Minute), End: end, StoppedBy: "count"}
		if err := s.writeSidecar(c); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, name+".pcap"), []byte("p"), 0o600)
	}
	now := time.Now()
	write("recent", now.Add(-time.Hour))
	write("recent6", now.Add(-2*time.Hour))
	s.sweepCaptures(time.Now())
	for _, n := range []string{"recent.pcap", "recent6.pcap"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Fatalf("control: %s went with no step", n)
		}
	}
	testclock.StepSystemClock(t, 48*time.Hour)
	g.Check()
	s.sweepCaptures(time.Now())
	for _, n := range []string{"recent.pcap", "recent6.pcap"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Errorf("a real step of the clock deleted %s", n)
		}
	}
	if len(al.events("tool.capture.delete")) != 0 {
		t.Errorf("audited deletions under a hold: %v", al.events("tool.capture.delete"))
	}
}

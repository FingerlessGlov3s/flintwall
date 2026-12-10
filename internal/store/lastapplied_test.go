package store

import (
	"os"
	"path/filepath"
	"testing"
)

// LastApplied is the newest commit that was applied: a later one that reverted, failed or never got
// an outcome is not what was running. The control is a log whose newest commit was applied.
func TestLastAppliedSkipsWhatDidNotApply(t *testing.T) {
	l, p := logWith(t, 3) // revisions 1 to 3, all applied
	r, err := LastApplied(p)
	if err != nil || r.Rev != 3 {
		t.Fatalf("all applied: %v, %v", r, err)
	}
	for i, status := range []string{Reverted, ""} {
		rec := newRecord("later")
		rec.Parent = 3 + i
		if err := l.Append(rec); err != nil {
			t.Fatal(err)
		}
		if status != "" {
			if err := l.SetOutcome(Outcome{Rev: rec.Rev, Status: status, Time: fixedNow()}); err != nil {
				t.Fatal(err)
			}
		}
		if status == Reverted {
			continue
		}
	}
	r, err = LastApplied(p)
	if err != nil || r.Rev != 3 {
		t.Errorf("a reverted commit and one in flight after it: revision %v, %v (want 3)", r, err)
	}
	// reading changes nothing
	before, _ := os.ReadDir(p)
	LastApplied(p)
	after, _ := os.ReadDir(p)
	if len(before) != len(after) {
		t.Error("reading changed the directory")
	}
	if _, err := LastApplied(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("a missing directory is an error")
	}
	empty := t.TempDir()
	if _, err := LastApplied(empty); err == nil {
		t.Error("a directory with no commits is an error")
	}
}

package commit_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/testbox"
)

// blockFile makes name a directory with something in it, so the atomic write of a file of that
// name fails at the rename, as a full or failing disk would, and the file's old content is gone.
func blockFile(t *testing.T, name string) {
	t.Helper()
	os.Remove(name)
	if err := os.MkdirAll(name, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(name, "x"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func unblock(t *testing.T, name string) {
	t.Helper()
	if err := os.RemoveAll(name); err != nil {
		t.Fatal(err)
	}
}

func hasAlarm(e *commit.Engine, kind string) bool {
	for _, a := range e.Alarms() {
		if a.Kind == kind {
			return true
		}
	}
	return false
}

// failingCommit boots a box whose Probe calls at, and runs a commit that fails in apply and reverts.
func failingCommit(t *testing.T, at func(b *testbox.Box, point string)) (*testbox.Box, commit.Actor, *commit.Report) {
	t.Helper()
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	b.Options.Probe = func(point string) { at(b, point) }
	b.Restart()
	a = b.Session("alice")
	b.Kernel.Inject(fake.Fault{Kind: fake.FailApply, KeyPrefix: "link/wan0", Op: "update", Times: 1})
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
	rep := b.Commit(a, c)
	if rep.Status != commit.StatusReverted {
		t.Fatalf("the commit: %s %+v", rep.Status, rep.Failed)
	}
	return b, a, rep
}

// If the decision to revert can't be written, that is raised, not only logged: a crash
// during the revert would otherwise be resolved from a journal that doesn't say it was reverting.
func TestRevertJournalWriteFailureIsRaised(t *testing.T) {
	b, _, _ := failingCommit(t, func(b *testbox.Box, point string) {
		if point == "commit:guard:after" {
			blockFile(t, filepath.Join(b.Dir, "config", "state", "journal.json"))
		}
	})
	if !hasAlarm(b.Engine, "commit-log") {
		t.Errorf("no alarm although the revert journal could not be written: %v", b.Engine.Alarms())
	}
	// The control: with the journal writable the revert raises nothing.
	c, _, _ := failingCommit(t, func(*testbox.Box, string) {})
	if hasAlarm(c.Engine, "commit-log") {
		t.Errorf("control: a clean revert raised %v", c.Engine.Alarms())
	}
}

// A revert whose outcome can't be written is raised, and the outcome is written at the
// next chance, so later commits aren't refused as "still in flight" until a restart.
func TestRevertOutcomeWriteFailureHealsAtTheNextCommit(t *testing.T) {
	var blocked string
	b, a, _ := failingCommit(t, func(b *testbox.Box, point string) {
		if point == "commit:guard:after" && blocked == "" {
			blocked = filepath.Join(b.Dir, "config", "commits", fmt.Sprintf("%08d.outcome.json", b.Engine.StatusNow().Head))
			blockFile(t, blocked)
		}
	})
	if !hasAlarm(b.Engine, "commit-log") {
		t.Fatalf("the fault did not bite: no alarm %v", b.Engine.Alarms())
	}
	unblock(t, blocked)
	c := b.Candidate(a)
	b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1300)})
	rep := b.Commit(a, c)
	if rep.Status != commit.StatusApplied {
		t.Fatalf("the next commit: %s %+v %+v", rep.Status, rep.Failed, rep.Problems)
	}
	if hasAlarm(b.Engine, "commit-log") {
		t.Errorf("the alarm stayed after the outcome was written: %v", b.Engine.Alarms())
	}
	if _, err := os.Stat(filepath.Join(b.Dir, "config", "state", "journal.json")); err == nil {
		t.Error("the journal of the reverted commit is still there")
	}
}

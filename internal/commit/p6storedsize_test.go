package commit_test

import (
	"fmt"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox"
)

// A-3163: the value-count limit is for bodies. A config the box itself committed is read
// back whatever its number of values, so the core starts on it. The limit is lowered here so the
// test is quick; the shape (a commit applies, a restart must open it) is the finding's.
func TestStoredConfigIsNotHeldToTheBodyValueLimit(t *testing.T) {
	old := schema.MaxDecodeValues
	schema.MaxDecodeValues = 1500
	t.Cleanup(func() { schema.MaxDecodeValues = old })

	b := testbox.New(t)
	a := b.Session("root")
	c := b.Candidate(a)
	for i := 0; i < 400; i++ {
		b.Add(a, c, fake.Link.Path, testbox.F{"name": fmt.Sprintf("l%d", i), "alias": "x"})
	}
	b.MustApply(a, c)
	_, cfg := b.Engine.Running()
	snap, err := schema.Encode(cfg.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	// The control: the config really is over the body limit, so a body of it is refused.
	if _, err := schema.DecodeStrictObject(snap); err == nil {
		t.Fatal("the test config is not over the value limit")
	}
	b.Restart() // fails the test when the core can't open its own store
	_, cfg2 := b.Engine.Running()
	if got := len(cfg2.Rows(fake.Link.Path)); got != 400 {
		t.Errorf("after the restart the running config holds %d rows, want 400", got)
	}
}

// A commit whose stored result is over the byte bound is refused before anything is
// applied, with the running config untouched; one just under it, the control, applies and reads
// back.
func TestCommitIsRefusedWhenTheCoreCouldNotReadItBack(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("root")
	c := b.Candidate(a)
	b.Add(a, c, fake.Link.Path, testbox.F{"name": "first"})
	b.MustApply(a, c)
	rev0, cfg := b.Engine.Running()
	base, _ := schema.Encode(cfg.Snapshot())

	old := schema.MaxStoredConfigBytes
	schema.MaxStoredConfigBytes = len(base) + 600
	t.Cleanup(func() { schema.MaxStoredConfigBytes = old })

	// Control: a small addition fits and is read back after a restart.
	c = b.Candidate(a)
	b.Add(a, c, fake.Link.Path, testbox.F{"name": "second"})
	if r := b.MustApply(a, c); r.Rev != rev0+1 {
		t.Fatalf("the control commit: %+v", r)
	}
	b.Restart()

	rev1, _ := b.Engine.Running()
	c = b.Candidate(a)
	for i := 0; i < 20; i++ {
		b.Add(a, c, fake.Link.Path, testbox.F{"name": fmt.Sprintf("big%d", i), "alias": "padding padding padding"})
	}
	rep := b.Commit(a, c)
	if rep.Status != "rejected" && rep.Status != "refused" {
		t.Fatalf("a commit over the stored size bound: status %q, problems %+v", rep.Status, rep.Problems)
	}
	found := false
	for _, p := range rep.Problems {
		if p.Code == "E-CONFIG-SIZE" {
			found = true
		}
	}
	if !found {
		t.Errorf("no E-CONFIG-SIZE among %+v", rep.Problems)
	}
	if rev, _ := b.Engine.Running(); rev != rev1 {
		t.Errorf("the running revision moved from %d to %d", rev1, rev)
	}
	// A dry run says the same.
	c = b.Candidate(a)
	for i := 0; i < 20; i++ {
		b.Add(a, c, fake.Link.Path, testbox.F{"name": fmt.Sprintf("big%d", i), "alias": "padding padding padding"})
	}
	if rep := b.Commit(a, c, func(r *commit.Request) { r.DryRun = true }); !hasCode(rep, "E-CONFIG-SIZE") {
		t.Errorf("the dry run did not say E-CONFIG-SIZE: %+v", rep)
	}
}

// The bound is checked on the form the core reads back, which is the snapshot as it sits
// inside the record (two more spaces a line). With the bound set to exactly the stored size a commit
// applies and the core starts on it; one byte less is refused. Before the fix the second commit was
// applied and the restart failed.
func TestStoredSizeBoundIsCheckedOnTheRecordForm(t *testing.T) {
	build := func(b *testbox.Box, a commit.Actor) *commit.Report {
		c := b.Candidate(a)
		for i := 0; i < 30; i++ {
			b.Add(a, c, fake.Link.Path, testbox.F{"name": fmt.Sprintf("l%d", i), "alias": "x"})
		}
		return b.Commit(a, c)
	}
	probe := testbox.New(t)
	pa := probe.Session("root")
	if rep := build(probe, pa); rep.Status != "applied" {
		t.Fatalf("probe commit: %+v", rep)
	}
	_, cfg := probe.Engine.Running()
	alone, _ := schema.Encode(cfg.Snapshot())
	stored := store.StoredSnapshotSize(alone)
	if stored <= len(alone) {
		t.Fatalf("the stored form (%d) is not larger than the snapshot alone (%d)", stored, len(alone))
	}
	old := schema.MaxStoredConfigBytes
	t.Cleanup(func() { schema.MaxStoredConfigBytes = old })

	// Control: at exactly the stored size the commit applies and the core reads it back.
	schema.MaxStoredConfigBytes = stored
	ok := testbox.New(t)
	oa := ok.Session("root")
	if rep := build(ok, oa); rep.Status != "applied" {
		t.Fatalf("at the exact bound: %+v", rep)
	}
	ok.Restart()

	// One byte under: refused, running config untouched.
	schema.MaxStoredConfigBytes = stored - 1
	no := testbox.New(t)
	na := no.Session("root")
	rev0, _ := no.Engine.Running()
	rep := build(no, na)
	if !hasCode(rep, "E-CONFIG-SIZE") {
		t.Fatalf("one byte over the bound: status %q, %+v", rep.Status, rep.Problems)
	}
	if rev, _ := no.Engine.Running(); rev != rev0 {
		t.Errorf("running moved from %d to %d", rev0, rev)
	}
}

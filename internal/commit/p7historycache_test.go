package commit_test

import (
	"fmt"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/testbox"
)

// A record never changes, so a history list reads each once. The first list reads every
// record; the second reads none, and shows the same entries; a commit made since is read for the new
// one only. The status still follows the outcome.
func TestHistoryListReadsEachRecordOnce(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	for i := 0; i < 8; i++ {
		c := b.Candidate(root)
		b.Add(root, c, fake.Link.Path, testbox.F{"name": fmt.Sprintf("l%d", i)})
		b.MustApply(root, c)
	}
	first, err := b.Engine.History(0)
	if err != nil || len(first) < 8 {
		t.Fatalf("%d entries, %v", len(first), err)
	}
	reads := commit.RecordReads(b.Engine)
	second, err := b.Engine.History(0)
	if err != nil {
		t.Fatal(err)
	}
	if got := commit.RecordReads(b.Engine); got != reads {
		t.Errorf("the second list read %d records", got-reads)
	}
	if len(second) != len(first) || second[0].Rev != first[0].Rev || second[0].Status != "applied" || second[len(second)-1].Hash != first[len(first)-1].Hash {
		t.Errorf("the lists differ: %+v vs %+v", first[0], second[0])
	}
	c := b.Candidate(root)
	b.Add(root, c, fake.Link.Path, testbox.F{"name": "late"})
	b.MustApply(root, c)
	before := commit.RecordReads(b.Engine)
	again, _ := b.Engine.History(0)
	if len(again) != len(first)+1 {
		t.Fatalf("%d entries", len(again))
	}
	if n := commit.RecordReads(b.Engine) - before; n > 2 {
		t.Errorf("a list after one commit read %d records", n)
	}
}

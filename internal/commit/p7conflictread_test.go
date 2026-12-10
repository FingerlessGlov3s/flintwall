package commit_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/testbox"
)

// An actor who may write a path and not read it is told a staged change conflicts, and
// never the values: not in the diff, not in a refused rebase. The control is an actor who may read,
// who is shown all three.
func TestAConflictOnAPathTheActorCannotReadShowsNoValue(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	b.Base(root)
	writeOnly := func(a commit.Actor) commit.Actor {
		a.Allow = func(path, verb string) bool { return verb == "write" || (verb == "read" && path != fake.Link.Path) }
		return a
	}
	readWrite := func(a commit.Actor) commit.Actor {
		a.Allow = func(string, string) bool { return true }
		return a
	}
	run := func(mk func(commit.Actor) commit.Actor, name string) (*commit.CandidateDiff, error) {
		a := mk(b.Session(name))
		c := b.Candidate(a)
		b.Set(a, c, fake.Link.Path, "wan0", F{"mtu": num(1400)})
		cr := b.Candidate(root)
		b.Set(root, cr, fake.Link.Path, "wan0", F{"mtu": num(1300)})
		b.MustApply(root, cr)
		d, err := b.Engine.Diff(a, c)
		if err != nil {
			t.Fatal(err)
		}
		_, rerr := b.Engine.Rebase(a, c, "")
		return d, rerr
	}

	d, rerr := run(readWrite, "reader")
	if len(d.Conflicts) != 1 || d.Conflicts[0].Yours.String() != "1400" || d.Conflicts[0].Theirs.String() != "1300" {
		t.Fatalf("control: the reader's conflicts: %+v", d.Conflicts)
	}
	if rerr == nil || !strings.Contains(rerr.Error(), "1300") {
		t.Fatalf("control: the reader's rebase: %v", rerr)
	}

	// A new conflict for the second actor, on the same row.
	b2 := testbox.New(t)
	root, b = b2.Session("root"), b2
	b.Base(root)
	d, rerr = run(writeOnly, "writer")
	if len(d.Conflicts) != 1 || d.Conflicts[0].Field != "mtu" {
		t.Fatalf("the writer is not told of the conflict: %+v", d.Conflicts)
	}
	if c := d.Conflicts[0]; c.Yours.String() != "" || c.Theirs.String() != "" || c.Base.String() != "" {
		t.Errorf("the writer is shown values: %+v", c)
	}
	if rerr == nil || strings.Contains(rerr.Error(), "1300") || strings.Contains(rerr.Error(), "1400") {
		t.Errorf("the writer's refused rebase: %v", rerr)
	}
}

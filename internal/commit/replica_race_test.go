package commit_test

import (
	"context"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// A commit of node settings that lands while a replicated commit is being made is kept: the
// replica's changes are worked out from the config its base names, so the node commit is newer than
// the base and is not put back. The control is the same replica with no commit in between.
func TestApplyReplicaKeepsANodeCommitMadeMeanwhile(t *testing.T) {
	for _, meanwhile := range []bool{false, true} {
		b := testbox.New(t)
		a := testbox.Admin("alice")
		shared := schema.EmptyConfig().Edit()
		v, err := b.Registry.Object(system.NotePath).Field("note").Type.Normalize("from the primary")
		if err != nil {
			t.Fatal(err)
		}
		shared.Put(system.NotePath, schema.NewRow(schema.SingletonID, "").With("note", v))
		if meanwhile {
			defer commit.AfterReplicaCandidateForTest(func() {
				c := b.Candidate(a)
				b.Set(a, c, "/system/identity", "", testbox.F{"name": "node-b"})
				b.MustApply(a, c)
			})()
		}
		if _, err := b.Engine.ApplyReplica(context.Background(), commit.Actor{User: "alice"}, shared.Done(), "replicated from the primary, seq 3"); err != nil {
			t.Fatalf("meanwhile=%v: %v", meanwhile, err)
		}
		_, running := b.Engine.Running()
		note, _ := running.Row(system.NotePath, schema.SingletonID)
		if note.Get("note").Str() != "from the primary" {
			t.Errorf("meanwhile=%v: the replicated note is %q", meanwhile, note.Get("note").Str())
		}
		if meanwhile {
			id, _ := running.Row("/system/identity", schema.SingletonID)
			if id.Get("name").Str() != "node-b" {
				t.Errorf("the node commit made meanwhile was undone: name %q", id.Get("name").Str())
			}
		}
	}
}

package commit_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// The HA replicator's AdoptIDs lands while a commit is between resolving its numbers and
// saving them. It waits for the commit, so the commit saves what it resolved and the adoption
// follows: both survive. Without the wait the commit's save put back the state from before the
// adoption, and the primary's number was silently gone here.
func TestAdoptIDsWaitsForACommitInFlight(t *testing.T) {
	adopt := map[schema.PoolName]map[string]uint32{schema.PoolZone: {"primary-zone": 7}}
	var (
		b     *testbox.Box
		once  sync.Once
		done  = make(chan error, 1)
		early bool
	)
	b = testbox.New(t, func(o *commit.Options) {
		o.Probe = func(point string) {
			if !strings.HasSuffix(point, "record:before") || b == nil || b.Engine == nil {
				return
			}
			once.Do(func() {
				go func() { done <- b.Engine.AdoptIDs(context.Background(), adopt) }()
				// The commit is between Resolve and saving its numbers. An adoption that doesn't
				// wait for it finishes now.
				select {
				case err := <-done:
					early = true
					done <- err
				case <-time.After(300 * time.Millisecond):
				}
			})
		}
	})
	root := testbox.Admin("root")
	c := b.Candidate(root)
	b.Add(root, c, fake.Link.Path, testbox.F{"name": "wan0"})
	b.MustApply(root, c)
	if early {
		t.Error("AdoptIDs ran while a commit held the engine")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the adoption failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the adoption never finished after the commit")
	}
	if n := b.Engine.AllocatedIDs()[schema.PoolZone]["primary-zone"]; n != 7 {
		t.Errorf("the primary's number was lost: %d, want 7 (%v)", n, b.Engine.AllocatedIDs())
	}
	// The positive control: with no commit in flight, it goes straight through.
	if err := b.Engine.AdoptIDs(context.Background(), map[schema.PoolName]map[string]uint32{schema.PoolZone: {"primary-other": 9}}); err != nil {
		t.Fatal(err)
	}
	if n := b.Engine.AllocatedIDs()[schema.PoolZone]["primary-other"]; n != 9 {
		t.Errorf("an adoption with nothing in flight: %d", n)
	}
}

package commit_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/testbox"
)

func driftObjects(d []commit.DriftEntry) []string {
	var out []string
	for _, x := range d {
		out = append(out, x.Object)
	}
	return out
}

// A-4602: RecentDrift is the periodic pass's own reading while it is recent and of the running revision, and a
// fresh read of the kernel otherwise: past its age, and after a commit (whose new config the old reading was not
// compared with). A pass that finds new drift is seen by the next RecentDrift, so the health check's view is at
// most one period behind the kernel.
func TestRecentDriftIsThePassReadingOnlyWhileItHolds(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	lab := b.Add(a, c, fake.Link.Path, testbox.F{"name": "lab9"})
	b.MustApply(a, c)
	ctx := context.Background()
	if _, err := b.Engine.Reconcile(ctx, "test"); err != nil {
		t.Fatal(err)
	}
	if d, err := b.Engine.RecentDrift(ctx, time.Minute); err != nil || len(d) != 0 {
		t.Fatalf("a clean pass: %v %v", d, err)
	}

	// Removed by hand, and kept from coming back: until a reading is made the recent one stands.
	if err := b.Kernel.Do("delete", "link/lab9", nil); err != nil {
		t.Fatal(err)
	}
	b.Kernel.Inject(fake.Fault{Kind: fake.FailApply, KeyPrefix: "link/lab9"})
	if d, _ := b.Engine.RecentDrift(ctx, time.Minute); len(d) != 0 {
		t.Fatalf("a reading within its age was read again: %v", d)
	}
	// The next pass sees it, and so does RecentDrift after it.
	_, _ = b.Engine.Reconcile(ctx, "test")
	if d, _ := b.Engine.RecentDrift(ctx, time.Minute); !slices.Contains(driftObjects(d), "link/lab9") {
		t.Fatalf("the pass's drift is not in RecentDrift: %v", d)
	}

	// Past its age: a fresh read. The link is put back by hand; a fresh read finds no drift.
	b.Kernel.ClearFaults()
	if err := b.Kernel.Do("create", "link/lab9", map[string]string{"mtu": "1500", "speed": "auto", "vlan": "0"}); err != nil {
		t.Fatal(err)
	}
	if d, _ := b.Engine.RecentDrift(ctx, time.Minute); !slices.Contains(driftObjects(d), "link/lab9") {
		t.Fatalf("control: within its age the pass's reading stands: %v", d)
	}
	b.Clock.Advance(2 * time.Minute)
	if d, _ := b.Engine.RecentDrift(ctx, time.Minute); len(d) != 0 {
		t.Fatalf("an old reading was given, not a fresh one: %v", d)
	}

	// A commit since the reading: the reading is of the old config, so a fresh read. The link goes by hand
	// again and can't come back; the pass notes it; then a commit removes the link from the config.
	if err := b.Kernel.Do("delete", "link/lab9", nil); err != nil {
		t.Fatal(err)
	}
	b.Kernel.Inject(fake.Fault{Kind: fake.FailApply, KeyPrefix: "link/lab9"})
	_, _ = b.Engine.Reconcile(ctx, "test")
	if d, _ := b.Engine.RecentDrift(ctx, time.Minute); !slices.Contains(driftObjects(d), "link/lab9") {
		t.Fatalf("control: the pass's reading before the commit: %v", d)
	}
	c = b.Candidate(a)
	if _, err := b.Engine.Remove(a, c, fake.Link.Path, lab); err != nil {
		t.Fatal(err)
	}
	b.MustApply(a, c)
	if d, _ := b.Engine.RecentDrift(ctx, time.Minute); slices.Contains(driftObjects(d), "link/lab9") {
		t.Fatalf("a reading of the revision before the commit was given: %v", d)
	}
}

// A-5433, lab 10 finding 1. A difference the plan follows (a route held out of the kernel by its own failing
// check) is not drift: /system/drift does not list it, so drift-standing, which is raised from that list, never
// has it. The control: the same object missing for any other reason is listed, with its since.
func TestADifferenceThePlanFollowsIsNotListedAsDrift(t *testing.T) {
	b := testbox.New(t)
	a := b.Session("alice")
	b.Base(a)
	c := b.Candidate(a)
	b.Add(a, c, fake.Link.Path, testbox.F{"name": "lab9"})
	b.MustApply(a, c)
	ctx := context.Background()
	if err := b.Kernel.Do("delete", "link/lab9", nil); err != nil {
		t.Fatal(err)
	}
	b.Kernel.Inject(fake.Fault{Kind: fake.FailApply, KeyPrefix: "link/lab9"})

	// Control: missing and not following anything.
	d, err := b.Engine.Drift(ctx)
	if err != nil || !slices.Contains(driftObjects(d), "link/lab9") {
		t.Fatalf("control, missing for no reason the plan follows: %v %v", d, err)
	}
	b.Clock.Advance(time.Hour)
	d, _ = b.Engine.Drift(ctx)
	if len(d) == 0 || d[0].Since.IsZero() || !b.Clock.Now().After(d[0].Since.Add(59*time.Minute)) {
		t.Fatalf("control, the difference should have stood for an hour: %v", d)
	}

	// The same object, held out by its own check.
	b.Kernel.FollowKey("link/lab9", "its check is down")
	d, err = b.Engine.Drift(ctx)
	if err != nil || slices.Contains(driftObjects(d), "link/lab9") {
		t.Fatalf("a route out by its own check is listed as drift: %v %v", d, err)
	}
	if d, _ := b.Engine.RecentDrift(ctx, time.Minute); slices.Contains(driftObjects(d), "link/lab9") {
		t.Fatalf("RecentDrift lists it: %v", d)
	}
}

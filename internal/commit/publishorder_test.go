package commit_test

import (
	"fmt"
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/recon/fake"
)

// A-2934: rows an owner publishes into an ordered path follow every configured row in
// the order they were published, and rows an operator adds at the end go after the configured
// rows and ahead of the published ones. The expected order is written here from that rule: the
// configured rows as they were, the operator's new row, then the published rows by publication.
// Six published rows, so an order left to their keys' random tails would match by chance once in
// 720. The control is the configured rows' own order, which nothing may change.
func TestPublishedRowsKeepTheOrderTheyCameIn(t *testing.T) {
	b, a, _ := grantBox(t, F{"publish-policies": true})
	names := func() []string {
		_, cfg := b.Engine.Running()
		var out []string
		for _, r := range b.Engine.EffectiveView(cfg).Rows(fake.Policy.Path) {
			out = append(out, r.Get("name").Str())
		}
		return out
	}
	c := b.Candidate(a)
	b.Add(a, c, fake.Policy.Path, F{"name": "first", "action": "lookup"})
	b.Add(a, c, fake.Policy.Path, F{"name": "second", "action": "drop"})
	b.MustApply(a, c)
	configured := names()
	if !slices.Equal(configured, []string{"first", "second"}) {
		t.Fatalf("the configured rows: %v", configured)
	}
	var published []string
	for i := 1; i <= 6; i++ {
		n := fmt.Sprintf("pub%d", i)
		if _, err := b.Engine.ManagedPublish(bg, owner("vpn"), fake.Policy.Path, F{"name": n, "action": "lookup"}); err != nil {
			t.Fatal(err)
		}
		published = append(published, n)
	}
	if got, want := names(), slices.Concat(configured, published); !slices.Equal(got, want) {
		t.Errorf("after publishing:\n got %v\nwant %v", got, want)
	}

	// Six, each added at the end in a commit of its own, so a key left among the published rows'
	// would show.
	var late []string
	for i := 1; i <= 6; i++ {
		n := fmt.Sprintf("late%d", i)
		c = b.Candidate(a)
		b.Add(a, c, fake.Policy.Path, F{"name": n, "action": "drop"})
		b.MustApply(a, c)
		late = append(late, n)
	}
	want := slices.Concat(configured, late, published)
	if got := names(); !slices.Equal(got, want) {
		t.Errorf("after the operator's adds at the end:\n got %v\nwant %v", got, want)
	}

	// One more published after the operator's row: still after every configured row, and last.
	if _, err := b.Engine.ManagedPublish(bg, owner("vpn"), fake.Policy.Path, F{"name": "pub7", "action": "lookup"}); err != nil {
		t.Fatal(err)
	}
	if got := names(); !slices.Equal(got, append(want, "pub7")) {
		t.Errorf("after one more publish:\n got %v\nwant %v", got, append(want, "pub7"))
	}
}

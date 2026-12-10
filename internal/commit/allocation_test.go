package commit_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// A retired identity number could only be freed by Allocator.Purge, which nothing called, so a
// pool filled by delete-and-recreate stopped every commit with a message saying to purge, and no way
// to. /system/allocation lists the numbers and purges retired ones. The expected results come from
// the rule: a number is retired when its row leaves the running config; purge frees a retired number
// no retained revision uses, refuses one a retained revision uses unless forced, refuses one in use,
// and is audited.
func TestPurgeRetiredNumbers(t *testing.T) {
	b := testbox.New(t, func(o *commit.Options) { o.HistoryRetention = 2 })
	root := testbox.Admin("root")
	c := b.Candidate(root)
	keep := b.Add(root, c, fake.Policy.Path, testbox.F{"name": "keep", "action": "drop"})
	gone := b.Add(root, c, fake.Policy.Path, testbox.F{"name": "gone", "action": "drop"})
	b.MustApply(root, c)
	c = b.Candidate(root)
	if _, err := b.Engine.Remove(root, c, fake.Policy.Path, "gone"); err != nil {
		t.Fatal(err)
	}
	b.MustApply(root, c)

	state := func() map[string]string {
		rows, err := b.Engine.ViewRows(context.Background(), root, system.AllocationPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, r := range rows {
			if r["pool"] == string(schema.PoolRoutingMark) {
				out[r["owner"].(string)] = r["state"].(string)
			}
		}
		return out
	}
	if got := state(); got[keep] != "in-use" || got[gone] != "retired" {
		t.Fatalf("the view: %v", got)
	}
	purge := func(args map[string]any) (map[string]any, error) {
		return b.Engine.RunAction(context.Background(), root, system.AllocationPath, "", "purge", args)
	}
	// In use: refused.
	if _, err := purge(map[string]any{"pool": "routing-mark", "owner": keep}); err == nil {
		t.Error("purged a number in use")
	}
	// Retired, but revision 1, still retained, has the row: refused without force.
	_, err := purge(map[string]any{"pool": "routing-mark", "owner": gone})
	if err == nil || !strings.Contains(err.Error(), "revision") {
		t.Errorf("purged a number a retained revision uses: %v", err)
	}
	if got := state(); got[gone] != "retired" {
		t.Errorf("after a refused purge: %v", got)
	}
	// Once that revision is out of the history, purge for the whole pool frees it.
	for i := 0; i < 2; i++ {
		c = b.Candidate(root)
		b.Set(root, c, fake.Policy.Path, "keep", testbox.F{"action": "lookup"})
		b.MustApply(root, c)
		c = b.Candidate(root)
		b.Set(root, c, fake.Policy.Path, "keep", testbox.F{"action": "drop"})
		b.MustApply(root, c)
	}
	if err := b.Engine.Housekeep(context.Background(), time.Hour); err != nil {
		t.Fatal(err)
	}
	out, err := purge(map[string]any{"pool": "routing-mark"})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(out["purged"]) == "[]" {
		t.Errorf("nothing purged: %v", out)
	}
	if got := state(); got[gone] != "" || got[keep] != "in-use" {
		t.Errorf("after the purge: %v", got)
	}
	if !b.HasAudit("identity.purge") {
		t.Error("the purge isn't audited")
	}
	// The table pool still holds gone's retired number, which force frees whatever uses it.
	c = b.Candidate(root)
	other := b.Add(root, c, fake.Policy.Path, testbox.F{"name": "other", "action": "drop"})
	b.MustApply(root, c)
	c = b.Candidate(root)
	if _, err := b.Engine.Remove(root, c, fake.Policy.Path, "other"); err != nil {
		t.Fatal(err)
	}
	b.MustApply(root, c)
	if _, err := purge(map[string]any{"pool": "routing-table", "owner": other}); err == nil {
		t.Error("control: a retained revision's number was purged without force")
	}
	if _, err := purge(map[string]any{"pool": "routing-table", "owner": other, "force": true}); err != nil {
		t.Errorf("force: %v", err)
	}
	rows, _ := b.Engine.ViewRows(context.Background(), root, system.AllocationPath, nil)
	for _, r := range rows {
		if r["owner"] == other && r["pool"] == "routing-table" {
			t.Errorf("forced purge left %v", r)
		}
	}
}

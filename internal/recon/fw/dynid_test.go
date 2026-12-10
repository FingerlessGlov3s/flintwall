package fw

import (
	"context"

	"flintwall.org/flintwall/internal/schema"
	"io"
	"log/slog"
	"testing"
	"time"

	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/store"
)

// A dynamic entry belongs to the alias row it was added to, not to its name. An alias removed
// and made again under the same name (a new row) holds none of the old one's entries, IPv4 and IPv6,
// and they go when that commit is final. Controls: the old row still holds them until then, so a
// confirm that lapses brings them back, and an entry from before row ids were kept is stamped with its
// alias's and still holds.
func TestADynamicEntryBelongsToItsAliasRowNotItsName(t *testing.T) {
	dir, err := store.OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, err := newAliases(Options{Now: time.Now, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := func() *effectiveCfg {
		return &effectiveCfg{c: effectiveOf(t, map[string][]map[string]any{fwschema.AliasPath: {{"name": "blocked", "type": "host", "entries": []string{"198.51.100.1"}}}}).Config}
	}
	old, made := cfg(), cfg()
	if r1, _ := aliasRow(old.c, "blocked"); r1.ID == func() string { r, _ := aliasRow(made.c, "blocked"); return r.ID }() {
		t.Fatal("the two configs' alias rows have one id: the test can't tell them apart")
	}
	a.Refresh(context.Background(), old.c, func() {})
	a.AddDynamic("blocked", "192.0.2.9", "trigger:x", 0)
	a.AddDynamic("blocked", "2001:db8::9", "trigger:x", 0)
	holds := func(c *effectiveCfg) int {
		v4, v6 := a.Contents(c.c, "blocked")
		n := 0
		for _, r := range append(v4, v6...) {
			if s := r.Text(); s == "192.0.2.9" || s == "2001:db8::9" {
				n++
			}
		}
		return n
	}
	if holds(old) != 2 {
		t.Fatalf("control: the alias they were added to holds %d of them", holds(old))
	}
	if n := holds(made); n != 0 {
		t.Errorf("an alias made again under the name starts with %d of the old one's entries", n)
	}
	a.Refresh(context.Background(), made.c, func() {})
	if n := holds(made); n != 0 {
		t.Errorf("after a pass the new alias holds %d of the old one's entries", n)
	}
	if holds(old) != 2 {
		t.Errorf("control: a revert inside the confirm window would not bring the entries back")
	}
	if !a.Settle(made.c) || len(a.Dynamic("blocked")) != 0 {
		t.Errorf("the old alias's entries outlived the final commit: %v", a.Dynamic("blocked"))
	}
	// An entry from before ids were kept: stamped by the next pass, and held.
	a.mu.Lock()
	a.st.Dynamic = append(a.st.Dynamic, DynEntry{Alias: "blocked", Address: "203.0.113.4", Owner: "trigger:x", Created: time.Now()})
	a.mu.Unlock()
	a.Refresh(context.Background(), made.c, func() {})
	if d := a.Dynamic("blocked"); len(d) != 1 || d[0].AliasID == "" {
		t.Fatalf("an older entry was not stamped: %+v", d)
	}
	a.Settle(made.c)
	if len(a.Dynamic("blocked")) != 1 {
		t.Error("control: an entry of the alias that stands was settled away")
	}
}

type effectiveCfg struct{ c *schema.Config }

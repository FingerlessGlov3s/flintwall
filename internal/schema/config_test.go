package schema

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"sort"
	"sync"
	"testing"
)

// refRows is Rows as it was before the sorted rows were kept: collect and sort on
// every call. It's the independent answer the cached Rows is checked against.
func refRows(c *Config, path string) []Row {
	var out []Row
	for _, r := range c.rows[path] {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Pos != out[j].Pos {
			return out[i].Pos < out[j].Pos
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func sameRows(t *testing.T, what string, got, want []Row) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: %d rows, want %d", what, len(got), len(want))
	}
	for i := range got {
		if !got[i].Equal(want[i]) {
			t.Fatalf("%s: row %d is %s@%s, want %s@%s", what, i, got[i].ID, got[i].Pos, want[i].ID, want[i].Pos)
		}
	}
}

// randomConfig has an ordered path, whose positions repeat so the id has to break ties, and a
// collection whose ids aren't inserted in order.
func randomConfig(rng *rand.Rand, n int) *Config {
	b := EmptyConfig().Edit()
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("01J%023d", rng.IntN(1_000_000))
		b.Put("/o", NewRow(id, fmt.Sprintf("p%dz", rng.IntN(n/3+1))).With("n", Value{raw: fmt.Sprint(i)}))
		b.Put("/c", NewRow(id, "").With("n", Value{raw: fmt.Sprint(i)}))
	}
	return b.Done()
}

func TestRowsOrderIsUnchanged(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for round := 0; round < 20; round++ {
		c := randomConfig(rng, 1+rng.IntN(300))
		for _, p := range []string{"/o", "/c", "/none"} {
			want := refRows(c, p)
			sameRows(t, p+" first read", c.Rows(p), want)
			sameRows(t, p+" second read", c.Rows(p), want)
		}
	}
	// Positive control: the reference does see order. Two rows in the wrong order differ.
	c := EmptyConfig().Edit()
	c.Put("/o", NewRow("01J00000000000000000000001", "b"))
	c.Put("/o", NewRow("01J00000000000000000000002", "a"))
	got := c.Done().Rows("/o")
	if got[0].Pos != "a" || got[1].Pos != "b" {
		t.Fatalf("rows not by position: %v", got)
	}
}

func TestRowsEmptyIsNotNil(t *testing.T) {
	// Rows always returned a slice, never nil, and some callers compare.
	if c := EmptyConfig(); c.Rows("/none") == nil || len(c.Rows("/none")) != 0 {
		t.Fatal("Rows of a path with no rows must be empty, not nil")
	}
	// A Config made without the cache still reads, sorting each time.
	c := &Config{rows: map[string]map[string]Row{"/o": {"01J00000000000000000000002": NewRow("01J00000000000000000000002", "a"), "01J00000000000000000000001": NewRow("01J00000000000000000000001", "b")}}}
	sameRows(t, "uncached", c.Rows("/o"), refRows(c, "/o"))
}

// The caller owns what Rows returns: sorting it or writing into it must not change what the next
// reader sees.
func TestRowsResultIsTheCallers(t *testing.T) {
	c := randomConfig(rand.New(rand.NewPCG(3, 4)), 200)
	want := refRows(c, "/o")
	got := c.Rows("/o")
	slices.Reverse(got)
	got[0] = NewRow("01J99999999999999999999999", "zz")
	_ = append(got[:1], NewRow("01J99999999999999999999998", "zz"))
	sameRows(t, "after the caller changed its copy", c.Rows("/o"), want)
	// Control: the copy did change, so the check above could fail.
	if got[0].ID != "01J99999999999999999999999" {
		t.Fatal("the caller's write didn't land")
	}
}

// A changed copy sees its own rows, and the config it came from keeps its own, whichever was read
// first.
func TestRowsAfterEdit(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	c1 := randomConfig(rng, 100)
	before := c1.Rows("/o")
	b := c1.Edit()
	add := NewRow("01J00000000000000000000000", "a")
	b.Put("/o", add)
	victim := before[len(before)/2]
	b.Delete("/o", victim.ID)
	changed := before[0].With("n", Value{raw: `"changed"`})
	b.Put("/o", changed)
	c2 := b.Done()
	sameRows(t, "the copy", c2.Rows("/o"), refRows(c2, "/o"))
	sameRows(t, "the original", c1.Rows("/o"), before)
	got := c2.Rows("/o")
	if got[0].ID != add.ID || slices.ContainsFunc(got, func(r Row) bool { return r.ID == victim.ID }) {
		t.Fatal("the copy doesn't show the added row first and the deleted one gone")
	}
	if i := slices.IndexFunc(got, func(r Row) bool { return r.ID == changed.ID }); i < 0 || !got[i].Equal(changed) {
		t.Fatal("the copy doesn't show the changed row")
	}
	// A path the edit didn't touch is the same in both.
	sameRows(t, "untouched path", c2.Rows("/c"), c1.Rows("/c"))
	// Deleting every row of a path leaves none.
	b = c2.Edit()
	for _, r := range c2.Rows("/c") {
		b.Delete("/c", r.ID)
	}
	if c3 := b.Done(); len(c3.Rows("/c")) != 0 || len(c2.Rows("/c")) == 0 {
		t.Fatal("deleting a path's rows: the copy should have none and the original all")
	}
}

// A read through the builder's config before Done, then a write, must not leave the old order.
func TestRowsReadDuringBuild(t *testing.T) {
	b := EmptyConfig().Edit()
	b.Put("/o", NewRow("01J00000000000000000000002", "b"))
	if got := b.c.Rows("/o"); len(got) != 1 {
		t.Fatalf("%d rows", len(got))
	}
	b.Put("/o", NewRow("01J00000000000000000000001", "a"))
	b.Delete("/o", "01J00000000000000000000002")
	b.Put("/o", NewRow("01J00000000000000000000003", "c"))
	c := b.Done()
	sameRows(t, "after build", c.Rows("/o"), refRows(c, "/o"))
	if got := c.Rows("/o"); len(got) != 2 || got[0].Pos != "a" {
		t.Fatalf("rows %v", got)
	}
}

// Readers share one config and its sorted rows while another goroutine builds the next one. Run
// with -race.
func TestRowsConcurrentReaders(t *testing.T) {
	c := randomConfig(rand.New(rand.NewPCG(7, 8)), 300)
	want := map[string][]Row{"/o": refRows(c, "/o"), "/c": refRows(c, "/c")}
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				for _, p := range []string{"/o", "/c"} {
					got := c.Rows(p)
					if len(got) != len(want[p]) || !got[0].Equal(want[p][0]) || !got[len(got)-1].Equal(want[p][len(got)-1]) {
						errs <- p
						return
					}
					slices.Reverse(got) // its own copy
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			b := c.Edit()
			b.Put("/o", NewRow(fmt.Sprintf("01J%023d", 2_000_000+i), "a"))
			if n := b.Done(); len(n.Rows("/o")) != len(want["/o"])+1 {
				errs <- "edit"
				return
			}
		}
	}()
	wg.Wait()
	close(errs)
	for p := range errs {
		t.Errorf("a concurrent reader saw the wrong rows of %s", p)
	}
	for _, p := range []string{"/o", "/c"} {
		sameRows(t, p+" after", c.Rows(p), want[p])
	}
}

// refEffRows is Effective.Rows as it was: the config's rows and the layers' together, sorted.
func refEffRows(e *Effective, path string) []EffRow {
	o := e.Registry.Object(path)
	var out []EffRow
	for _, r := range refRows(e.Config, path) {
		out = append(out, EffRow{ID: r.ID, Pos: r.Pos, key: RowKey{path, r.ID}, row: r, eff: e, obj: o})
	}
	for _, l := range []*Layer{&e.Managed, &e.Dynamic} {
		for k, r := range l.Rows {
			if k.Path == path {
				out = append(out, EffRow{ID: r.ID, Pos: r.Pos, Owner: l.RowOwners[k], key: k, row: r, eff: e, obj: o})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Pos != out[j].Pos {
			return out[i].Pos < out[j].Pos
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func sameEff(t *testing.T, what string, got, want []EffRow) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: %d rows, want %d", what, len(got), len(want))
	}
	for i := range got {
		g, w := got[i], want[i]
		if g.ID != w.ID || g.Pos != w.Pos || g.Owner != w.Owner || g.key != w.key || !g.row.Equal(w.row) || g.obj != w.obj {
			t.Fatalf("%s: row %d is %+v, want %+v", what, i, g, w)
		}
	}
}

func TestEffectiveRowsAndRow(t *testing.T) {
	reg, err := NewRegistry([]*Object{
		{Path: "/o", Title: "O", Help: "Ordered.", Kind: Ordered, Fields: []Field{{Name: "n", Type: String(64), Help: "N."}}},
		{Path: "/c", Title: "C", Help: "Collection.", Kind: Collection, Fields: []Field{{Name: "n", Type: String(64), Help: "N."}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewPCG(9, 10))
	c := randomConfig(rng, 200)
	plain := &Effective{Registry: reg, Config: c}
	for _, p := range []string{"/o", "/c"} {
		sameEff(t, p+" config only", plain.Rows(p), refEffRows(plain, p))
	}
	// Published rows in between the configured ones, from both layers.
	layered := &Effective{Registry: reg, Config: c,
		Managed: Layer{Rows: map[RowKey]Row{}, RowOwners: map[RowKey]string{}},
		Dynamic: Layer{Rows: map[RowKey]Row{}, RowOwners: map[RowKey]string{}}}
	for i := 0; i < 30; i++ {
		id := fmt.Sprintf("01J%023d", 5_000_000+i)
		l := &layered.Managed
		if i%2 == 1 {
			l = &layered.Dynamic
		}
		k := RowKey{"/o", id}
		l.Rows[k] = NewRow(id, fmt.Sprintf("p%dz", rng.IntN(70)))
		l.RowOwners[k] = fmt.Sprint("owner", i)
	}
	// A published row with a configured row's id, one ahead of it and one behind: Row is the first in
	// Rows order.
	shared := c.Rows("/o")[10]
	layered.Dynamic.Rows[RowKey{"/o", shared.ID}] = NewRow(shared.ID, "zzzz")
	layered.Managed.Rows[RowKey{"/o", shared.ID}] = NewRow(shared.ID, "0")
	layered.Managed.RowOwners[RowKey{"/o", shared.ID}] = "early"
	sameEff(t, "/o layered", layered.Rows("/o"), refEffRows(layered, "/o"))
	sameEff(t, "/c layered (no published rows of it)", layered.Rows("/c"), refEffRows(layered, "/c"))
	// Row finds what Rows lists, configured or published, and nothing else.
	for _, e := range []*Effective{plain, layered} {
		for _, p := range []string{"/o", "/c"} {
			seen := map[string]bool{}
			for _, want := range refEffRows(e, p) {
				if seen[want.ID] {
					continue // Row is the first with the id
				}
				seen[want.ID] = true
				got, ok := e.Row(p, want.ID)
				if !ok {
					t.Fatalf("Row %s %s: not found", p, want.ID)
				}
				sameEff(t, "Row "+want.ID, []EffRow{got}, []EffRow{want})
			}
			if _, ok := e.Row(p, "01J99999999999999999999999"); ok {
				t.Fatal("Row found an id nobody has")
			}
		}
	}
	if _, ok := layered.Row("/nothing", "x"); ok {
		t.Fatal("Row found a row of an unknown path")
	}
}

// BenchmarkRows is one read of a path of 5,000 rows, the first read included in the first op.
func BenchmarkRows(b *testing.B) {
	c := randomConfig(rand.New(rand.NewPCG(11, 12)), 5000)
	for b.Loop() {
		c.Rows("/c")
	}
}

type testKey struct{ path string }

// Derived builds once per config and key, and a changed copy builds its own.
func TestDerived(t *testing.T) {
	c := randomConfig(rand.New(rand.NewPCG(13, 14)), 50)
	builds := 0
	count := func(c *Config) int { builds++; return len(c.Rows("/o")) }
	n := len(c.Rows("/o"))
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				if got := Derived(c, testKey{"/o"}, func(c *Config) int { return len(c.Rows("/o")) }); got != n {
					t.Errorf("Derived %d, want %d", got, n)
					return
				}
			}
		}()
	}
	wg.Wait()
	for i := 0; i < 3; i++ {
		if got := Derived(c, testKey{"/o#2"}, count); got != n {
			t.Fatalf("Derived %d, want %d", got, n)
		}
	}
	if builds != 1 {
		t.Fatalf("built %d times, want once", builds)
	}
	// Another key is another value.
	if got := Derived(c, testKey{"/c"}, func(c *Config) string { return "c" }); got != "c" {
		t.Fatalf("key /c gave %q", got)
	}
	// A changed copy doesn't see the original's value: it builds from its own rows.
	b := c.Edit()
	b.Put("/o", NewRow("01J99999999999999999999999", "zz"))
	c2 := b.Done()
	if got := Derived(c2, testKey{"/o#2"}, count); got != n+1 || builds != 2 {
		t.Fatalf("the copy: Derived %d after %d builds, want %d after 2", got, builds, n+1)
	}
	if got := Derived(c, testKey{"/o#2"}, count); got != n {
		t.Fatalf("the original changed: %d", got)
	}
	// Used after Done (it mustn't be), the builder still doesn't leave a stale value.
	b.Put("/o", NewRow("01J99999999999999999999998", "zz"))
	if got := Derived(c2, testKey{"/o#2"}, count); got != n+2 {
		t.Fatalf("after a write past Done: %d, want %d", got, n+2)
	}
	sameRows(t, "after a write past Done", c2.Rows("/o"), refRows(c2, "/o"))
}

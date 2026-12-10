package schema

import (
	"fmt"
	"math/rand/v2"
	"testing"
)

// The independent answers: a scan of the rows map, as FindRow and placing a row did before anything
// was kept (A-2800, A-2801).
func refByKey(c *Config, path, field string, v Value) (Row, bool) {
	for _, r := range refRows(c, path) {
		if r.Get(field) == v {
			return r, true
		}
	}
	return Row{}, false
}

func refBefore(c *Config, path string, r Row) (Row, bool) {
	var out Row
	found := false
	for _, x := range refRows(c, path) {
		if compareRows(x, r) < 0 {
			out, found = x, true
		}
	}
	return out, found
}

func refAfter(c *Config, path string, r Row) (Row, bool) {
	for _, x := range refRows(c, path) {
		if compareRows(x, r) > 0 {
			return x, true
		}
	}
	return Row{}, false
}

func sameLookup(t *testing.T, what string, got Row, gotOK bool, want Row, wantOK bool) {
	t.Helper()
	if gotOK != wantOK || (gotOK && !got.Equal(want)) {
		t.Fatalf("%s: %s@%s %v, want %s@%s %v", what, got.ID, got.Pos, gotOK, want.ID, want.Pos, wantOK)
	}
}

// checkLookups compares every kept answer of c with the scan's, for the paths and keys the test uses.
func checkLookups(t *testing.T, step string, c *Config, rng *rand.Rand, keys int) {
	t.Helper()
	if err := c.CheckKept(); err != nil {
		t.Fatalf("%s: %v", step, err)
	}
	for _, p := range []string{"/o", "/c"} {
		sameRows(t, step+" "+p, c.Rows(p), refRows(c, p))
		for range 8 {
			v := Value{raw: fmt.Sprintf("k%d", rng.IntN(keys))}
			got, ok := c.RowByKey(p, "n", v)
			want, wok := refByKey(c, p, "n", v)
			sameLookup(t, step+" by key "+p+" "+v.raw, got, ok, want, wok)
			probe := NewRow(fmt.Sprintf("01J%023d", rng.IntN(1_000_000)), fmt.Sprintf("p%dz", rng.IntN(keys)))
			if rows := c.rows[p]; len(rows) > 0 && rng.IntN(2) == 0 {
				for _, r := range rows {
					probe = r // a row that is there
					break
				}
			}
			got, ok = c.RowBefore(p, probe)
			want, wok = refBefore(c, p, probe)
			sameLookup(t, step+" before "+p, got, ok, want, wok)
			got, ok = c.RowAfter(p, probe)
			want, wok = refAfter(c, p, probe)
			sameLookup(t, step+" after "+p, got, ok, want, wok)
		}
		ref := refRows(c, p)
		got, ok := c.FirstRow(p)
		if len(ref) == 0 {
			sameLookup(t, step+" first "+p, got, ok, Row{}, false)
		} else {
			sameLookup(t, step+" first "+p, got, ok, ref[0], true)
		}
		got, ok = c.LastRow(p)
		if len(ref) == 0 {
			sameLookup(t, step+" last "+p, got, ok, Row{}, false)
		} else {
			sameLookup(t, step+" last "+p, got, ok, ref[len(ref)-1], true)
		}
	}
}

// A config changed in place keeps its order and key index with every row put or deleted (A-2800,
// A-2801): a new row, a row moved, a row renamed so its key changes, a row deleted, a path emptied and
// filled again, two rows with one key. The order grows well past a chunk, so chunks split and merge.
// Every answer is compared with a scan of the rows. The control: the same edits made through a copy
// (Edit), which keeps nothing of a path it writes, give the same rows.
func TestKeptOrderAndKeyFollowEditsInPlace(t *testing.T) {
	rng := rand.New(rand.NewPCG(11, 12))
	const keys = 1500
	c := EmptyConfig().Edit().Done()
	owned := map[string]bool{}
	ctl := EmptyConfig()
	var ids []string
	newRow := func() Row {
		id := fmt.Sprintf("01J%023d", rng.IntN(1_000_000))
		return NewRow(id, fmt.Sprintf("p%dz", rng.IntN(keys))).With("n", Value{raw: fmt.Sprintf("k%d", rng.IntN(keys))})
	}
	for step := range 6000 {
		b := c.EditInPlace(owned)
		cb := ctl.Edit()
		for range 1 + rng.IntN(3) {
			p := []string{"/o", "/c"}[rng.IntN(2)]
			op := rng.IntN(10)
			if step > 4500 && op < 8 {
				op = 8 // at the end, mostly deletes, to merge chunks and empty the paths
			}
			switch {
			case len(ids) == 0 || op < 5: // a new row
				r := newRow()
				if p == "/c" {
					r = r.WithPos("")
				}
				b.Put(p, r)
				cb.Put(p, r)
				ids = append(ids, r.ID)
			case op < 8: // a row changed: moved, renamed, or its key given to another row's
				id := ids[rng.IntN(len(ids))]
				r, ok := c.Row(p, id)
				if !ok {
					continue
				}
				switch rng.IntN(3) {
				case 0:
					if p == "/o" {
						r = r.WithPos(fmt.Sprintf("p%dz", rng.IntN(keys)))
					}
				case 1:
					r = r.With("n", Value{raw: fmt.Sprintf("k%d", rng.IntN(keys))})
				default:
					r = r.With("m", Value{raw: "1"}) // the key and position as they were
				}
				b.Put(p, r)
				cb.Put(p, r)
			case op < 9: // a row deleted
				id := ids[rng.IntN(len(ids))]
				if step > 4500 {
					for there := range c.rows[p] {
						id = there // one that is there, so the paths shrink and chunks merge
						break
					}
				}
				b.Delete(p, id)
				cb.Delete(p, id)
			default:
				// A read during the edit makes the order and index of the path, which later writes change.
				_, _ = c.RowByKey(p, "n", Value{raw: "k1"})
				_ = c.Rows(p)
			}
		}
		c, owned = b.Done(), b.Copied()
		ctl = cb.Done()
		if step%700 == 699 {
			// A copy, which owns no path: its next write drops what it was handed, and the next read
			// makes the whole order again, which the write after splits into chunks at its full size.
			cp := c.Edit()
			c, owned = cp.Done(), cp.Copied()
		}
		if step%50 == 0 || step > 5900 {
			checkLookups(t, fmt.Sprintf("step %d", step), c, rng, keys)
			if !c.Equal(ctl) {
				t.Fatalf("step %d: the config changed in place differs from the copy", step)
			}
		}
		if step%500 == 0 {
			t.Logf("step %d: %d ordered rows, %d collection rows", step, len(c.rows["/o"]), len(c.rows["/c"]))
		}
	}
	// Control: the order was split into chunks and the index kept, so what was compared was the kept
	// structures and not a fresh sort.
	if v, ok := c.sorted.Load("/c"); !ok || !v.(*rowOrder).split {
		if len(c.rows["/c"]) > 0 {
			t.Fatal("the order of /c was not kept in chunks: the test compared nothing kept")
		}
	}
	if _, ok := c.keys.Load("/o"); !ok && len(c.rows["/o"]) > 0 {
		t.Fatal("no key index of /o was kept: the test compared nothing kept")
	}
}

// Two rows with one key, as a candidate can hold until it is checked: the first in Rows order is the
// one found, before and after either is moved, and after one is renamed away the other is found.
func TestRowByKeyTakesTheFirstOfTwo(t *testing.T) {
	c := EmptyConfig().Edit().Done()
	owned := map[string]bool{}
	k := Value{raw: "dup"}
	a := NewRow("01J00000000000000000000001", "m").With("n", k)
	z := NewRow("01J00000000000000000000002", "c").With("n", k)
	b := c.EditInPlace(owned)
	b.Put("/o", a)
	b.Put("/o", z)
	c, owned = b.Done(), b.Copied()
	if r, _ := c.RowByKey("/o", "n", k); r.ID != z.ID {
		t.Fatalf("found %s, want the first in order, %s", r.ID, z.ID)
	}
	b = c.EditInPlace(owned)
	b.Put("/o", z.WithPos("z"))
	c, owned = b.Done(), b.Copied()
	if r, _ := c.RowByKey("/o", "n", k); r.ID != a.ID {
		t.Fatalf("after a move found %s, want %s", r.ID, a.ID)
	}
	b = c.EditInPlace(owned)
	b.Put("/o", a.With("n", Value{raw: "other"}))
	c = b.Done()
	if r, ok := c.RowByKey("/o", "n", k); !ok || r.ID != z.ID {
		t.Fatalf("after a rename found %s %v, want %s", r.ID, ok, z.ID)
	}
	if err := c.CheckKept(); err != nil {
		t.Fatal(err)
	}
}

// What a config keeps of a path is shared with a copy that did not write the path. Changing the copy
// in place must not change the original: the copy does not own the path, so it drops what it was
// handed rather than changing it. The control is the copy, which does show the edit.
func TestAnEditInPlaceLeavesWhatItWasHandedAlone(t *testing.T) {
	orig := randomConfig(rand.New(rand.NewPCG(21, 22)), 300)
	for _, r := range orig.Rows("/o")[:20] {
		orig = func() *Config { b := orig.Edit(); b.Put("/o", r.With("n", Value{raw: "k" + r.ID})); return b.Done() }()
	}
	before := orig.Rows("/o")
	first := before[0]
	if _, ok := orig.RowByKey("/o", "n", first.Get("n")); !ok {
		t.Fatal("no row by key in the original")
	}
	cp := orig.Edit()
	cp.Put("/c", NewRow("01J00000000000000000000009", ""))
	c := cp.Done() // handed /o's order and index
	b := c.EditInPlace(cp.Copied())
	b.Delete("/o", first.ID)
	b.Put("/o", NewRow("01J00000000000000000000008", "").With("n", first.Get("n")))
	c = b.Done()
	sameRows(t, "the original", orig.Rows("/o"), before)
	if err := orig.CheckKept(); err != nil {
		t.Fatalf("the original: %v", err)
	}
	if r, _ := orig.RowByKey("/o", "n", first.Get("n")); r.ID != first.ID {
		t.Fatalf("the original finds %s by key, want %s", r.ID, first.ID)
	}
	if r, _ := c.RowByKey("/o", "n", first.Get("n")); r.ID != "01J00000000000000000000008" {
		t.Fatalf("the copy finds %s by key, want its new row", r.ID)
	}
	if err := c.CheckKept(); err != nil {
		t.Fatalf("the copy: %v", err)
	}
}

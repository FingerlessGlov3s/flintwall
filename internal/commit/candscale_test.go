package commit_test

import (
	"context"
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"strconv"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// T-COMMIT-7: a candidate's kept order and key index, and short position keys (A-2800 to A-2803).

// refPlaceBounds is placing a row as it was before the order was kept (A-2801): the path's rows sorted,
// the moving row left out, the named row found by a scan, and the positions it goes between. It is the
// independent answer placeBounds is checked against (the key itself has a random tail).
func refPlaceBounds(o *schema.Object, cfg *schema.Config, before, after, moving string) (lo, hi string, err error) {
	find := func(sel string) (schema.Row, bool) {
		for _, r := range cfg.Rows(o.Path) {
			if r.ID == sel || r.Get(o.Key).Str() == sel {
				return r, true
			}
		}
		return schema.Row{}, false
	}
	var kept []schema.Row
	for _, r := range cfg.Rows(o.Path) {
		if r.ID != moving {
			kept = append(kept, r)
		}
	}
	index := len(kept)
	switch {
	case before != "" && after != "":
		return "", "", fmt.Errorf("both")
	case before != "":
		r, ok := find(before)
		if !ok {
			return "", "", fmt.Errorf("no row")
		}
		index = slices.IndexFunc(kept, func(x schema.Row) bool { return x.ID == r.ID })
	case after != "":
		r, ok := find(after)
		if !ok {
			return "", "", fmt.Errorf("no row")
		}
		index = slices.IndexFunc(kept, func(x schema.Row) bool { return x.ID == r.ID }) + 1
	}
	if index > 0 && index <= len(kept) {
		lo = kept[index-1].Pos
	}
	if index >= 0 && index < len(kept) {
		hi = kept[index].Pos
	}
	return lo, hi, nil
}

// Placing a row in an ordered path reads only the named row's neighbours from the kept order now
// (A-2801). It must give the key it always gave: before or after a row, at the end, with the row being
// moved left out, and the odd cases of a row placed before or after itself. The config is changed in
// place, as a candidate's kept view is, past one chunk of the order, with positions that repeat so the
// id breaks ties. The control: the reference gives different keys for different placements, so a
// placement that was ignored would show.
func TestPlacingARowGivesTheKeyItAlwaysDid(t *testing.T) {
	rng := rand.New(rand.NewPCG(31, 32))
	o := &fake.Policy
	cfg := schema.EmptyConfig().Edit().Done()
	owned := map[string]bool{}
	var ids []string
	put := func(r schema.Row) {
		b := cfg.EditInPlace(owned)
		b.Put(o.Path, r)
		cfg, owned = b.Done(), b.Copied()
	}
	differ := 0
	for i := range 1500 {
		id := schema.NewID()
		pos := ""
		var err error
		switch {
		case i > 0 && rng.IntN(10) == 0:
			r, _ := cfg.Row(o.Path, ids[rng.IntN(len(ids))])
			pos = r.Pos // a position two rows share
		default:
			at := ""
			if i > 0 {
				at = ids[rng.IntN(len(ids))]
			}
			if rng.IntN(2) == 0 {
				pos, err = commit.PlaceKeyForTest(o, cfg, at, "", "")
			} else {
				pos, err = commit.PlaceKeyForTest(o, cfg, "", at, "")
			}
			if err != nil {
				pos, err = commit.PlaceKeyForTest(o, cfg, "", "", "")
			}
		}
		if err != nil {
			t.Fatalf("row %d: %v", i, err)
		}
		put(schema.NewRow(id, pos).With("name", mustValue(t, o, "name", "p"+strconv.Itoa(i))))
		ids = append(ids, id)

		for range 4 {
			moving := ""
			if rng.IntN(2) == 0 {
				moving = ids[rng.IntN(len(ids))]
			}
			sel := func() string {
				if rng.IntN(8) == 0 && moving != "" {
					return moving // before or after itself
				}
				if rng.IntN(2) == 0 {
					return ids[rng.IntN(len(ids))]
				}
				return "p" + strconv.Itoa(rng.IntN(len(ids)+5)) // by name, sometimes one not there
			}
			var before, after string
			switch rng.IntN(4) {
			case 0:
				before = sel()
			case 1:
				after = sel()
			case 2:
				before, after = sel(), sel()
			}
			glo, ghi, gerr := commit.PlaceBoundsForTest(o, cfg, before, after, moving)
			wlo, whi, werr := refPlaceBounds(o, cfg, before, after, moving)
			if (gerr != nil) != (werr != nil) || glo != wlo || ghi != whi {
				t.Fatalf("row %d: before %q after %q moving %q: got %q-%q %v, want %q-%q %v", i, before, after, moving, glo, ghi, gerr, wlo, whi, werr)
			}
			if gerr == nil && rng.IntN(3) == 0 && moving != "" {
				pos, err := commit.PlaceKeyForTest(o, cfg, before, after, moving)
				if err == nil {
					r, _ := cfg.Row(o.Path, moving)
					put(r.WithPos(pos)) // the move made, so the order changes in place
				}
			}
			if before != "" && after == "" && werr == nil {
				if alo, ahi, err := refPlaceBounds(o, cfg, "", before, moving); err == nil && (alo != wlo || ahi != whi) {
					differ++
				}
			}
		}
	}
	if err := cfg.CheckKept(); err != nil {
		t.Fatal(err)
	}
	if differ == 0 {
		t.Fatal("control: before and after a row never gave different keys, so a placement ignored would not show")
	}
}

func mustValue(t *testing.T, o *schema.Object, field, s string) schema.Value {
	t.Helper()
	v, err := o.Field(field).Type.Normalize(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// What the candidate's kept view keeps, the order of each path and the index of its key, is changed in
// place with each edit (A-2800, A-2801). After every kind of edit it must match the rows: a row added
// before or after another by name, set by name, renamed, removed, moved, an undo and a redo, a discard
// of one row and of a path, a commit by another session under it, its own commit and a rollback, and a
// view handed out. Each step is checked against a merge of all the changes made from scratch, and every
// name ever used is looked up in both, so a name that went with a rename or a removal must not be
// found. A view handed out must not change after. The control: most steps were made in place, so the
// kept structures were what was checked.
func TestTheKeptViewIndexFollowsEveryEdit(t *testing.T) {
	b := testbox.New(t)
	root := testbox.Admin("root")
	setup := b.Candidate(root)
	b.Add(root, setup, "/test/link", F{"name": "wan0"})
	b.Add(root, setup, "/test/link", F{"name": "lan0"})
	if _, _, err := b.Engine.Add(root, setup, "/test/policy", F{"name": "base0", "action": "drop"}, commit.Placement{}); err != nil {
		t.Fatal(err)
	}
	b.MustApply(root, setup)

	rng := rand.New(rand.NewPCG(41, 42))
	x, other := b.Candidate(root), b.Candidate(root)
	pol, links := []string{"base0"}, []string{"wan0", "lan0"}
	ever := map[string][]string{"/test/policy": {"base0"}, "/test/link": {"wan0", "lan0"}}
	pick := func(s []string) string { return s[rng.IntN(len(s))] }
	type handed struct {
		cfg  *schema.Config
		rows map[string][]schema.Row
	}
	var views []handed
	inPlace, applied, rolledBack, renamed := 0, 0, 0, 0
	var keptBefore any
	for step := range 700 {
		var err error
		switch k := rng.IntN(16); k {
		case 0, 1, 2:
			n := "p" + strconv.Itoa(step)
			at := commit.Placement{}
			switch rng.IntN(3) {
			case 0:
				at.Before = pick(pol)
			case 1:
				at.After = pick(pol)
			}
			if _, _, err = b.Engine.Add(root, x, "/test/policy", F{"name": n, "action": "drop",
				"source-range": []string{"198.51.100.1-198.51.100.9", "2001:db8::1-2001:db8::9"}[rng.IntN(2)]}, at); err == nil {
				pol = append(pol, n)
				ever["/test/policy"] = append(ever["/test/policy"], n)
			}
		case 3:
			_, _, err = b.Engine.Set(root, x, "/test/policy", pick(pol), F{"source-range": []string{"192.0.2.1-192.0.2.9", "2001:db8::a-2001:db8::f"}[rng.IntN(2)]}, false)
		case 4:
			i := rng.IntN(len(pol))
			n := "r" + strconv.Itoa(step)
			if _, _, err = b.Engine.Set(root, x, "/test/policy", pol[i], F{"name": n}, false); err == nil {
				pol[i] = n
				ever["/test/policy"] = append(ever["/test/policy"], n)
				renamed++
			}
		case 5:
			if len(pol) > 1 {
				i := rng.IntN(len(pol))
				if _, err = b.Engine.Remove(root, x, "/test/policy", pol[i]); err == nil {
					pol = slices.Delete(pol, i, i+1)
				}
			}
		case 6:
			at := commit.Placement{}
			if rng.IntN(2) == 0 {
				at.Before = pick(pol)
			} else {
				at.After = pick(pol)
			}
			_, err = b.Engine.Move(root, x, "/test/policy", pick(pol), at)
		case 7:
			n := "l" + strconv.Itoa(step)
			if _, _, err = b.Engine.Add(root, x, "/test/link", F{"name": n}, commit.Placement{}); err == nil {
				links = append(links, n)
				ever["/test/link"] = append(ever["/test/link"], n)
			}
		case 8:
			i := rng.IntN(len(links))
			n := "m" + strconv.Itoa(step)
			if _, _, err = b.Engine.Set(root, x, "/test/link", links[i], F{"name": n}, false); err == nil {
				links[i] = n
				ever["/test/link"] = append(ever["/test/link"], n)
				renamed++
			}
		case 9:
			_, err = b.Engine.Undo(root, x, rng.IntN(2) == 0)
		case 10:
			if rng.IntN(3) == 0 {
				_, err = b.Engine.DiscardUnder(root, x, "/test/policy", "")
			} else {
				_, err = b.Engine.DiscardUnder(root, x, "/test/policy", pick(pol))
			}
		case 11:
			// Another session commits under it, so the running config moves.
			if _, _, err = b.Engine.Set(root, other, "/test/link", "wan0", F{"mtu": 1280 + rng.IntN(3)}, false); err == nil {
				b.Commit(root, other)
				other = b.Candidate(root)
			}
		case 12:
			v, verr := b.Engine.View(root, x) // handed out
			if verr == nil {
				views = append(views, handed{v, map[string][]schema.Row{"/test/policy": v.Rows("/test/policy"), "/test/link": v.Rows("/test/link")}})
			}
		case 13:
			if rng.IntN(5) == 0 {
				if rep := b.Commit(root, x); rep.Status == commit.StatusApplied {
					applied++
				}
				x = b.Candidate(root)
			}
		case 14:
			if rng.IntN(5) == 0 {
				rev, _ := b.Engine.Running()
				if rev > 2 {
					rep, rerr := b.Engine.Rollback(context.Background(), root, rev-1, "back", nil, false)
					if rerr == nil && rep.Status == commit.StatusApplied {
						rolledBack++
					}
				}
			}
		case 15:
			_, _, err = b.Engine.Set(root, x, "/test/link", pick(links), F{"mtu": 1300 + rng.IntN(5)}, false)
		}
		_ = err // a refusal is part of it: an edit refused must leave everything as it was
		msg, kept, now := commit.KeptViewCheckForTest(b.Engine, x, ever)
		if msg != "" {
			t.Fatalf("step %d: %s", step, msg)
		}
		if err == nil && kept != nil && kept == keptBefore {
			inPlace++ // the same kept view after an edit: changed in place
		}
		keptBefore = kept
		// The names the candidate now has, as a commit, rollback or discard changes them.
		pol, links = now["/test/policy"], now["/test/link"]
		if len(pol) == 0 || len(links) == 0 {
			t.Fatalf("step %d: no policies or links left to name", step)
		}
	}
	for i, h := range views {
		for p, rows := range h.rows {
			if got := h.cfg.Rows(p); !slices.EqualFunc(got, rows, schema.Row.Equal) {
				t.Errorf("view %d handed out changed after: %s", i, p)
			}
		}
		if err := h.cfg.CheckKept(); err != nil {
			t.Errorf("view %d handed out: %v", i, err)
		}
	}
	t.Logf("%d steps in place, %d commits, %d rollbacks, %d renames, %d views handed out", inPlace, applied, rolledBack, renamed, len(views))
	if inPlace < 150 || applied == 0 || rolledBack == 0 || renamed == 0 || len(views) == 0 {
		t.Fatal("control: the sequence did not exercise the view changed in place, a commit, a rollback, a rename and a view handed out")
	}
}

// An edit that names a row, or places one in an ordered path, must not cost the size of the path
// (A-2800, A-2801). Measured with the bytes an edit allocates, as a time on a shared box is noise: before
// the order and key were kept, each such edit copied and sorted the path's rows. Rows are added to
// /test/policy after the row added before them, then one is set by name, at 200 rows and at 3,000. The
// control is the 200-row figure.
func TestANamedEditCostDoesNotGrowWithThePath(t *testing.T) {
	b := testbox.New(t, func(o *commit.Options) { o.CandidateCompactBytes = 1 << 40 })
	root := b.Session("root")
	c := b.Candidate(root)
	rng := rand.New(rand.NewPCG(51, 52))
	i := 0
	edit := func() {
		i++
		at := commit.Placement{}
		if i > 1 {
			at.After = "p" + strconv.Itoa(i-1)
		}
		if _, _, err := b.Engine.Add(root, c, "/test/policy", F{"name": "p" + strconv.Itoa(i), "action": "drop"}, at); err != nil {
			t.Fatal(err)
		}
		b.Set(root, c, "/test/policy", "p"+strconv.Itoa(1+rng.IntN(i)), F{"source-range": "192.0.2.1-192.0.2." + strconv.Itoa(1+i%200)})
	}
	measure := func(n int) uint64 {
		runtime.GC()
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		for range n {
			edit()
		}
		runtime.ReadMemStats(&m1)
		return (m1.TotalAlloc - m0.TotalAlloc) / uint64(2*n)
	}
	for i < 200 {
		edit()
	}
	small := measure(100)
	for i < 3000 {
		edit()
	}
	large := measure(100)
	t.Logf("bytes allocated an edit: %d at 200 rows, %d at 3,000", small, large)
	if small == 0 || large > small*3/2 {
		t.Errorf("a named edit at 3,000 rows allocates %d bytes against %d at 200: it grows with the path", large, small)
	}
}

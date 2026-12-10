package recon

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// rowSource answers status a row at a time, counting the calls.
type rowSource struct {
	stub
	path  string
	calls int
	fail  string // the id whose status can't be read
}

func (s *rowSource) StatusPaths() []string { return []string{s.path} }
func (s *rowSource) Status(_ context.Context, r schema.EffRow) (map[string]any, error) {
	s.calls++
	if r.ID == s.fail {
		return nil, errors.New("unreadable")
	}
	return map[string]any{"id": r.ID}, nil
}

// listSource has the listing hook too, counting each kind of call.
type listSource struct {
	rowSource
	lists int
	short bool // answer one row too few
}

func (s *listSource) StatusRows(ctx context.Context, _ string, rows []schema.EffRow) []RowStatus {
	s.lists++
	out := make([]RowStatus, 0, len(rows))
	for _, r := range rows {
		if r.ID == s.fail {
			out = append(out, RowStatus{Err: errors.New("unreadable")})
			continue
		}
		out = append(out, RowStatus{Status: map[string]any{"id": r.ID, "listed": true}})
	}
	if s.short {
		out = out[:len(out)-1]
	}
	return out
}

func effRows(ids ...string) []schema.EffRow {
	out := make([]schema.EffRow, len(ids))
	for i, id := range ids {
		out[i] = schema.EffRow{ID: id}
	}
	return out
}

func graphOf(t *testing.T, subs ...Subsystem) *Graph {
	t.Helper()
	g, err := NewGraph(subs...)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// A-2930: a source with the listing hook is asked once for the whole listing, not a row
// at a time, and each answer lands on its own row. The control is a source without the hook, which
// is still asked once a row and answers the same rows.
func TestStatusRowsAsksAListingSourceOnce(t *testing.T) {
	calls := []string{}
	ls := &listSource{rowSource: rowSource{stub: stub{name: "list", calls: &calls}, path: "/a"}}
	rs := &rowSource{stub: stub{name: "row", calls: &calls}, path: "/b"}
	g := graphOf(t, ls, rs)
	rows := effRows("r1", "r2", "r3", "r4")

	got := g.StatusRows(context.Background(), "/a", rows)
	if ls.lists != 1 || ls.calls != 0 {
		t.Errorf("listing source: %d listings and %d row calls for 4 rows, want 1 and 0", ls.lists, ls.calls)
	}
	for i, r := range rows {
		if got[i].Err != nil || got[i].Status["id"] != r.ID || got[i].Status["listed"] != true {
			t.Errorf("row %s: %+v", r.ID, got[i])
		}
	}

	got = g.StatusRows(context.Background(), "/b", rows)
	if rs.calls != len(rows) {
		t.Errorf("row source: %d calls for %d rows", rs.calls, len(rows))
	}
	for i, r := range rows {
		if got[i].Err != nil || got[i].Status["id"] != r.ID {
			t.Errorf("row %s: %+v", r.ID, got[i])
		}
	}

	// A path no source owns has an empty status for each row, as RowStatus gives.
	for _, a := range g.StatusRows(context.Background(), "/none", rows) {
		if a.Err != nil || a.Status == nil || len(a.Status) != 0 {
			t.Errorf("unowned path: %+v", a)
		}
	}
}

// One row that can't be read fails only itself, on both kinds of source; and a hook that answers
// the wrong number of rows fails every row rather than give one row another's status.
func TestStatusRowsKeepsErrorsToTheirRow(t *testing.T) {
	calls := []string{}
	ls := &listSource{rowSource: rowSource{stub: stub{name: "list", calls: &calls}, path: "/a", fail: "r2"}}
	rs := &rowSource{stub: stub{name: "row", calls: &calls}, path: "/b", fail: "r2"}
	g := graphOf(t, ls, rs)
	rows := effRows("r1", "r2", "r3")
	for _, path := range []string{"/a", "/b"} {
		got := g.StatusRows(context.Background(), path, rows)
		if got[1].Err == nil {
			t.Errorf("%s: the unreadable row has no error: %+v", path, got[1])
		}
		if got[0].Err != nil || got[2].Err != nil || got[0].Status["id"] != "r1" || got[2].Status["id"] != "r3" {
			t.Errorf("%s: the readable rows: %+v %+v", path, got[0], got[2])
		}
	}

	ls.short, ls.fail = true, ""
	got := g.StatusRows(context.Background(), "/a", rows)
	if len(got) != len(rows) {
		t.Fatalf("%d answers for %d rows", len(got), len(rows))
	}
	for i, a := range got {
		if a.Err == nil || a.Status != nil {
			t.Errorf("row %d of a short answer: %+v, want an error and no status", i, a)
		}
	}

	// A cancelled request stops asking a row-at-a-time source, and says so on each row left.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rs.calls = 0
	for _, a := range g.StatusRows(ctx, "/b", rows) {
		if !errors.Is(a.Err, context.Canceled) {
			t.Errorf("cancelled: %+v", a)
		}
	}
	if rs.calls != 0 {
		t.Errorf("cancelled: %d calls", rs.calls)
	}
}

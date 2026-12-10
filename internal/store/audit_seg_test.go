package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type segClock struct{ t time.Time }

func (c *segClock) now() time.Time { return c.t }

// segLog makes a log with small segments and n entries, one an hour apart.
func segLog(t *testing.T, n int) (*Audit, string, *segClock) {
	t.Helper()
	dir := t.TempDir()
	clk := &segClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	a, err := OpenAudit(dir, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	a.SetSegmentSize(2000)
	for i := 1; i <= n; i++ {
		clk.t = clk.t.Add(time.Hour)
		if err := a.Append(AuditEntry{Event: "config.set", User: "alice", Path: fmt.Sprintf("/p/%d", i%3), Result: "success", Detail: strings.Repeat("x", 100)}); err != nil {
			t.Fatal(err)
		}
	}
	return a, dir, clk
}

func sealedCount(t *testing.T, dir string) int {
	t.Helper()
	ents, _ := os.ReadDir(filepath.Join(dir, "audit"))
	n := 0
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".log") {
			n++
		}
	}
	return n
}

// The active file is sealed at the segment size, the chain runs across segments, a reader finds any
// entry whichever segment holds it, and a reopen carries on the same chain. Control: nothing is lost.
func TestSegmentsRollAndTheChainHolds(t *testing.T) {
	a, dir, _ := segLog(t, 60)
	if n := sealedCount(t, dir); n < 3 {
		t.Fatalf("%d sealed segments for 60 entries at 2000 bytes", n)
	}
	if b, err := a.Verify(); err != nil || b != nil {
		t.Fatalf("verify: %v %+v", b, err)
	}
	for _, after := range []int64{0, 1, 7, 30, 59} {
		es, err := a.Read(after, 0)
		if err != nil || int64(len(es)) != 60-after || es[0].Seq != after+1 || es[len(es)-1].Seq != 60 {
			t.Fatalf("Read(%d): %d entries, %v", after, len(es), err)
		}
	}
	es, _ := a.Read(25, 3)
	if len(es) != 3 || es[0].Seq != 26 {
		t.Errorf("Read(25, 3): %+v", es)
	}
	a.Close()
	a2, err := OpenAudit(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a2.Close() })
	a2.SetSegmentSize(2000)
	if err := a2.Append(AuditEntry{Event: "after.reopen"}); err != nil {
		t.Fatal(err)
	}
	if b, err := a2.Verify(); err != nil || b != nil {
		t.Fatalf("verify after a reopen: %v %+v", b, err)
	}
	if es, _ := a2.Read(59, 0); len(es) != 2 || es[1].Event != "after.reopen" || es[1].Seq != 61 {
		t.Errorf("tail after a reopen: %+v", es)
	}
	// A segment deleted by hand is a break, at the entry after the gap. Control: the same log before.
	ents, _ := os.ReadDir(filepath.Join(dir, "audit"))
	var segs []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".log") {
			segs = append(segs, e.Name())
		}
	}
	if err := os.Remove(filepath.Join(dir, "audit", segs[1])); err != nil {
		t.Fatal(err)
	}
	a3, err := OpenAudit(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a3.Close() })
	if b, err := a3.Verify(); err != nil || b == nil {
		t.Fatalf("a deleted segment was not found: %v %+v", b, err)
	}
}

// Pruning by retention removes whole old segments, records the cut, moves the anchor and Verify still
// holds. Controls: a segment younger than the retention stays, and the active file is never removed.
func TestPruneByRetentionIsRecordedAndVerifies(t *testing.T) {
	a, dir, clk := segLog(t, 60)
	before := sealedCount(t, dir)
	st0, _ := a.Status()
	res, err := a.Prune(30*time.Hour, 0) // entries are an hour apart: the last 30 hours are kept
	if err != nil {
		t.Fatal(err)
	}
	if res.Segments == 0 || res.Reason != "retention" || res.Early {
		t.Fatalf("prune: %+v", res)
	}
	// The prune record may itself have sealed the active file, which adds one.
	if got := sealedCount(t, dir); got != before-res.Segments && got != before-res.Segments+1 {
		t.Errorf("%d sealed after, want %d", got, before-res.Segments)
	}
	if b, err := a.Verify(); err != nil || b != nil {
		t.Fatalf("verify after a prune: %v %+v", b, err)
	}
	st, _ := a.Status()
	if st.FirstSeq != res.ToSeq+1 || st.LastSeq != st0.LastSeq+1 || st.Entries != st.LastSeq-st.FirstSeq+1 {
		t.Errorf("status after: %+v (prune %+v)", st, res)
	}
	if clk.t.Sub(st.Oldest) > 40*time.Hour {
		t.Errorf("the oldest kept entry is %v old with a 30h retention", clk.t.Sub(st.Oldest))
	}
	// The prune is on the record.
	es, _ := a.Read(0, 0)
	var rec *AuditEntry
	for i := range es {
		if es[i].Event == "audit.prune" {
			rec = &es[i]
		}
	}
	if rec == nil || rec.Old != fmt.Sprintf("%d-%d", res.FromSeq, res.ToSeq) || len(rec.New) != 64 {
		t.Fatalf("prune record: %+v", rec)
	}
	// Nothing more to prune.
	if res2, _ := a.Prune(30*time.Hour, 0); res2.Segments != 0 {
		t.Errorf("a second prune removed %+v", res2)
	}
	// A reopen keeps the anchor.
	a.Close()
	a2, err := OpenAudit(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a2.Close() })
	if b, err := a2.Verify(); err != nil || b != nil {
		t.Fatalf("verify after a reopen: %v %+v", b, err)
	}
	if err := a2.Append(AuditEntry{Event: "later"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := a2.Verify(); b != nil {
		t.Errorf("verify after appending past a pruned start: %+v", b)
	}
}

// A cut that is not on the record is a break: the oldest segments removed by hand and an anchor written
// for them, with no audit.prune entry to agree. Control: a real prune verifies (above).
func TestUnrecordedCutIsABreak(t *testing.T) {
	a, dir, _ := segLog(t, 60)
	a.Close()
	ents, _ := os.ReadDir(filepath.Join(dir, "audit"))
	var segs []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".log") {
			segs = append(segs, e.Name())
		}
	}
	// Remove the first segment and claim the log starts where the second does.
	second, _ := firstEntryOf(filepath.Join(dir, "audit", segs[1]))
	if err := os.Remove(filepath.Join(dir, "audit", segs[0])); err != nil {
		t.Fatal(err)
	}
	an, _ := json.Marshal(auditAnchor{Seq: second.Seq, PrevHash: second.PrevHash})
	if err := os.WriteFile(filepath.Join(dir, "audit", "anchor.json"), an, 0o600); err != nil {
		t.Fatal(err)
	}
	a2, err := OpenAudit(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a2.Close() })
	b, err := a2.Verify()
	if err != nil || b == nil || !strings.Contains(b.Reason, "audit.prune") {
		t.Fatalf("an unrecorded cut: %v %+v", b, err)
	}
}

// A prune interrupted after the anchor moved finishes at open: the segments wholly below it go.
func TestInterruptedPruneFinishesAtOpen(t *testing.T) {
	a, dir, _ := segLog(t, 60)
	res, err := a.Prune(30*time.Hour, 0)
	if err != nil || res.Segments < 2 {
		t.Fatalf("%+v %v", res, err)
	}
	a.Close()
	// Put back what the prune removed: copy of the state before the files went. Simulate by recreating
	// the first removed segment from a fresh log of the same shape is not possible, so rewind instead:
	// leave an extra old segment file below the anchor, as a crash after the anchor leaves it.
	old := filepath.Join(dir, "audit", segName(1))
	if err := os.WriteFile(old, []byte(`{"seq":1}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a2, err := OpenAudit(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a2.Close() })
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Errorf("a segment below the anchor was left: %v", err)
	}
	if b, err := a2.Verify(); err != nil || b != nil {
		t.Fatalf("verify: %v %+v", b, err)
	}
}

// The size limit prunes before retention would, and says so (Early). Controls: with room, nothing goes;
// the active file stays whatever the limit.
func TestPruneBySizeIsEarly(t *testing.T) {
	a, dir, _ := segLog(t, 60)
	st, _ := a.Status()
	if res, _ := a.Prune(0, st.Size*2); res.Segments != 0 {
		t.Fatalf("pruned with room to spare: %+v", res)
	}
	res, err := a.Prune(10000*time.Hour, st.Size/2)
	if err != nil || res.Segments == 0 || !res.Early || res.Reason != "max-size" {
		t.Fatalf("%+v %v", res, err)
	}
	st2, _ := a.Status()
	if st2.Size > st.Size/2+4000 {
		t.Errorf("size %d after a prune to %d", st2.Size, st.Size/2)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.log")); err != nil {
		t.Errorf("the active file is gone: %v", err)
	}
	if b, _ := a.Verify(); b != nil {
		t.Errorf("verify: %+v", b)
	}
	// An absurd limit still leaves the active file and a working log.
	if _, err := a.Prune(0, 1); err != nil {
		t.Fatal(err)
	}
	if err := a.Append(AuditEntry{Event: "still.works"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := a.Verify(); b != nil {
		t.Errorf("verify: %+v", b)
	}
}

// Filters: each narrows, they combine, and limit counts matches. Control: no filter returns all.
func TestReadFiltered(t *testing.T) {
	a, _, clk := segLog(t, 40)
	all, _ := a.ReadFiltered(AuditFilter{})
	if len(all) != 40 {
		t.Fatalf("%d", len(all))
	}
	// A path that merely contains the prefix is not under it.
	if err := a.Append(AuditEntry{Event: "config.set", User: "alice", Path: "/other/p/1", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	p1, _ := a.ReadFiltered(AuditFilter{Path: "/p/1"})
	for _, e := range p1 {
		if e.Path != "/p/1" {
			t.Errorf("path filter: %+v", e)
		}
	}
	if len(p1) == 0 || len(p1) >= 40 {
		t.Errorf("path filter matched %d", len(p1))
	}
	if es, _ := a.ReadFiltered(AuditFilter{User: "bob"}); len(es) != 0 {
		t.Errorf("a user nobody is: %d", len(es))
	}
	if es, _ := a.ReadFiltered(AuditFilter{Event: "config"}); len(es) != 41 {
		t.Errorf("an event family: %d", len(es))
	}
	if es, _ := a.ReadFiltered(AuditFilter{Event: "conf"}); len(es) != 0 {
		t.Errorf("a partial event name matched: %d", len(es))
	}
	if es, _ := a.ReadFiltered(AuditFilter{Result: "denied"}); len(es) != 0 {
		t.Errorf("result: %d", len(es))
	}
	from := clk.t.Add(-10 * time.Hour)
	if es, _ := a.ReadFiltered(AuditFilter{From: from}); len(es) < 11 {
		t.Errorf("from: %d", len(es))
	}
	if es, _ := a.ReadFiltered(AuditFilter{From: from, To: from.Add(3 * time.Hour)}); len(es) != 3 {
		t.Errorf("from and to: %d", len(es))
	}
	if es, _ := a.ReadFiltered(AuditFilter{Path: "/p/2", Limit: 2, After: 10}); len(es) != 2 || es[0].Seq <= 10 || es[0].Path != "/p/2" {
		t.Errorf("combined: %+v", es)
	}
}

// Newest keeps the last N matches, oldest first, however many there are and across segments; a count
// above the matches returns them all (the control), and the field filter narrows.
func TestReadFilteredNewest(t *testing.T) {
	a, _, _ := segLog(t, 40)
	all, _ := a.ReadFiltered(AuditFilter{})
	for _, n := range []int{1, 7, 39, 40, 41, 100} {
		got, err := a.ReadFiltered(AuditFilter{Newest: n})
		if err != nil {
			t.Fatal(err)
		}
		want := all
		if n < len(all) {
			want = all[len(all)-n:]
		}
		if len(got) != len(want) {
			t.Fatalf("newest %d: %d entries, want %d", n, len(got), len(want))
		}
		for i := range got {
			if got[i].Seq != want[i].Seq {
				t.Fatalf("newest %d: entry %d is seq %d, want %d", n, i, got[i].Seq, want[i].Seq)
			}
		}
	}
	if err := a.Append(AuditEntry{Event: "alarm.raised", Field: "kind-a"}); err != nil {
		t.Fatal(err)
	}
	if es, _ := a.ReadFiltered(AuditFilter{Event: "alarm", Field: "kind-a", Newest: 5}); len(es) != 1 {
		t.Errorf("field filter: %d", len(es))
	}
	if es, _ := a.ReadFiltered(AuditFilter{Event: "alarm", Field: "kind-b", Newest: 5}); len(es) != 0 {
		t.Errorf("a field nobody has: %d", len(es))
	}
}

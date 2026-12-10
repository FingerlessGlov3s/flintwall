package replica

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/ha/hatest"
	"flintwall.org/flintwall/internal/ha/role"
	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
)

// A secondary that was blocked stops saying so once its tree equals the primary's. Control:
// while the trees differ and the apply fails, it is blocked.
func TestBlockedClearsWhenTreesMatch(t *testing.T) {
	p := newBare(t, nil)
	_, c := p.b.Running()
	same := schemaha.SharedHash(p.b.reg, c)

	p.b.fail = io.ErrUnexpectedEOF
	if ack := p.rb.apply(context.Background(), Msg{Type: "commit", Hash: "not-the-same", Shared: []byte(`{}`)}); ack.OK {
		t.Fatal("control: a commit that cannot apply was acked")
	}
	if p.rb.blocked == "" {
		t.Fatal("control: a failed apply did not block")
	}
	// The operator fixed it locally: the primary's tree is now what is here.
	ack := p.rb.apply(context.Background(), Msg{Type: "commit", Hash: same})
	if !ack.OK {
		t.Fatalf("an unchanged tree was not acked: %+v", ack)
	}
	if p.rb.blocked != "" {
		t.Errorf("still blocked after the trees matched: %q", p.rb.blocked)
	}
	if s, _ := p.rb.Status()["sync-blocked"].(string); s != "" {
		t.Errorf("status still says sync-blocked: %q", s)
	}
}

// A conflict or divergence that is gone (trees match, or this box is no longer primary)
// clears. Controls: the same states set while the cause stands stay set.
func TestConflictAndDivergenceClear(t *testing.T) {
	p := newBare(t, nil)
	_, c := p.b.Running()
	_, ca := p.a.Running()
	hash := schemaha.SharedHash(p.a.reg, ca)
	_ = c
	r := p.ra
	hear := func(m Msg) {
		m.Type = "hello"
		r.receive(context.Background(), m)
	}

	// Control: two primaries with different trees is a conflict.
	hear(Msg{ConfigRole: "primary", Hash: "other"})
	r.commitDue()
	if r.conflict == "" {
		t.Fatal("control: two primaries were not a conflict")
	}
	// The peer is secondary now and has the same tree: nothing to send, and the conflict is over.
	hear(Msg{ConfigRole: "secondary", Hash: hash})
	r.commitDue()
	if r.conflict != "" {
		t.Errorf("conflict stayed after the trees matched: %q", r.conflict)
	}

	// Control: a peer with a higher epoch is a divergence.
	hear(Msg{ConfigRole: "secondary", Hash: "other", Epoch: 5})
	r.commitDue()
	if r.diverged == "" {
		t.Fatal("control: a higher peer epoch was not a divergence")
	}
	hear(Msg{ConfigRole: "secondary", Hash: hash, Epoch: 5})
	r.commitDue()
	if r.diverged != "" {
		t.Errorf("divergence stayed after the trees matched: %q", r.diverged)
	}

	// This box stops being primary: neither state belongs to it any more.
	r.conflict, r.diverged = "x", "y"
	p.a.set(t, rowsA(p.ib.Fingerprint).Set("/system/ha", hatest.M{"config-role": "secondary"}))
	r.commitDue()
	if r.conflict != "" || r.diverged != "" {
		t.Errorf("states stayed after this box stopped being primary: %q %q", r.conflict, r.diverged)
	}
}

// probe is a Source that reports whether the replicator's lock was held when it was asked.
type probe struct {
	*box
	r    *Replicator
	held atomic.Int32
}

func (p *probe) Running() (int, *schema.Config) {
	if p.r != nil {
		if p.r.mu.TryLock() {
			p.r.mu.Unlock()
		} else {
			p.held.Add(1)
		}
	}
	return p.box.Running()
}

// The heartbeat reads the running config before it takes the replicator's lock, as the
// engine's locks must never be taken under it. Control: the probe sees the lock when it is held.
func TestHelloReadsConfigOutsideItsLock(t *testing.T) {
	p := newBare(t, nil)
	pr := &probe{box: p.b}
	r := New(Options{Dir: t.TempDir(), Registry: p.b.reg, Identity: p.ib, Keys: testKeys(t), Source: pr, Applier: p.b, Secrets: p.b,
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Local: func() Local { return Local{Role: "active"} }})
	pr.r = r
	r.mu.Lock()
	pr.Running()
	r.mu.Unlock()
	if pr.held.Load() != 1 {
		t.Fatal("control: the probe did not see the lock held")
	}
	pr.held.Store(0)
	r.hello()
	if n := pr.held.Load(); n != 0 {
		t.Errorf("hello asked the engine for the running config %d times with its lock held", n)
	}
}

// (c): an ack that cannot be queued is counted and logged, never silent. Control: one that
// fits is not counted.
func TestDroppedAcksAreCounted(t *testing.T) {
	p := newBare(t, nil)
	var out strings.Builder
	r := p.rb
	r.o.Log = slog.New(slog.NewTextHandler(&out, nil))
	for i := 0; i < cap(r.out); i++ {
		r.queue(Msg{Type: "ack"})
	}
	if n := r.DroppedAcks(); n != 0 {
		t.Fatalf("control: %d acks counted as dropped while there was room", n)
	}
	r.queue(Msg{Type: "ack", Seq: 99})
	r.queue(Msg{Type: "runtime-ack"})
	if n := r.DroppedAcks(); n != 2 {
		t.Errorf("dropped acks counted: %d, want 2", n)
	}
	if !strings.Contains(out.String(), "dropped") {
		t.Errorf("a dropped ack was not logged: %q", out.String())
	}
}

// A-1506: the heartbeat carries the box's alarm summary, and the other box reads it back. A heartbeat
// with none reads as nothing said.
func TestHeartbeatCarriesHealth(t *testing.T) {
	p := newBare(t, nil)
	h := role.PeerHealth{Highest: "error", Error: 2, Warning: 1}
	r := New(Options{Dir: t.TempDir(), Registry: p.b.reg, Identity: p.ib, Keys: testKeys(t), Source: p.b, Applier: p.b, Secrets: p.b,
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Local: func() Local { return Local{Role: "active", Health: h} }})
	m := r.hello()
	if m.Health == nil || *m.Health != h {
		t.Fatalf("hello: %+v", m.Health)
	}
	// The wire: JSON out and in, as a line.
	raw, _ := json.Marshal(m)
	var back Msg
	if err := json.Unmarshal(raw, &back); err != nil || back.Health == nil || *back.Health != h {
		t.Fatalf("wire: %v %+v", err, back.Health)
	}
	r.receive(context.Background(), back)
	if got := r.Peer().Health; got != h {
		t.Errorf("the peer's summary: %+v", got)
	}
	// A peer on an older build says nothing, and that is the zero summary and not this box's.
	r2 := New(Options{Dir: t.TempDir(), Registry: p.b.reg, Identity: p.ib, Keys: testKeys(t), Source: p.b, Applier: p.b, Secrets: p.b,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Local: func() Local { return Local{Role: "standby"} }})
	r2.receive(context.Background(), Msg{Type: "hello", Role: "active"})
	if got := r2.Peer(); !got.Reachable || got.Health != (role.PeerHealth{}) {
		t.Errorf("no summary: %+v", got)
	}
}

// A-3445: a box that stays diverged and commits keeps the newest few of its shared configs, not
// one for each commit. The control is a history under the bound, which keeps every file.
func TestDivergedConfigsAreBounded(t *testing.T) {
	p := newBare(t, nil)
	_, ca := p.a.Running()
	r := p.ra
	dir := filepath.Join(r.o.Dir, "diverged")
	names := func() []string {
		ents, _ := os.ReadDir(dir)
		var out []string
		for _, e := range ents {
			out = append(out, e.Name())
		}
		sort.Strings(out)
		return out
	}
	base := time.Now().Add(-time.Hour)
	keep := func(rev int) string {
		path := r.keepDivergedLocked(rev, fmt.Sprintf("%012d-abcdef", rev), ca)
		if path == "" {
			t.Fatalf("revision %d was not kept", rev)
		}
		if err := os.Chtimes(path, base.Add(time.Duration(rev)*time.Second), base.Add(time.Duration(rev)*time.Second)); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for rev := 1; rev <= maxDivergedKept; rev++ {
		keep(rev)
	}
	if got := names(); len(got) != maxDivergedKept {
		t.Fatalf("control: %d files under the bound, want %d: %v", len(got), maxDivergedKept, got)
	}
	var last string
	for rev := maxDivergedKept + 1; rev <= 20; rev++ {
		last = keep(rev)
	}
	got := names()
	if len(got) != maxDivergedKept {
		t.Errorf("%d files after twenty commits, want %d: %v", len(got), maxDivergedKept, got)
	}
	if _, err := os.Stat(last); err != nil {
		t.Errorf("the newest was removed: %v", err)
	}
	if slices.ContainsFunc(got, func(n string) bool { return strings.HasPrefix(n, "rev1-") }) {
		t.Errorf("the oldest stays: %v", got)
	}
}

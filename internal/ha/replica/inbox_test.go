package replica

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/ha/hatest"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
)

// otherTree is a shared tree that differs from the secondary's and decodes: the primary's, with another
// router id on the WAN's virtual router.
func otherTree(t *testing.T, p *bare) []byte {
	t.Helper()
	_, c := rowsA(p.ib.Fingerprint).Set(hatest.WAN4, hatest.M{"virtual-router-id": 42}).Config(t)
	doc, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// And S-11: a commit applying, and runtime entries going into a slow sink, must not stop the
// goroutine that reads the peer's heartbeats. The control is the heartbeat read right after, and the
// work finishing once let go.
func TestCommitDoesNotHoldTheReader(t *testing.T) {
	p := newBare(t, nil)
	p.b.hold, p.b.entered = make(chan struct{}), make(chan struct{}, 1)
	start := time.Now()
	returned := make(chan struct{})
	go func() {
		p.rb.receive(context.Background(), Msg{Type: "commit", Epoch: 1, Seq: 2, Hash: "not-the-same", Shared: otherTree(t, p)})
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(3 * time.Second):
		close(p.b.hold) // let the apply go, and fail
		t.Fatal("the reader is held by a commit that is applying")
	}
	select {
	case <-p.b.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the commit never reached Apply")
	}
	p.rb.receive(context.Background(), Msg{Type: "hello", Role: "active"})
	if d := time.Since(start); d > time.Second {
		t.Errorf("the reader was held %v by a commit that was applying", d)
	}
	if !p.rb.Peer().Reachable {
		t.Error("the heartbeat read while a commit applied wasn't taken")
	}
	close(p.b.hold)
	select {
	case m := <-p.rb.out:
		if m.Type != "ack" || m.Seq != 2 {
			t.Errorf("ack: %+v", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the commit was never acked")
	}
}

// A newer commit replaces one still waiting: a commit is a whole tree.
func TestWaitingCommitIsReplacedByTheNewest(t *testing.T) {
	p := newBare(t, nil)
	p.b.hold, p.b.entered = make(chan struct{}), make(chan struct{}, 4)
	r := p.rb
	for seq := 1; seq <= 5; seq++ {
		r.receive(context.Background(), Msg{Type: "commit", Epoch: 1, Seq: seq, Hash: "h", Shared: otherTree(t, p)})
		if seq == 1 {
			<-p.b.entered
		}
	}
	close(p.b.hold)
	var seqs []int
	for len(seqs) < 2 {
		select {
		case m := <-r.out:
			seqs = append(seqs, m.Seq)
		case <-time.After(5 * time.Second):
			t.Fatalf("acks %v", seqs)
		}
	}
	if seqs[0] != 1 || seqs[1] != 5 {
		t.Errorf("applied revisions %v, want 1 then the newest, 5", seqs)
	}
}

type slowSink struct {
	n    atomic.Int64
	wait time.Duration
}

func (s *slowSink) Put(_ context.Context, _ Entry) error { time.Sleep(s.wait); s.n.Add(1); return nil }
func (s *slowSink) Delete(_ context.Context, _ Entry) error {
	time.Sleep(s.wait)
	s.n.Add(1)
	return nil
}

func TestRuntimeEntriesDoNotHoldTheReader(t *testing.T) {
	p := newBare(t, nil)
	sink := &slowSink{wait: 5 * time.Millisecond}
	p.rb.Runtime.Handle("alias-entry", sink)
	var es []Entry
	for i := 0; i < 200; i++ { // 200 at 5 ms is a second in the sink
		es = append(es, Entry{Class: "alias-entry", Key: aliasKeyN(i), Epoch: 1, Revision: int64(i + 1), Expires: time.Now().Add(time.Hour)})
	}
	es = append(es, Entry{Class: "alias-entry", Key: aliasKeyN(0), Epoch: 1, Revision: 999, Deleted: true})
	start := time.Now()
	p.rb.receive(context.Background(), Msg{Type: "runtime", Entries: es})
	p.rb.receive(context.Background(), Msg{Type: "hello", Role: "active"})
	if d := time.Since(start); d > 300*time.Millisecond {
		t.Errorf("the reader was held %v by entries going into the sink", d)
	}
	select {
	case m := <-p.rb.out:
		if m.Type != "runtime-ack" || len(m.Acks) != 1 {
			t.Errorf("ack: %+v", m)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the delete was never acked")
	}
	if sink.n.Load() != 201 {
		t.Errorf("the sink got %d entries, want 201", sink.n.Load())
	}
}

// A full queue turns a message away and counts it in status; nothing blocks.
func TestFullRuntimeQueueIsCounted(t *testing.T) {
	p := newBare(t, nil)
	block := make(chan struct{})
	p.rb.Runtime.Handle("alias-entry", blockSink{block})
	defer close(block)
	for i := 0; i < runtimeQueue+10; i++ {
		p.rb.receive(context.Background(), Msg{Type: "runtime", Entries: []Entry{{Class: "alias-entry", Key: aliasKeyN(i), Epoch: 1, Revision: int64(i + 1)}}})
	}
	lag, _ := p.rb.Status()["runtime-state-lag"].([]string)
	if len(lag) == 0 || !strings.Contains(strings.Join(lag, ";"), "not kept") {
		t.Errorf("a full queue isn't in status: %v", lag)
	}
}

type blockSink struct{ c chan struct{} }

func (b blockSink) Put(ctx context.Context, _ Entry) error    { <-b.c; return nil }
func (b blockSink) Delete(ctx context.Context, _ Entry) error { <-b.c; return nil }

// S-7: a promote-config made while a tree applies is not undone by the apply's end.
func TestPromoteDuringApplyStands(t *testing.T) {
	p := newBare(t, nil)
	p.b.hold, p.b.entered = make(chan struct{}), make(chan struct{}, 1)
	done := make(chan Msg)
	go func() {
		done <- p.rb.apply(context.Background(), Msg{Type: "commit", Epoch: 0, Seq: 3, Hash: "other", Shared: otherTree(t, p)})
	}()
	<-p.b.entered
	if e := p.rb.Promote(); e != 1 {
		t.Fatalf("promote: epoch %d", e)
	}
	close(p.b.hold)
	ack := <-done
	if ack.OK {
		t.Error("the apply that finished after a promotion was acked")
	}
	if p.rb.st.Epoch != 1 {
		t.Errorf("the epoch went from the promoted 1 to %d", p.rb.st.Epoch)
	}
	// Control: with nothing in between, the same commit is taken at the epoch it came with.
	q := newBare(t, nil)
	if ack := q.rb.apply(context.Background(), Msg{Type: "commit", Epoch: 0, Seq: 3, Hash: "other", Shared: otherTree(t, q)}); !ack.OK || q.rb.st.Seq != 3 {
		t.Errorf("control: %+v, seq %d", ack, q.rb.st.Seq)
	}
}

// S-7: a tree that is here already still records the epoch and sequence it came with, so an older
// primary is refused afterwards; and the same epoch with a lower sequence is refused (the higher is the
// control).
func TestEpochAndSequenceAreRecorded(t *testing.T) {
	p := newBare(t, nil)
	_, c := p.b.Running()
	same := schemaha.SharedHash(p.b.reg, c)
	ctx := context.Background()
	if ack := p.rb.apply(ctx, Msg{Type: "commit", Epoch: 3, Seq: 7, Hash: same}); !ack.OK {
		t.Fatalf("an unchanged tree: %+v", ack)
	}
	if p.rb.st.Epoch != 3 || p.rb.st.Seq != 7 {
		t.Errorf("recorded epoch %d, seq %d; want 3, 7", p.rb.st.Epoch, p.rb.st.Seq)
	}
	if ack := p.rb.apply(ctx, Msg{Type: "commit", Epoch: 2, Seq: 99, Hash: "old-primary", Shared: otherTree(t, p)}); ack.OK {
		t.Error("a replaced primary was taken after an unchanged tree")
	}
	if ack := p.rb.apply(ctx, Msg{Type: "commit", Epoch: 3, Seq: 6, Hash: "late", Shared: otherTree(t, p)}); ack.OK || !strings.Contains(ack.Error, "older") {
		t.Errorf("a lower sequence at the same epoch: %+v", ack)
	}
	if ack := p.rb.apply(ctx, Msg{Type: "commit", Epoch: 3, Seq: 8, Hash: "next", Shared: otherTree(t, p)}); !ack.OK {
		t.Errorf("control: the next sequence: %+v", ack)
	}
}

// S-7: a state file that can't be written, or read, is said and stops applies (resync-config is the
// way out); a missing file is new and is the control.
func TestStateFileErrorsAreSaid(t *testing.T) {
	ctx := context.Background()
	p := newBare(t, nil)
	if p.rb.stateErr != "" {
		t.Fatalf("control: a new box has state error %q", p.rb.stateErr)
	}
	// Writes fail: the state directory is a file.
	dir := filepath.Join(t.TempDir(), "file")
	os.WriteFile(dir, []byte("x"), 0o600)
	p.rb.o.Dir = dir
	ack := p.rb.apply(ctx, Msg{Type: "commit", Epoch: 1, Seq: 1, Hash: "other", Shared: otherTree(t, p)})
	if ack.OK || !strings.Contains(ack.Error, "can't be saved") {
		t.Errorf("a failed save was acked: %+v", ack)
	}
	if s, _ := p.rb.Status()["sync-blocked"].(string); !strings.Contains(s, "can't be saved") {
		t.Errorf("status: %q", s)
	}
	// Reads fail: a corrupt replica.json.
	q := newBare(t, nil)
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "replica.json"), []byte("{not json"), 0o600)
	r := New(Options{Dir: d, Registry: q.b.reg, Identity: q.ib, Keys: testKeys(t), Source: q.b, Applier: q.b, Secrets: q.b, Log: q.rb.o.Log,
		Local: q.rb.o.Local})
	if ack := r.apply(ctx, Msg{Type: "commit", Epoch: 1, Seq: 1, Hash: "other", Shared: otherTree(t, q)}); ack.OK || !strings.Contains(ack.Error, "resync-config") {
		t.Errorf("an unreadable state file was treated as new: %+v", ack)
	}
	if s, _ := r.Status()["sync-blocked"].(string); !strings.Contains(s, "can't be read") {
		t.Errorf("status: %q", s)
	}
	if err := r.Resync(); err != nil {
		t.Fatal(err)
	}
	if ack := r.apply(ctx, Msg{Type: "commit", Epoch: 1, Seq: 1, Hash: "other", Shared: otherTree(t, q)}); !ack.OK {
		t.Errorf("after resync-config: %+v", ack)
	}
}

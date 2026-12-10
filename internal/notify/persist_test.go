package notify

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/store"
)

func openState(t *testing.T) *store.Dir {
	t.Helper()
	d, err := store.OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Mail waiting in the queue through an outage is kept on disk, so a restart in the outage
// doesn't lose it, and what each destination was told is kept with it. The control is a message that
// was delivered: it is not in the queue after a restart, so it isn't sent again.
func TestQueuedMailSurvivesARestart(t *testing.T) {
	st := openState(t)
	clk := &clock{t0}
	down := &sink{fail: errors.New("connection refused")}
	n := New(down.send, clk.now)
	if err := n.Persist(st); err != nil {
		t.Fatal(err)
	}
	n.SetDestinations([]Destination{dest("ops")})
	n.Add(Event{Kind: "disk-pool:zroot", Severity: "error", Source: "disk", Detail: "degraded", Raised: true, Time: t0})
	clk.t = t0.Add(5 * time.Minute)
	n.Flush(context.Background())
	if q := n.Status("ops").Queued; q != 1 {
		t.Fatalf("queued before the restart: %d", q)
	}

	// A restart: a new notifier on the same state, the outage over.
	up := &sink{}
	n2 := New(up.send, clk.now)
	if err := n2.Persist(st); err != nil {
		t.Fatal(err)
	}
	n2.SetDestinations([]Destination{dest("ops")})
	if q := n2.Status("ops").Queued; q != 1 {
		t.Fatalf("queued after the restart: %d, want the message kept", q)
	}
	clk.t = t0.Add(10 * time.Minute)
	n2.Flush(context.Background())
	if up.n() != 1 || n2.Status("ops").Queued != 0 {
		t.Fatalf("after the restart %d sent, %d queued", up.n(), n2.Status("ops").Queued)
	}

	// The control: once delivered, a further restart has nothing to send.
	up3 := &sink{}
	n3 := New(up3.send, clk.now)
	if err := n3.Persist(st); err != nil {
		t.Fatal(err)
	}
	n3.SetDestinations([]Destination{dest("ops")})
	clk.t = t0.Add(20 * time.Minute)
	n3.Flush(context.Background())
	if up3.n() != 0 || n3.Status("ops").Queued != 0 {
		t.Errorf("a delivered message came back: %d sent, %d queued", up3.n(), n3.Status("ops").Queued)
	}
}

// An alarm raised before a restart and still raised after is mailed once the destinations
// are set: the alarms are loaded from disk and never pass the hook again. One the destination was
// already told of is not mailed again (the control).
func TestRaisedAlarmsAreMailedAfterARestart(t *testing.T) {
	st := openState(t)
	clk := &clock{t0}
	s := &sink{}
	n := New(s.send, clk.now)
	if err := n.Persist(st); err != nil {
		t.Fatal(err)
	}
	n.SetDestinations([]Destination{dest("ops")})
	n.Add(Event{Kind: "disk-pool:zroot", Severity: "error", Source: "disk", Detail: "degraded", Raised: true, Time: t0})
	clk.t = t0.Add(5 * time.Minute)
	n.Flush(context.Background())
	if s.n() != 1 {
		t.Fatalf("the first mail: %d", s.n())
	}
	// The restart: both alarms are still raised. disk-pool was mailed; clock-unsynced was raised just
	// before the restart, in a window that was lost.
	s2 := &sink{}
	n2 := New(s2.send, clk.now)
	if err := n2.Persist(st); err != nil {
		t.Fatal(err)
	}
	n2.Replay([]Event{
		{Kind: "disk-pool:zroot", Severity: "error", Source: "disk", Detail: "degraded", Raised: true, Time: t0},
		{Kind: "clock-unsynced", Severity: "warning", Source: "clock", Detail: "no source", Raised: true, Time: clk.t},
	})
	n2.SetDestinations([]Destination{dest("ops")})
	clk.t = clk.t.Add(5 * time.Minute)
	n2.Flush(context.Background())
	if s2.n() != 1 || s2.got[0].Subject != "[ops] clock-unsynced warning" {
		t.Fatalf("after the restart: %+v", s2.got)
	}
}

// A destination that goes takes its retry time, failure count and dropped count with it,
// so one added later with the same name starts clean: it isn't made to wait out the old one's back-off.
func TestARemovedDestinationLeavesNothingBehind(t *testing.T) {
	clk := &clock{t0}
	s := &sink{fail: errors.New("refused")}
	n := New(s.send, clk.now)
	n.MaxQueue = 1
	d := dest("ops")
	d.Digest = 0 // each event is its own message, at the next flush
	n.SetDestinations([]Destination{d})
	for i := 0; i < 3; i++ {
		n.Add(Event{Kind: "k" + string(rune('a'+i)), Severity: "error", Source: "disk", Raised: true, Time: clk.t})
		clk.t = clk.t.Add(10 * time.Second)
		n.Flush(context.Background())
	}
	if n.Status("ops").Dropped == 0 {
		t.Fatal("control: nothing dropped")
	}
	n.SetDestinations(nil)
	n.SetDestinations([]Destination{d})
	if st := n.Status("ops"); st.Dropped != 0 || st.Queued != 0 || st.LastError != "" {
		t.Errorf("the removed destination left %+v", st)
	}
	s.fail = nil
	n.Add(Event{Kind: "kz", Severity: "error", Source: "disk", Raised: true, Time: clk.t})
	n.Flush(context.Background()) // at once: the old back-off, a minute or more, would still be running
	if s.n() != 1 {
		t.Errorf("a new destination of the old name waited out the old back-off: %d sent", s.n())
	}
}

// An idle notifier writes nothing: flushes with nothing to do leave no state file, so a quiet box
// does no disk work every 15 seconds.
func TestAnIdleNotifierWritesNothing(t *testing.T) {
	dir := t.TempDir()
	st, err := store.OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	clk := &clock{t0}
	n := New((&sink{}).send, clk.now)
	if err := n.Persist(st); err != nil {
		t.Fatal(err)
	}
	n.SetDestinations([]Destination{dest("ops")})
	for i := 0; i < 5; i++ {
		clk.t = clk.t.Add(time.Minute)
		n.Flush(context.Background())
	}
	if _, err := os.Stat(filepath.Join(dir, stateFile)); err == nil {
		t.Error("an idle notifier wrote its state file")
	}
}

// Mail kept for a destination the config at start does not have is dropped when the
// destinations are set, and never sent to an empty destination. The control: the destination that is
// still there keeps its mail.
func TestKeptMailForAGoneDestinationIsDropped(t *testing.T) {
	st := openState(t)
	clk := &clock{t0}
	down := &sink{fail: errors.New("connection refused")}
	n := New(down.send, clk.now)
	if err := n.Persist(st); err != nil {
		t.Fatal(err)
	}
	n.SetDestinations([]Destination{dest("ops"), dest("old")})
	n.Add(Event{Kind: "disk-pool:zroot", Severity: "error", Source: "disk", Detail: "degraded", Raised: true, Time: t0})
	clk.t = t0.Add(5 * time.Minute)
	n.Flush(context.Background())
	if n.Status("ops").Queued != 1 || n.Status("old").Queued != 1 {
		t.Fatalf("both should queue: %d %d", n.Status("ops").Queued, n.Status("old").Queued)
	}

	up := &sink{}
	n2 := New(up.send, clk.now)
	if err := n2.Persist(st); err != nil {
		t.Fatal(err)
	}
	// Flush before the destinations are known sends nothing, to an empty destination or any.
	clk.t = t0.Add(10 * time.Minute)
	n2.Flush(context.Background())
	if up.n() != 0 {
		t.Errorf("mail went out with no destination set: %d", up.n())
	}
	n2.SetDestinations([]Destination{dest("ops")})
	if q := n2.Status("old").Queued; q != 0 {
		t.Errorf("the gone destination's mail is kept: %d", q)
	}
	if q := n2.Status("ops").Queued; q != 1 {
		t.Errorf("the kept destination lost its mail: %d", q)
	}
	clk.t = t0.Add(20 * time.Minute)
	n2.Flush(context.Background())
	if up.n() != 1 || up.got[0].Subject == "" {
		t.Errorf("only the kept destination's mail should be sent: %d", up.n())
	}
}

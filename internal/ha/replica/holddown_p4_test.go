package replica

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/ha/role"
)

// The peer's last check failover is read on this box's clock whatever the peer's clock says.
// A peer 10 minutes ahead or behind, with a failover 30 s old, hands the role machine a failover 30 s
// old here; a time in the future of the peer's own heartbeat is none.
func TestPeerCheckFailoverIsReadOnOurClock(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	p := newBare(t, nil)
	for name, skew := range map[string]time.Duration{"in step": 0, "peer ahead": 10 * time.Minute, "peer behind": -10 * time.Minute} {
		r := New(Options{Dir: t.TempDir(), Registry: p.b.reg, Identity: p.ib, Keys: testKeys(t), Source: p.b, Applier: p.b, Secrets: p.b,
			Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now },
			Local: func() Local { return Local{Role: "standby"} }})
		peerNow := now.Add(skew)
		r.receive(context.Background(), Msg{Type: "hello", Role: "active", Time: peerNow, LastCheckFailover: peerNow.Add(-30 * time.Second)})
		got := r.Peer().LastCheckFailover
		if want := now.Add(-30 * time.Second); !got.Equal(want) {
			t.Errorf("%s: last check failover %v, want %v", name, got, want)
		}
		// Through the machine: 300 s hold-down, 30 s gone, 270 s left, whatever the skew.
		m := role.New(role.Config{HoldDown: 300 * time.Second})
		m.PeerView(r.Peer(), now)
		if rem := m.HoldDownRemaining(now); rem != 270*time.Second {
			t.Errorf("%s: hold-down remaining %v, want 270s", name, rem)
		}
	}
	r := New(Options{Dir: t.TempDir(), Registry: p.b.reg, Identity: p.ib, Keys: testKeys(t), Source: p.b, Applier: p.b, Secrets: p.b,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now },
		Local: func() Local { return Local{Role: "standby"} }})
	r.receive(context.Background(), Msg{Type: "hello", Role: "active", Time: now, LastCheckFailover: now.Add(time.Hour)})
	if got := r.Peer().LastCheckFailover; !got.IsZero() {
		t.Errorf("a failover in the peer's future was kept: %v", got)
	}
}

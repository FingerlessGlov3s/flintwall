package ha

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/ha/hatest"
	"flintwall.org/flintwall/internal/ha/role"
	"flintwall.org/flintwall/internal/recon"
)

type fakeReplica struct {
	peer     role.Peer
	promoted int
	resynced bool
	freeze   string
	rotated  string
	expiry   string
	addrs4   []string
	ll       []string
	notReady string
	// peerRelease is the release the peer's heartbeat shows; empty is no heartbeat.
	peerRelease string
	outSync  bool // config-in-sync false
}

func (f *fakeReplica) Peer() role.Peer { return f.peer }
func (f *fakeReplica) Status() map[string]any {
	sync := "true"
	if f.outSync {
		sync = "false"
	}
	return map[string]any{"config-in-sync": sync, "config-epoch": "3", "pair-certificate-expiry": f.expiry}
}
func (f *fakeReplica) Promote() int                      { f.promoted++; return 4 }
func (f *fakeReplica) Resync() error                     { f.resynced = true; return nil }
func (f *fakeReplica) Fingerprint() string               { return "ab" }
func (f *fakeReplica) PeerLinkLocals() []string          { return f.ll }
func (f *fakeReplica) PeerAddrs4() []string              { return f.addrs4 }
func (f *fakeReplica) PeerFreeze() string                { return f.freeze }
func (f *fakeReplica) PeerRunning() (string, string, bool) {
	return f.peerRelease, "idle", f.peerRelease != ""
}
func (f *fakeReplica) RenewCertificate() (string, error) { return "cd", nil }
func (f *fakeReplica) PinRotated() string                { return f.rotated }
func (f *fakeReplica) PeerReady() string                 { return f.notReady }

// With the replicator, the peer's view is its, the pair actions run, and status carries its part.
func TestWithReplica(t *testing.T) {
	w := newWorld(t, t.TempDir())
	w.commit(t, hatest.Pair().Effective(t))
	ctx := context.Background()
	for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
		w.s.HandleLine(ctx, line(id, "master"))
	}
	r := &fakeReplica{peer: role.Peer{Reachable: true, Role: "standby", Priority: 100}}
	w.s.SetReplica(r)
	w.s.Poll(ctx)
	// The option's peer is unreachable; the replicator's isn't, so failover goes without force.
	if _, err := w.s.Action(ctx, "/system/ha", "failover", nil, "", nil); err != nil {
		t.Fatalf("failover with the replicator's peer reachable: %v", err)
	}
	staged := map[string]any{}
	env := &recon.ActionEnv{StageSet: func(cand, path, sel string, f map[string]any) error {
		for k, v := range f {
			staged[k] = v
		}
		return nil
	}}
	actx := recon.WithActionEnv(ctx, env)
	out, err := w.s.Action(actx, "/system/ha", "pair", nil, "", map[string]any{"fingerprint": "cd", "candidate": "c1"})
	if err != nil || out["this-box"] != "ab" || staged["peer-certificate"] != "cd" {
		t.Fatalf("pair: %v %v %v", out, err, staged)
	}
	if out, err := w.s.Action(actx, "/system/ha", "promote-config", nil, "", map[string]any{"candidate": "c1"}); err != nil || out["epoch"] != 4 || staged["config-role"] != "primary" {
		t.Fatalf("promote: %v %v %v", out, err, staged)
	}
	if _, err := w.s.Action(ctx, "/system/ha", "resync-config", nil, "", nil); err != nil || !r.resynced {
		t.Fatal("resync", err)
	}
	w.advance(time.Minute)
	w.s.Poll(ctx)
	st, _ := w.s.Status(ctx, statusRow(t))
	if st["config-epoch"] != "3" || !strings.HasPrefix(st["takeover-ready"].(string), "true") {
		t.Errorf("status: %v %v", st["config-epoch"], st["takeover-ready"])
	}
}

// The pair certificate raises an alarm 30 days before it ends, and not 31; a peer that renewed its
// certificate raises one until this box's config pins it.
func TestPairCertificateAlarms(t *testing.T) {
	w := newWorld(t, t.TempDir())
	e := hatest.Pair().Effective(t)
	w.commit(t, e)
	desired, err := w.s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	r := &fakeReplica{expiry: w.now.Add(31 * 24 * time.Hour).Format(time.RFC3339)}
	w.s.SetReplica(r)
	kinds := func() []string {
		var out []string
		for _, a := range w.s.Alerts(context.Background(), desired) {
			out = append(out, a.Kind)
		}
		return out
	}
	if k := kinds(); slices.Contains(k, "ha-pair-certificate-expiring") || slices.Contains(k, "ha-pin-rotated") {
		t.Errorf("31 days out, nothing rotated: %v", k)
	}
	r.expiry = w.now.Add(29 * 24 * time.Hour).Format(time.RFC3339)
	r.rotated = "the peer renewed its pair certificate"
	if k := kinds(); !slices.Contains(k, "ha-pair-certificate-expiring") || !slices.Contains(k, "ha-pin-rotated") {
		t.Errorf("29 days out, rotated: %v", k)
	}
}

// The vrrp rows follow the peer's addresses: a pass when they're first heard and when they change,
// on both families, and none when they haven't (the control).
func TestPeerAddrsReconcile(t *testing.T) {
	w := newWorld(t, t.TempDir())
	w.commit(t, hatest.Pair().Effective(t))
	var causes []string
	w.s.o.Reconcile = func(_ context.Context, cause string) error { causes = append(causes, cause); return nil }
	r := &fakeReplica{}
	w.s.SetReplica(r)
	ctx := context.Background()
	w.s.Poll(ctx)
	if len(causes) != 0 {
		t.Fatalf("a pass with nothing heard: %v", causes)
	}
	r.addrs4 = []string{"192.0.2.3"}
	w.s.Poll(ctx)
	w.s.Poll(ctx)
	if len(causes) != 1 {
		t.Fatalf("passes for the peer's IPv4 address: %v", causes)
	}
	if v4, _ := w.s.PeerAddrs(); !slices.Equal(v4, []string{"192.0.2.3"}) {
		t.Errorf("PeerAddrs: %v", v4)
	}
	r.addrs4 = []string{"192.0.2.4"}
	w.s.Poll(ctx)
	if len(causes) != 2 {
		t.Errorf("no pass when the peer's address changed: %v", causes)
	}
}

// A-1506: the peer's error or critical alarm is an alarm here, at the peer's severity; a warning on the
// peer, an unreachable peer and a peer that says nothing are not (the controls). The peer is the
// replicator's, as in a running pair, not the option's: reading the option showed nothing in the lab.
func TestPeerHealthAlarm(t *testing.T) {
	w := newWorld(t, t.TempDir())
	e := hatest.Pair().Effective(t)
	w.commit(t, e)
	desired, err := w.s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	r := &fakeReplica{}
	w.s.SetReplica(r)
	sev := func() string {
		for _, a := range w.s.Alerts(context.Background(), desired) {
			if a.Kind == "ha-peer-health" {
				return a.Severity
			}
		}
		return ""
	}
	for _, c := range []struct {
		name string
		peer role.Peer
		want string
	}{
		{"nothing said", role.Peer{Reachable: true, Role: "standby"}, ""},
		{"a warning", role.Peer{Reachable: true, Role: "standby", Health: role.PeerHealth{Highest: "warning", Warning: 2}}, ""},
		{"an error", role.Peer{Reachable: true, Role: "standby", Health: role.PeerHealth{Highest: "error", Error: 1}}, "error"},
		{"a critical", role.Peer{Reachable: true, Role: "standby", Health: role.PeerHealth{Highest: "critical", Critical: 1}}, "critical"},
		{"unreachable, with a stale error", role.Peer{Reachable: false, Health: role.PeerHealth{Highest: "error", Error: 1}}, ""},
	} {
		r.peer = c.peer
		if got := sev(); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	r.peer = role.Peer{Reachable: true, Health: role.PeerHealth{Highest: "error", Error: 1, Warning: 3}}
	if got := w.s.PeerHealthText(); got != "error (0 critical, 1 error, 3 warning, 0 info)" {
		t.Errorf("%q", got)
	}
	r.peer = role.Peer{}
	if got := w.s.PeerHealthText(); got != "not reported" {
		t.Errorf("%q", got)
	}
	w.s.o.Health = func() role.PeerHealth { return role.PeerHealth{Highest: "warning", Warning: 1} }
	if l := w.s.LocalView(); l.Health.Highest != "warning" {
		t.Errorf("the heartbeat does not carry this box's summary: %+v", l.Health)
	}
}

// A planned failover or maintenance is refused for a peer that says it is not ready to take over, or
// whose config is not this box's, naming why; force goes through, and a ready peer is the control.
func TestPlannedHandOverWaitsForAReadyPeer(t *testing.T) {
	for _, action := range []string{"failover", "maintenance"} {
		t.Run(action, func(t *testing.T) {
			w := newWorld(t, t.TempDir())
			w.commit(t, hatest.Pair().Effective(t))
			ctx := context.Background()
			for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
				w.s.HandleLine(ctx, line(id, "master"))
			}
			r := &fakeReplica{peer: role.Peer{Reachable: true, Role: "standby", Priority: 100}, notReady: "the peer's shared config is not the same as this box's yet"}
			w.s.SetReplica(r)
			w.s.Poll(ctx)
			_, err := w.s.Action(ctx, "/system/ha", action, nil, "", nil)
			if err == nil || !strings.Contains(err.Error(), "not the same") || !strings.Contains(err.Error(), "force") {
				t.Fatalf("a peer that is not ready was not refused with the reason: %v", err)
			}
			if got := w.s.machine.FailoverHeld(); got {
				t.Error("a refused failover was held")
			}
			if _, err := w.s.Action(ctx, "/system/ha", action, nil, "", map[string]any{"force": true}); err != nil {
				t.Fatalf("force: %v", err)
			}
			// The control: the same with a ready peer goes without force.
			w2 := newWorld(t, t.TempDir())
			w2.commit(t, hatest.Pair().Effective(t))
			for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
				w2.s.HandleLine(ctx, line(id, "master"))
			}
			w2.s.SetReplica(&fakeReplica{peer: role.Peer{Reachable: true, Role: "standby", Priority: 100}})
			w2.s.Poll(ctx)
			if _, err := w2.s.Action(ctx, "/system/ha", action, nil, "", nil); err != nil {
				t.Fatalf("a ready peer: %v", err)
			}
		})
	}
}

// The heartbeat's not-ready reason is only what the peer can't see for itself: this box's
// connection-state copy. Whether the shared configs agree the peer reads from its own hash and this
// box's latest one, fresher than this box's last poll, so a reason for it here outlived the
// replication by up to a poll and a heartbeat and refused a failover the peer already showed in sync
// (lab, TestEveryHAGracefulShutdownWait, 2026-11-23; A-3018). The machine not being ready is checked
// first, so the empty reason is read from a box that really is not ready; the state copy is the
// control, still said.
func TestHeartbeatNotReadyIsOnlyTheStateCopy(t *testing.T) {
	w := newWorld(t, t.TempDir())
	w.commit(t, hatest.Pair().Effective(t))
	ctx := context.Background()
	r := &fakeReplica{peer: role.Peer{Reachable: true, Role: "active", Priority: 200}, outSync: true}
	w.s.SetReplica(r)
	// No state copy, so only the config holds the machine back.
	w.s.mu.Lock()
	w.s.cfg.ConntrackSync = false
	w.s.mu.Unlock()
	w.s.Poll(ctx)
	if w.s.machine.IsReady() {
		t.Fatal("the machine is ready with the configs apart: the test reads nothing")
	}
	// The replica has the config now; this box has not polled since.
	r.outSync = false
	if got := w.s.LocalView().NotReady; got != "" {
		t.Errorf("the heartbeat says %q for the config, which the peer checks for itself", got)
	}
	w.s.mu.Lock()
	w.s.cfg.ConntrackSync, w.s.ctReady = true, false
	w.s.mu.Unlock()
	if got := w.s.LocalView().NotReady; !strings.Contains(got, "connection-state copy") {
		t.Errorf("a state copy not caught up is not said: %q", got)
	}
}

// A-3446: past its end the alarm says the certificate ended and that the link still works; before
// the end it says it ends. The control is the alarm 29 days before, which keeps the old words.
func TestPairCertificateAlarmAfterItsEnd(t *testing.T) {
	w := newWorld(t, t.TempDir())
	e := hatest.Pair().Effective(t)
	w.commit(t, e)
	desired, err := w.s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	r := &fakeReplica{}
	w.s.SetReplica(r)
	detail := func() string {
		for _, a := range w.s.Alerts(context.Background(), desired) {
			if a.Kind == "ha-pair-certificate-expiring" {
				return a.Detail
			}
		}
		return ""
	}
	r.expiry = w.now.Add(29 * 24 * time.Hour).Format(time.RFC3339)
	if d := detail(); !strings.Contains(d, "ends ") || strings.Contains(d, "ended") {
		t.Errorf("before the end: %q", d)
	}
	r.expiry = w.now.Add(-24 * time.Hour).Format(time.RFC3339)
	if d := detail(); !strings.Contains(d, "ended ") || !strings.Contains(d, "still works") {
		t.Errorf("after the end: %q", d)
	}
}

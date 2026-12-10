package ha

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/ha/hatest"
	"flintwall.org/flintwall/internal/ha/update"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
)

// driver blocks at precheck until released, so the freeze can be read while it runs.
type driver struct {
	release chan struct{}
	version string
	mu      sync.Mutex
	acks    []string
}

// SetAcks is what the HA subsystem gives a driver that takes acknowledgements.
func (d *driver) SetAcks(a []string) { d.mu.Lock(); d.acks = a; d.mu.Unlock() }
func (d *driver) got() []string      { d.mu.Lock(); defer d.mu.Unlock(); return d.acks }

func (d *driver) Precheck(context.Context) error { <-d.release; return nil }
func (d *driver) Fetch(context.Context) (update.Image, error) {
	return update.Image{Version: "2026.12.1"}, nil
}
func (d *driver) Send(context.Context, update.Image) error              { return nil }
func (d *driver) UpdatePeer(context.Context, update.Image) error        { return nil }
func (d *driver) PeerReady(context.Context, update.Image) (bool, error) { return true, nil }
func (d *driver) Failover(context.Context) error                        { return nil }
func (d *driver) PeerHealthy(context.Context) (bool, error)             { return true, nil }
func (d *driver) FailBack(context.Context) error                        { return nil }
func (d *driver) RevertPeer(context.Context) error                      { return nil }
func (d *driver) UpdateSelf(context.Context, update.Image) error        { return nil }
func (d *driver) Version() string                                       { return d.version }

// update-pair runs on the active only; while it runs, commits are frozen here and the heartbeat
// carries the freeze, and abort-update lifts it. The peer's freeze holds commits here too. With no
// update mechanism it says so and nothing freezes. An update kept at update-self across the reboot
// ends as done once the mechanism says this box runs the new release.
func TestUpdatePairFreeze(t *testing.T) {
	dir := t.TempDir()
	w := newWorld(t, dir)
	w.commit(t, hatest.Pair().Effective(t))
	ctx := context.Background()
	if _, err := w.s.Action(ctx, schemaha.Path, "update-pair", nil, "", nil); err == nil || !strings.Contains(err.Error(), "active") {
		t.Fatalf("update-pair on the standby: %v", err)
	}
	w.takeOver(ctx)
	if _, err := w.s.Action(ctx, schemaha.Path, "update-pair", nil, "", nil); err == nil || !strings.Contains(err.Error(), "M10") {
		t.Fatalf("update-pair with no update mechanism: %v", err)
	}
	if h := w.s.CommitHold(); h != "" {
		t.Fatalf("frozen with nothing running: %s", h)
	}
	d := &driver{release: make(chan struct{}), version: "2026.11.1"}
	w.s.SetUpdater(d)
	if _, err := w.s.Action(ctx, schemaha.Path, "update-pair", nil, "", map[string]any{"by": "alice"}); err != nil {
		t.Fatal(err)
	}
	if h := w.s.CommitHold(); !strings.Contains(h, "alice") {
		t.Errorf("not frozen while update-pair runs: %q", h)
	}
	if f := w.s.LocalView().Freeze; !strings.Contains(f, "alice") {
		t.Errorf("the heartbeat doesn't carry the freeze: %q", f)
	}
	// The run is started on its own goroutine: abort once it has reached the precheck it is blocked in, or the
	// abort names no step.
	for i := 0; i < 500 && w.s.upd.Status().Step != "precheck"; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := w.s.Action(ctx, schemaha.Path, "abort-update", nil, "", map[string]any{"by": "bob"}); err != nil {
		t.Fatal(err)
	}
	if h := w.s.CommitHold(); h != "" {
		t.Errorf("still frozen after abort-update: %s", h)
	}
	close(d.release)
	w.s.upd.Wait()
	if st := w.s.updateState(); !strings.Contains(st, "aborted by bob at precheck") {
		t.Errorf("update-state: %s", st)
	}
	// The peer's freeze.
	fr := &fakeReplica{freeze: "started by carol, at soak"}
	w.s.SetReplica(fr)
	if h := w.s.CommitHold(); !strings.Contains(h, "carol") {
		t.Errorf("the peer's freeze doesn't hold commits here: %q", h)
	}
	fr.freeze = ""
	if h := w.s.CommitHold(); h != "" {
		t.Errorf("held with no freeze anywhere: %s", h)
	}

	// Across this box's own reboot at update-self.
	kept := update.State{Running: true, Step: update.StepUpdateSelf, By: "alice", Frozen: true, Image: update.Image{Version: "2026.12.1"}}
	w.s.upd.Save(kept)
	s2 := New(Options{Dir: filepath.Join(dir, "state"), RunDir: filepath.Join(dir, "run"), Log: w.s.o.Log})
	s2.SetUpdater(&driver{version: "2026.12.1"})
	if st := s2.updateState(); !strings.Contains(st, "done: both boxes run 2026.12.1") || strings.Contains(st, "frozen") {
		t.Errorf("after the reboot: %s", st)
	}
}

// update-pair's state across the reboot that ends it is on the state dataset, which a new boot
// environment shares, and not in the config clone: a version that starts with a different config
// directory still finds it (A-1396). The control is the old arrangement, which cannot.
func TestUpdateStateSurvivesAChangeOfBootEnvironment(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state-dataset", "ha")
	oldBE := filepath.Join(root, "be-old", "config", "ha")
	newBE := filepath.Join(root, "be-new", "config", "ha")
	kept := update.State{Running: true, Step: update.StepUpdateSelf, By: "alice", Frozen: true, Image: update.Image{Version: "2026.12.1"}}

	// The old version, with a state dir, writes its state while it runs.
	a := New(Options{Dir: oldBE, StateDir: stateDir, RunDir: filepath.Join(root, "run")})
	if err := a.newUpdateRunner().Save(kept); err != nil {
		t.Fatal(err)
	}
	// The new version has its own config directory, and finishes the update from the shared file.
	b := New(Options{Dir: newBE, StateDir: stateDir, RunDir: filepath.Join(root, "run2"), Log: a.o.Log})
	b.upd = b.newUpdateRunner()
	b.SetUpdater(&driver{version: "2026.12.1"})
	if st := b.updateState(); !strings.Contains(st, "done: both boxes run 2026.12.1") {
		t.Errorf("with the state on the state dataset: %s", st)
	}
	// Control: with no state dir, the state is per version, and the new one never sees it.
	c := New(Options{Dir: oldBE, RunDir: filepath.Join(root, "run3")})
	if err := c.newUpdateRunner().Save(kept); err != nil {
		t.Fatal(err)
	}
	d := New(Options{Dir: newBE + "-2", RunDir: filepath.Join(root, "run4"), Log: a.o.Log})
	d.upd = d.newUpdateRunner()
	d.SetUpdater(&driver{version: "2026.12.1"})
	if st := d.updateState(); strings.Contains(st, "done") {
		t.Errorf("a per-version state was found by another version: %s", st)
	}
}

// A file an earlier version left in the config is read once, then superseded: it moves to the state
// dataset on the next save, and does not come back after a revert.
func TestUpdateStateMovesFromTheConfigClone(t *testing.T) {
	root := t.TempDir()
	cfg, state := filepath.Join(root, "config", "ha"), filepath.Join(root, "state", "ha")
	old := New(Options{Dir: cfg, RunDir: filepath.Join(root, "r")})
	kept := update.State{Running: true, Step: update.StepUpdateSelf, By: "alice", Image: update.Image{Version: "2026.12.1"}}
	if err := old.newUpdateRunner().Save(kept); err != nil {
		t.Fatal(err)
	}
	s := New(Options{Dir: cfg, StateDir: state, RunDir: filepath.Join(root, "r2"), Log: old.o.Log})
	s.upd = s.newUpdateRunner()
	s.SetUpdater(&driver{version: "2026.12.1"}) // read from the old place, and finished
	if st := s.updateState(); !strings.Contains(st, "done") {
		t.Fatalf("the old file was not read: %s", st)
	}
	if err := s.upd.Save(update.State{Result: "done"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(state, "update.json")); err != nil {
		t.Errorf("not on the state dataset: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cfg, "update.json")); err == nil {
		t.Error("the old file is still in the config, to come back after a revert")
	}
}

// update-pair's action names no row of the singleton, as the CLI runs it: its soak is the committed
// soak-time, not the default (A-1710). OS test 47 set 20 s and the soak ran on for minutes.
func TestUpdatePairSoaksForTheCommittedSoakTime(t *testing.T) {
	w := newWorld(t, t.TempDir())
	if got := w.s.soakTime(nil); got != 900*time.Second {
		t.Fatalf("control: with nothing committed, the default: %s", got)
	}
	w.commit(t, hatest.Pair().Set("/system/ha", hatest.M{"soak-time": 20}).Effective(t))
	if got := w.s.soakTime(nil); got != 20*time.Second {
		t.Errorf("the committed soak-time with no row: %s", got)
	}
}

// A second update-pair, refused as already running, must not change the acknowledgements the
// running one was started with, whether it carries none or others. The control is that the first one
// has the acknowledgements it was started with, and that a start after the run ends takes new ones.
func TestARefusedUpdatePairLeavesTheRunningOnesAcknowledgements(t *testing.T) {
	w := newWorld(t, t.TempDir())
	w.commit(t, hatest.Pair().Effective(t))
	ctx := context.Background()
	w.takeOver(ctx)
	d := &driver{release: make(chan struct{}), version: "2026.11.1"}
	w.s.SetUpdater(d)
	if _, err := w.s.Action(ctx, schemaha.Path, "update-pair", nil, "", map[string]any{"by": "alice", "ack": "no-watchdog"}); err != nil {
		t.Fatal(err)
	}
	if got := d.got(); len(got) != 1 || got[0] != "no-watchdog" {
		t.Fatalf("control: the running update has %v", got)
	}
	for _, ack := range []any{nil, "degraded,encrypted"} {
		args := map[string]any{"by": "bob"}
		if ack != nil {
			args["ack"] = ack
		}
		if _, err := w.s.Action(ctx, schemaha.Path, "update-pair", nil, "", args); err == nil || !strings.Contains(err.Error(), "already running") {
			t.Fatalf("the second update-pair: %v", err)
		}
		if got := d.got(); len(got) != 1 || got[0] != "no-watchdog" {
			t.Errorf("a refused update-pair with ack=%v changed the running one's to %v", ack, got)
		}
	}
	// The run ends (aborted at its first step, so no soak is waited out), and a new one takes new ones.
	if _, err := w.s.Action(ctx, schemaha.Path, "abort-update", nil, "", map[string]any{"by": "bob"}); err != nil {
		t.Fatal(err)
	}
	close(d.release)
	w.s.upd.Wait()
	d2 := &driver{release: make(chan struct{}), version: "2026.11.1"}
	w.s.SetUpdater(d2)
	if _, err := w.s.Action(ctx, schemaha.Path, "update-pair", nil, "", map[string]any{"by": "carol", "ack": "degraded"}); err != nil {
		t.Fatal(err)
	}
	if got := d2.got(); len(got) != 1 || got[0] != "degraded" {
		t.Errorf("a new run has %v", got)
	}
	w.s.upd.Abort("carol")
	close(d2.release)
	w.s.upd.Wait()
}

// A pair on two releases raises ha-mixed-versions from the peer's heartbeat. The controls are
// the same release, no heartbeat, and the role alarm, which is a different alarm.
func TestAPairOnTwoReleasesRaisesAnAlarm(t *testing.T) {
	w := newWorld(t, t.TempDir())
	e := hatest.Pair().Effective(t)
	w.commit(t, e)
	desired, err := w.s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	r := &fakeReplica{}
	w.s.SetReplica(r)
	w.s.SetUpdater(&driver{version: "2026.11.1"})
	detail := func() (string, bool) {
		for _, a := range w.s.Alerts(context.Background(), desired) {
			if a.Kind == "ha-mixed-versions" {
				return a.Detail, true
			}
		}
		return "", false
	}
	if _, ok := detail(); ok {
		t.Error("no heartbeat, and the alarm is raised")
	}
	r.peerRelease = "2026.11.1"
	if _, ok := detail(); ok {
		t.Error("the same release, and the alarm is raised")
	}
	r.peerRelease = "2026.12.1"
	d, ok := detail()
	if !ok || !strings.Contains(d, "2026.12.1") || !strings.Contains(d, "2026.11.1") || !strings.Contains(d, "Revert") {
		t.Errorf("two releases: %q %v", d, ok)
	}
}

package update

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type fake struct {
	mu        sync.Mutex
	calls     []string
	readyAt   int // PeerReady says yes from this call on; 0 never
	readyN    int
	unhealthy int // PeerHealthy says no on this call; 0 never
	// healthyFrom: PeerHealthy says no before this call, as the takeover settles; 0 from the first
	healthyFrom int
	healthN     int
	fail        string
	on          func(step string) // called as each step starts
	version     string
	frozen      []bool
	r           *Runner
}

func (f *fake) call(step string) error {
	f.mu.Lock()
	f.calls = append(f.calls, step)
	on := f.on
	f.mu.Unlock()
	if f.r != nil {
		_, fr := f.r.Frozen()
		f.frozen = append(f.frozen, fr)
	}
	if on != nil {
		on(step)
	}
	if f.fail == step {
		return errors.New(step + " broke")
	}
	return nil
}

func (f *fake) Precheck(context.Context) error { return f.call(StepPrecheck) }
func (f *fake) Fetch(context.Context) (Image, error) {
	return Image{Version: "2026.12.1", Digest: "sha256:00"}, f.call(StepFetch)
}
func (f *fake) Send(_ context.Context, img Image) error {
	if img.Version != "2026.12.1" {
		return errors.New("sent the wrong image")
	}
	return f.call(StepSend)
}
func (f *fake) UpdatePeer(context.Context, Image) error { return f.call(StepUpdatePeer) }
func (f *fake) PeerReady(context.Context, Image) (bool, error) {
	f.readyN++
	if err := f.call(StepPeerReady); err != nil {
		return false, err
	}
	return f.readyAt > 0 && f.readyN >= f.readyAt, nil
}
func (f *fake) Failover(context.Context) error { return f.call(StepFailover) }
func (f *fake) PeerHealthy(context.Context) (bool, error) {
	f.healthN++
	if err := f.call(StepSoak); err != nil {
		return false, err
	}
	if f.healthN < f.healthyFrom {
		return false, nil
	}
	return f.unhealthy == 0 || f.healthN < f.unhealthy, nil
}
func (f *fake) FailBack(context.Context) error          { return f.call(StepFailBack) }
func (f *fake) RevertPeer(context.Context) error        { return f.call(StepRevertPeer) }
func (f *fake) UpdateSelf(context.Context, Image) error { return f.call(StepUpdateSelf) }
func (f *fake) Version() string                         { return f.version }

// distinct is the calls with repeated polls folded.
func (f *fake) distinct() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Compact(slices.Clone(f.calls))
}

func newRunner(f *fake) (*Runner, *[]State) {
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	var saved []State
	r := &Runner{D: f, Now: func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
		Sleep: func(_ context.Context, d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() },
		Save:  func(s State) error { saved = append(saved, s); return nil }, Poll: 10 * time.Second, ReadyWithin: 10 * time.Minute}
	f.r = r
	return r, &saved
}

// An update that goes well runs every step in order, standby first and this box last, with commits
// frozen from the start to this box's own reboot; after it, Restore says done on the new release
// and lifts the freeze, or says the pair is on mixed versions when this box's update reverted.
func TestUpdateInOrder(t *testing.T) {
	f := &fake{readyAt: 3, version: "2026.11.1"}
	r, saved := newRunner(f)
	if err := r.Start(context.Background(), "admin", 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	r.Wait()
	if got := f.distinct(); !slices.Equal(got, Order) {
		t.Fatalf("steps:\n got %v\nwant %v", got, Order)
	}
	if f.healthN < 90 {
		t.Errorf("the soak asked %d times in 15 minutes at 10 s", f.healthN)
	}
	for i, fr := range f.frozen {
		if !fr {
			t.Fatalf("commits weren't frozen at call %d (%s)", i, f.calls[i])
		}
	}
	st := r.Status()
	if !st.Running || !st.Frozen || st.Step != StepUpdateSelf || st.By != "admin" || st.Image.Version != "2026.12.1" {
		t.Fatalf("before the reboot: %+v", st)
	}
	kept := (*saved)[len(*saved)-1]
	// The box comes back on the new release.
	f.version = "2026.12.1"
	r2 := &Runner{D: f}
	r2.Restore(kept)
	if st := r2.Status(); st.Running || st.Frozen || !strings.HasPrefix(st.Result, "done") {
		t.Errorf("after the reboot: %+v", st)
	}
	// Or its boot environment reverted.
	f.version = "2026.11.1"
	r3 := &Runner{D: f}
	r3.Restore(kept)
	if st := r3.Status(); st.Frozen || !strings.Contains(st.Result, "mixed versions") {
		t.Errorf("after a revert: %+v", st)
	}
	if err := (&Runner{}).Start(context.Background(), "admin", 0); err == nil {
		t.Error("update-pair started with no update mechanism")
	}
}

// abort-update at each step lifts the freeze at once, lets that step finish, and runs nothing after
// it: never a failover once aborted before it, never this box's own update.
func TestAbortAtEachStep(t *testing.T) {
	for i, at := range Order {
		f := &fake{readyAt: 1, version: "2026.11.1"}
		r, _ := newRunner(f)
		f.on = func(step string) {
			if step == at {
				if err := r.Abort("other-admin"); err != nil {
					t.Errorf("%s: %v", at, err)
				}
				if _, fr := r.Frozen(); fr {
					t.Errorf("%s: still frozen after abort", at)
				}
			}
		}
		if err := r.Start(context.Background(), "admin", time.Minute); err != nil {
			t.Fatal(err)
		}
		r.Wait()
		got := f.distinct()
		if !slices.Equal(got, Order[:i+1]) {
			t.Errorf("aborted at %s, ran %v", at, got)
		}
		st := r.Status()
		// An abort during update-self lets this box's install finish: it reboots into it, and Restore ends the record.
		if st.Running && at != StepUpdateSelf || st.Frozen || !strings.Contains(st.Result, "aborted by other-admin at "+at) {
			t.Errorf("aborted at %s: %+v", at, st)
		}
		// After the failover its hold stays, and the answer says what to do; before it there is no hold to tell of
		// (UPD-PAIR-ABORT-1).
		held := strings.Contains(st.Result, "clear-failover")
		if held != (at == StepFailover || at == StepSoak) {
			t.Errorf("aborted at %s: the clear-failover note is %v: %q", at, held, st.Result)
		}
	}
}

// A soak that fails fails back and rolls the peer back, and this box isn't updated. A peer that
// doesn't come back in time stops the update before the failover. A step that fails stops it.
// Each lifts the freeze.
func TestFailures(t *testing.T) {
	f := &fake{readyAt: 1, unhealthy: 4, version: "2026.11.1"}
	r, _ := newRunner(f)
	r.Start(context.Background(), "admin", 15*time.Minute)
	r.Wait()
	want := []string{StepPrecheck, StepFetch, StepSend, StepUpdatePeer, StepPeerReady, StepFailover, StepSoak, StepFailBack, StepRevertPeer}
	if got := f.distinct(); !slices.Equal(got, want) {
		t.Errorf("a failed soak:\n got %v\nwant %v", got, want)
	}
	if st := r.Status(); st.Running || st.Frozen || !strings.Contains(st.Result, "failed at soak") || !strings.Contains(st.Result, "rolled back") {
		t.Errorf("a failed soak: %+v", st)
	}

	f = &fake{readyAt: 0}
	r, _ = newRunner(f)
	r.Start(context.Background(), "admin", time.Minute)
	r.Wait()
	if got := f.distinct(); slices.Contains(got, StepFailover) {
		t.Errorf("failed over to a peer that never came back: %v", got)
	}
	if st := r.Status(); st.Frozen || !strings.Contains(st.Result, "failed at peer-ready") {
		t.Errorf("a peer that didn't come back: %+v", st)
	}

	f = &fake{readyAt: 1, fail: StepSend}
	r, _ = newRunner(f)
	r.Start(context.Background(), "admin", time.Minute)
	r.Wait()
	if got := f.distinct(); slices.Contains(got, StepUpdatePeer) {
		t.Errorf("the peer was updated after the image didn't reach it: %v", got)
	}
	if st := r.Status(); st.Frozen || !strings.Contains(st.Result, "failed at send") {
		t.Errorf("a failed send: %+v", st)
	}
}

// One at a time.
func TestOneAtATime(t *testing.T) {
	block := make(chan struct{})
	f := &fake{readyAt: 1}
	r, _ := newRunner(f)
	f.on = func(step string) {
		if step == StepPrecheck {
			<-block
		}
	}
	r.Start(context.Background(), "admin", 0)
	if err := r.Start(context.Background(), "other", 0); !errors.Is(err, ErrRunning) {
		t.Errorf("a second update-pair: %v", err)
	}
	close(block)
	r.Abort("admin")
	r.Wait()
}

// The peer becomes the active a moment after the failover: the soak waits for the takeover before it
// holds the peer to being healthy (A-1709). It failed every soak on the lab's pair, reading the
// peer's role at once. The control: a peer that never becomes healthy still fails the soak.
func TestTheSoakWaitsForTheTakeover(t *testing.T) {
	f := &fake{readyAt: 1, healthyFrom: 3, version: "2026.11.1"}
	r, _ := newRunner(f)
	r.Start(context.Background(), "admin", time.Minute)
	r.Wait()
	if got := f.distinct(); !slices.Contains(got, StepUpdateSelf) || slices.Contains(got, StepFailBack) {
		t.Errorf("a takeover that settles in two polls: %v, %+v", got, r.Status())
	}
	f = &fake{readyAt: 1, healthyFrom: 1 << 30, version: "2026.11.1"}
	r, _ = newRunner(f)
	r.Start(context.Background(), "admin", time.Minute)
	r.Wait()
	if st := r.Status(); !strings.Contains(st.Result, "failed at soak") || !slices.Contains(f.distinct(), StepFailBack) {
		t.Errorf("control: a peer that never takes over: %+v", st)
	}
}

// rolling is a driver whose peer is back on the old release only from the n-th look; outcome is what
// this box's own update came to.
type rolling struct {
	*fake
	backAt  int
	looks   int
	outcome string
}

func (d *rolling) PeerRolledBack(context.Context, string) (bool, error) {
	d.looks++
	return d.backAt > 0 && d.looks >= d.backAt, nil
}
func (d *rolling) UpdateOutcome(context.Context, string) string { return d.outcome }

// "the peer rolled back" is written when the peer's heartbeat shows the old release, not when
// its way back was started. The control is a peer that comes back, which says it.
func TestThePeerRolledBackOnlyWhenItsHeartbeatSaysSo(t *testing.T) {
	for _, c := range []struct {
		backAt  int
		rolled  bool
		wantErr string
	}{{3, true, ""}, {0, false, "not on 2026.11.1"}} {
		f := &fake{readyAt: 1, unhealthy: 4, version: "2026.11.1"}
		d := &rolling{fake: f, backAt: c.backAt}
		r, _ := newRunner(f)
		r.D = d
		r.Start(context.Background(), "admin", 15*time.Minute)
		r.Wait()
		st := r.Status()
		if got := strings.Contains(st.Result, "the peer rolled back"); got != c.rolled {
			t.Errorf("backAt %d: %+v", c.backAt, st)
		}
		if c.wantErr != "" && (!strings.Contains(st.Result, c.wantErr) || !strings.Contains(st.Result, "mixed versions")) {
			t.Errorf("a peer that never came back: %+v", st)
		}
		if st.Running || st.Frozen || st.Waiting != "" {
			t.Errorf("backAt %d: the freeze or the wait is left: %+v", c.backAt, st)
		}
		if c.rolled && d.looks != 3 {
			t.Errorf("looked %d times, wanted until the third", d.looks)
		}
	}
}

// A start on the trial's boot is not "done". It is done when the trial commits; a box that
// goes back says so, and the saved state is corrected.
func TestDoneIsWrittenWhenTheTrialCommits(t *testing.T) {
	f := &fake{readyAt: 1, version: "2026.12.1"}
	kept := State{Running: true, Step: StepUpdateSelf, Image: Image{Version: "2026.12.1"}, Frozen: true}
	d := &rolling{fake: f, outcome: OutcomeTrial}
	var saved []State
	r := &Runner{D: d, Save: func(s State) error { saved = append(saved, s); return nil }}
	r.Restore(kept)
	st := r.Status()
	if strings.HasPrefix(st.Result, "done") || !st.AwaitCommit || st.Frozen || st.Waiting == "" {
		t.Fatalf("on the trial's boot: %+v", st)
	}
	d.outcome = OutcomeCommitted
	if st := r.Status(); !strings.HasPrefix(st.Result, "done") || st.AwaitCommit || st.Waiting != "" {
		t.Errorf("committed: %+v", st)
	}
	if last := saved[len(saved)-1]; !strings.HasPrefix(last.Result, "done") || last.AwaitCommit {
		t.Errorf("the correction was not kept: %+v", last)
	}
	// The trial failed: the next start restores the kept waiting state and corrects it.
	r2 := &Runner{D: &rolling{fake: &fake{version: "2026.11.1"}, outcome: OutcomeReverted}}
	r2.Restore(State{Step: StepUpdateSelf, Image: Image{Version: "2026.12.1"}, Result: "waiting", AwaitCommit: true, Waiting: "x"})
	if st := r2.Status(); !strings.Contains(st.Result, "mixed versions") || st.AwaitCommit {
		t.Errorf("went back: %+v", st)
	}
}

// noting is a fake that has a note for peer-ready, as the pair's driver does when the peer's tree could
// not be compared (A-4091).
type noting struct {
	*fake
	note string
}

func (n noting) StepNote(step string) string {
	if step == StepPeerReady {
		return n.note
	}
	return ""
}

// A step's note is in its record, only for the step it is for, and a driver with none leaves the
// record bare: the control is the plain fake's run.
func TestAStepRecordCarriesTheDriversNote(t *testing.T) {
	f := &fake{readyAt: 1, version: "2026.11.1"}
	r, _ := newRunner(f)
	r.D = noting{f, "the peer's tree has not changed since the precheck"}
	if err := r.Start(context.Background(), "admin", time.Minute); err != nil {
		t.Fatal(err)
	}
	r.Wait()
	for _, rec := range r.Status().Steps {
		want := ""
		if rec.Step == StepPeerReady {
			want = "the peer's tree has not changed since the precheck"
		}
		if rec.Note != want {
			t.Errorf("step %s note %q, want %q", rec.Step, rec.Note, want)
		}
	}
	g := &fake{readyAt: 1, version: "2026.11.1"}
	r2, _ := newRunner(g)
	if err := r2.Start(context.Background(), "admin", time.Minute); err != nil {
		t.Fatal(err)
	}
	r2.Wait()
	for _, rec := range r2.Status().Steps {
		if rec.Note != "" {
			t.Errorf("a driver with no notes left %q on %s", rec.Note, rec.Step)
		}
	}
}

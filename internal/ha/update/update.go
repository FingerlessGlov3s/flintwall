// Package update is update-pair (A-396): both boxes of a pair updated, standby first, with one image
// fetched and verified on the box running it and sent to the peer, commits frozen on both boxes
// throughout, a failover onto the updated box, soak-time watching it as the active, and only then
// this box. abort-update lifts the freeze and stops before the next step. A soak that fails fails
// back and rolls the peer back to the release it had.
//
// It runs on the active box: the standby is updated first, so the box running the procedure is the
// one still forwarding while its peer reboots, and it's this box's own update that ends it (A-654).
// Everything it does to an image, the peer or this box goes through Driver, which M10's update
// mechanism carries out; the procedure itself is pure, on a clock and a sleep it's given.
package update

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// The steps, in order.
const (
	StepPrecheck   = "precheck"
	StepFetch      = "fetch"
	StepSend       = "send"
	StepUpdatePeer = "update-peer"
	StepPeerReady  = "peer-ready"
	StepFailover   = "failover"
	StepSoak       = "soak"
	StepUpdateSelf = "update-self"
	// After a soak that failed.
	StepFailBack   = "fail-back"
	StepRevertPeer = "revert-peer"
)

// Order is the steps of an update that goes well.
var Order = []string{StepPrecheck, StepFetch, StepSend, StepUpdatePeer, StepPeerReady, StepFailover, StepSoak, StepUpdateSelf}

// Image is a release, fetched and verified.
type Image struct {
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

// Driver carries out each step. Each returns when its step is done or has failed; the waits are
// the procedure's, which polls PeerReady and PeerHealthy.
type Driver interface {
	// Precheck: both boxes healthy, replication-lag 0, no commit waiting for a confirm, clock skew
	// within its limit, and the peer the standby.
	Precheck(ctx context.Context) error
	// Fetch fetches the newest release and verifies it here.
	Fetch(ctx context.Context) (Image, error)
	// Send sends it to the peer over the pair's channel, where it's verified again.
	Send(ctx context.Context, img Image) error
	// UpdatePeer has the peer install it in a boot environment and reboot.
	UpdatePeer(ctx context.Context, img Image) error
	// PeerReady says the peer is back, runs img, is the standby without having preempted, and has
	// its conntrack state and config in sync.
	PeerReady(ctx context.Context, img Image) (bool, error)
	// Failover gives up this box's role, so the updated peer becomes active.
	Failover(ctx context.Context) error
	// PeerHealthy says the peer is active and healthy, through the soak.
	PeerHealthy(ctx context.Context) (bool, error)
	// FailBack takes the active role back after a soak that failed.
	FailBack(ctx context.Context) error
	// RevertPeer rolls the peer back to the release it had.
	RevertPeer(ctx context.Context) error
	// UpdateSelf installs img here and reboots. It doesn't return on success but for the reboot.
	UpdateSelf(ctx context.Context, img Image) error
	// Version is the release this box runs.
	Version() string
}

// Record is one step as it ran.
type Record struct {
	Step  string    `json:"step"`
	At    time.Time `json:"at"`
	Took  string    `json:"took"`
	Error string    `json:"error,omitempty"`
	// Note says how the step went on when it did so on a footing the operator should know of: peer-ready
	// when the pair's trees could not be compared (A-4091).
	Note string `json:"note,omitempty"`
}

// StepNoter is a Driver that has a note for a step that went on.
type StepNoter interface {
	StepNote(step string) string
}

// State is update-state, and what's kept across this box's own reboot.
type State struct {
	Running bool      `json:"running"`
	Step    string    `json:"step,omitempty"`
	By      string    `json:"by,omitempty"`
	Started time.Time `json:"started,omitzero"`
	Image   Image     `json:"image"`
	// Frozen is the commit freeze: on from the start until the update ends or is aborted.
	Frozen bool     `json:"frozen"`
	Result string   `json:"result,omitempty"`
	Steps  []Record `json:"steps,omitempty"`
	// Waiting says what the state is waiting for, when it is not yet the end: the peer's way back, or this
	// box's trial to commit.
	Waiting string `json:"waiting,omitempty"`
	// AwaitCommit is a result kept as "done" only once this box's trial has committed: a start on the
	// trial's boot is not the end. Status finishes it from the update's own state.
	AwaitCommit bool `json:"await-commit,omitempty"`
}

// Runner runs one update at a time.
type Runner struct {
	D Driver
	// Save keeps the state across this box's reboot. Nil keeps nothing.
	Save func(State) error
	Now  func() time.Time
	// Sleep waits between polls, or until ctx ends. Tests make it move a fake clock.
	Sleep func(ctx context.Context, d time.Duration)
	// Poll is how often PeerReady and PeerHealthy are asked, and ReadyWithin how long the peer has
	// to come back.
	Poll        time.Duration
	ReadyWithin time.Duration

	mu     sync.Mutex
	st     State
	cancel context.CancelFunc
	abort  bool
	done   chan struct{}
}

// SelfWatcher is a Driver that can watch, after UpdateSelf, for the reboot not happening: it returns
// nil when the box is going down or the time it watches is up, and an error saying why when the
// install ended instead.
type SelfWatcher interface {
	WatchSelfReboot(ctx context.Context) error
}

// RollbackWatcher is a Driver that can say the peer is back on a release with its update idle, which
// is when "rolled back" is true: its way back has more steps than the one that started it.
type RollbackWatcher interface {
	PeerRolledBack(ctx context.Context, version string) (bool, error)
}

// Outcomes of this box's own update, as a Driver that is an OutcomeReader tells them.
const (
	OutcomeCommitted = "committed"
	OutcomeTrial     = "trial"
	OutcomeReverted  = "reverted"
	OutcomeUnknown   = "unknown"
)

// OutcomeReader is a Driver that can say what became of this box's own update to a version: its trial
// committed, is still on, or the box went back.
type OutcomeReader interface {
	UpdateOutcome(ctx context.Context, version string) string
}

// ErrRunning is a second update-pair while one runs.
var ErrRunning = errors.New("update-pair is already running")

func (r *Runner) defaults() {
	if r.Now == nil {
		r.Now = time.Now
	}
	if r.Sleep == nil {
		r.Sleep = func(ctx context.Context, d time.Duration) {
			select {
			case <-ctx.Done():
			case <-time.After(d):
			}
		}
	}
	if r.Poll == 0 {
		r.Poll = 5 * time.Second
	}
	if r.ReadyWithin == 0 {
		r.ReadyWithin = 30 * time.Minute
	}
}

// Restore takes the state kept before a reboot. An update that was at update-self ends here: this
// box came back on the new release, or its boot environment reverted and the pair is on mixed
// versions. One that was anywhere else was cut short by the reboot, and says so. Either way the
// freeze is lifted: nothing is left to protect.
func (r *Runner) Restore(st State) {
	r.defaults()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.st = st
	if !st.Running {
		return
	}
	r.st.Running, r.st.Frozen = false, false
	switch {
	case st.Step == StepUpdateSelf && r.D != nil && r.D.Version() == st.Image.Version:
		r.st.Result = "done: both boxes run " + st.Image.Version
		if o, ok := r.D.(OutcomeReader); ok && o.UpdateOutcome(context.Background(), st.Image.Version) != OutcomeCommitted {
			// The core starts during the trial: it is not over until the trial commits.
			r.st.Result = "this box runs " + st.Image.Version + " on trial: the pair is done when its trial commits, and not if it goes back"
			r.st.Waiting, r.st.AwaitCommit = "this box's trial to commit", true
		}
	case st.Step == StepUpdateSelf:
		r.st.Result = "this box's update to " + st.Image.Version + " didn't hold: its boot environment reverted, so the pair is on mixed versions and the peer runs the new release as the active: to go back instead, revert the peer (the box on the new release)"
	default:
		r.st.Result = "cut short at " + st.Step + " by this box restarting: check both boxes' versions before running update-pair again"
	}
	r.saveLocked()
}

// resolveAwaited finishes a result that waited for this box's trial: committed is "done", a box that
// went back says the pair is on mixed versions, and a trial still on goes on waiting.
func (r *Runner) resolveAwaited() {
	r.mu.Lock()
	if !r.st.AwaitCommit || r.D == nil {
		r.mu.Unlock()
		return
	}
	o, ok := r.D.(OutcomeReader)
	ver := r.st.Image.Version
	r.mu.Unlock()
	if !ok {
		return
	}
	got := o.UpdateOutcome(context.Background(), ver)
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.st.AwaitCommit {
		return
	}
	switch got {
	case OutcomeCommitted:
		r.st.Result = "done: both boxes run " + ver
	case OutcomeReverted:
		r.st.Result = "this box's update to " + ver + " didn't hold: its trial failed and it went back, so the pair is on mixed versions and the peer runs the new release. Revert the peer, or install on this box again with ack=pair"
	default:
		return
	}
	r.st.Waiting, r.st.AwaitCommit = "", false
	r.saveLocked()
}

// Status is update-state.
func (r *Runner) Status() State {
	r.resolveAwaited()
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.st
	st.Steps = append([]Record(nil), r.st.Steps...)
	return st
}

// IsRunning says an update-pair is running, without finishing a result that waits for a trial.
func (r *Runner) IsRunning() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.st.Running
}

// Frozen says commits are frozen here, and who started the update that froze them.
func (r *Runner) Frozen() (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.st.By, r.st.Frozen
}

// Start begins update-pair in the background. soak is soak-time.
func (r *Runner) Start(ctx context.Context, by string, soak time.Duration) error {
	return r.StartWith(ctx, by, soak, nil)
}

// StartWith is Start that also calls begin, once the start is accepted and before the first step, so
// what a run needs from its caller (the acknowledgements) is given only to the run that starts. A
// second update-pair, refused as already running, calls nothing and so changes nothing of the one
// that runs.
func (r *Runner) StartWith(ctx context.Context, by string, soak time.Duration, begin func()) error {
	r.defaults()
	r.mu.Lock()
	if r.st.Running {
		r.mu.Unlock()
		return ErrRunning
	}
	if r.D == nil {
		r.mu.Unlock()
		return errors.New("update-pair needs the update mechanism (M10), which isn't on this build")
	}
	if begin != nil {
		begin()
	}
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	r.st = State{Running: true, By: by, Started: r.Now(), Frozen: true}
	r.cancel, r.abort, r.done = cancel, false, make(chan struct{})
	r.saveLocked()
	done := r.done
	r.mu.Unlock()
	go func() {
		defer close(done)
		defer cancel()
		r.run(ctx, soak)
	}()
	return nil
}

// Wait waits for the running update to end, for tests and for the action's caller.
func (r *Runner) Wait() {
	r.mu.Lock()
	d := r.done
	r.mu.Unlock()
	if d != nil {
		<-d
	}
}

// Abort lifts the freeze at once and stops the update before its next step, or out of a wait. The
// step running finishes: a box half way through installing is worse than one that's done.
func (r *Runner) Abort(by string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.st.Running {
		return errors.New("no update-pair is running")
	}
	r.abort = true
	r.st.Frozen = false
	r.st.Result = "aborted by " + by + " at " + r.st.Step
	if r.st.Step == StepFailover || r.st.Step == StepSoak {
		// The failover's hold stays after an abort: nothing lifts it, so the box that ran update-pair is held out of
		// the active role while the updated peer is the active (UPD-PAIR-ABORT-1).
		r.st.Result += ": the failover's hold on this box stays, so the peer, already on the new release, stays the active. clear-failover on this box takes the role back; to go back to the old release, roll the peer back first"
	}
	r.saveLocked()
	return nil
}

func (r *Runner) aborted() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.abort
}

func (r *Runner) saveLocked() {
	if r.Save != nil {
		r.Save(r.st)
	}
}

// step runs one step and records it. False stops the update: it failed, or was aborted before it.
func (r *Runner) step(ctx context.Context, name string, f func() error) bool {
	d := r.D
	if r.aborted() {
		return false
	}
	r.mu.Lock()
	r.st.Step = name
	r.saveLocked()
	r.mu.Unlock()
	t0 := r.Now()
	err := f()
	rec := Record{Step: name, At: t0, Took: r.Now().Sub(t0).String()}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		rec.Error = err.Error()
	} else if n, ok := d.(StepNoter); ok {
		rec.Note = n.StepNote(name)
	}
	r.st.Steps = append(r.st.Steps, rec)
	if err != nil && !r.abort {
		r.st.Result = fmt.Sprintf("failed at %s: %v", name, err)
	}
	r.saveLocked()
	return err == nil
}

// wait polls f until it says yes, the time is up, or the update is aborted.
func (r *Runner) wait(ctx context.Context, within time.Duration, f func() (bool, error)) error {
	end := r.Now().Add(within)
	for {
		ok, err := f()
		switch {
		case err != nil:
			return err
		case ok:
			return nil
		case r.aborted():
			return errors.New("aborted")
		case !r.Now().Before(end):
			return fmt.Errorf("not after %s", within)
		}
		r.Sleep(ctx, r.Poll)
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

func (r *Runner) run(ctx context.Context, soak time.Duration) {
	d := r.D
	var img Image
	ok := r.step(ctx, StepPrecheck, func() error { return d.Precheck(ctx) }) &&
		r.step(ctx, StepFetch, func() error {
			var err error
			img, err = d.Fetch(ctx)
			if err == nil {
				r.mu.Lock()
				r.st.Image = img
				r.mu.Unlock()
			}
			return err
		}) &&
		r.step(ctx, StepSend, func() error { return d.Send(ctx, img) }) &&
		r.step(ctx, StepUpdatePeer, func() error { return d.UpdatePeer(ctx, img) }) &&
		r.step(ctx, StepPeerReady, func() error {
			return r.wait(ctx, r.ReadyWithin, func() (bool, error) { return d.PeerReady(ctx, img) })
		}) &&
		r.step(ctx, StepFailover, func() error { return d.Failover(ctx) })
	if ok {
		soakOK := true
		ok = r.step(ctx, StepSoak, func() error {
			// The takeover first: the peer's heartbeat says active a moment after the failover
			// returns, and reading it at once failed every soak on the lab's pair (A-1709). Up to
			// ReadyWithin for it to be the healthy active, then healthy for the whole soak: the
			// first unhealthy answer ends it.
			if err := r.wait(ctx, r.ReadyWithin, func() (bool, error) { return d.PeerHealthy(ctx) }); err != nil {
				soakOK = false
				return fmt.Errorf("the updated box isn't the healthy active after the failover: %w", err)
			}
			end := r.Now().Add(soak)
			for r.Now().Before(end) {
				h, err := d.PeerHealthy(ctx)
				if err != nil || !h {
					soakOK = false
					if err == nil {
						err = errors.New("the updated box isn't healthy as the active")
					}
					return err
				}
				if r.aborted() {
					return errors.New("aborted")
				}
				r.Sleep(ctx, r.Poll)
				if ctx.Err() != nil {
					return ctx.Err()
				}
			}
			return nil
		})
		if !soakOK && !r.aborted() {
			// Fail back first, so this box forwards again, then roll the peer back.
			back := r.step(ctx, StepFailBack, func() error { return d.FailBack(ctx) }) &&
				r.step(ctx, StepRevertPeer, func() error {
					if err := d.RevertPeer(ctx); err != nil {
						return err
					}
					// The peer has only been asked: its backup, arm, reboot and trial follow. It rolled back when its
					// heartbeat shows the old release with an idle update.
					w, ok := d.(RollbackWatcher)
					if !ok {
						return nil
					}
					r.mu.Lock()
					r.st.Waiting = "the peer to come back on " + d.Version()
					r.saveLocked()
					r.mu.Unlock()
					err := r.wait(ctx, r.ReadyWithin, func() (bool, error) { return w.PeerRolledBack(ctx, d.Version()) })
					r.mu.Lock()
					r.st.Waiting = ""
					r.mu.Unlock()
					if err != nil {
						return fmt.Errorf("the peer was asked to go back and is not on %s with its update idle: %w", d.Version(), err)
					}
					return nil
				})
			r.mu.Lock()
			if back {
				r.st.Result += ": failed back and the peer rolled back, so both boxes run " + d.Version() + " again"
			} else {
				r.st.Result += ": the fail back or the peer's roll back didn't finish, so the pair may be on mixed versions: revert the peer (the box that may still run the new release), or install it on this box with ack=pair"
			}
			r.mu.Unlock()
		}
	}
	if ok {
		// The last step: this box reboots into the new release, and Restore finishes the record.
		ok = r.step(ctx, StepUpdateSelf, func() error {
			if err := d.UpdateSelf(ctx, img); err != nil {
				return err
			}
			// The reboot is expected to end this process. A driver that can tell says when it could not
			// be started, so the run ends with that reason and the freeze lifts.
			if w, ok := d.(SelfWatcher); ok {
				return w.WatchSelfReboot(ctx)
			}
			return nil
		})
		if ok {
			return
		}
		r.mu.Lock()
		if !r.abort {
			r.st.Result += ": the pair is on mixed versions, and the failover's hold on this box stays, so the peer, already on the new release, stays the active. Fix what is said, then install on this box with ack=pair, or clear-failover to take the role back"
			r.saveLocked()
		}
		r.mu.Unlock()
	}
	r.mu.Lock()
	r.st.Running, r.st.Frozen = false, false
	r.saveLocked()
	r.mu.Unlock()
}

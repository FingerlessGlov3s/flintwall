package box

import (
	"context"
	"errors"
	"fmt"
	"time"

	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/efi"
	"flintwall.org/flintwall/internal/update/trial"
)

// Watchdog is the trial's hold on the timer ZFSBootMenu armed (A-62): open it, feed it only on
// progress, and hand it to the boot's normal feeder at commit.
type Watchdog interface {
	// Open loads the proved driver, or every one found, and opens each timer straight away, with
	// the trial's length. It says which.
	Open(seconds int) (string, error)
	Feed() error
	// Handover closes the timers with the magic character, which stops them, and starts the boot's
	// normal feeder.
	Handover() error
}

// Probe reads the box for the trial.
type Probe interface {
	Readings(ctx context.Context, b trial.Before) trial.Readings
	// Seal stops module loading, once the watchdog's driver is in, if the box seals (D-19).
	Seal() (string, error)
}

// Errors Trial returns when this boot isn't a trial.
var (
	ErrNotTrial        = errors.New("this boot isn't a trial")
	ErrNotThroughTrial = errors.New("this boot environment is on trial, and this boot didn't come through the trial's boot entry: it was chosen at the menu, so it isn't committed, and the boot feeds the watchdog as normal")
)

// Keep and revert requests, in RAM.
const (
	FlagKeep   = "keep"
	FlagRevert = "revert"
)

// IsTrial says whether this boot is a trial: the running boot environment is pending, its record
// has no result, and the firmware's BootCurrent is the trial's entry (M10's audit, item 17).
func (u *Updater) IsTrial() (*trial.Record, error) {
	running, err := u.P.Running()
	if err != nil {
		return nil, err
	}
	rec, err := u.store().Load()
	if errors.Is(err, trial.ErrNoRecord) {
		return nil, ErrNotTrial
	}
	if err != nil {
		return nil, err
	}
	if rec.Result != "" || rec.Dataset != running {
		return nil, ErrNotTrial
	}
	if st, _ := u.ZFS.Get(running, bootenv.PropTrial); st != bootenv.Pending {
		return nil, ErrNotTrial
	}
	cur, err := efi.ReadBootVar(u.P.Efivars, "BootCurrent")
	if err != nil || cur != rec.Entry {
		return rec, ErrNotThroughTrial
	}
	return rec, nil
}

// Trial is the health check: fw-update trial, from the fw-trial service. It returns when the trial
// is decided, having committed, or having marked it failed and asked for the reboot that reverts.
func (u *Updater) Trial(ctx context.Context, wd Watchdog, pr Probe, sleep func(time.Duration)) (trial.Decision, error) {
	rec, err := u.IsTrial()
	if err != nil {
		return trial.Decision{}, err
	}
	st := u.store()
	rec.Reached(trial.StageOSReached, "", u.Now())
	_ = st.Save(rec)
	s := rec.Settings
	desc, err := wd.Open(int(s.Watchdog / time.Second))
	if err != nil {
		desc = "no watchdog: " + err.Error()
	}
	rec.Reached(trial.StageWatchdog, desc, u.Now())
	if sealed, err := pr.Seal(); err != nil {
		rec.Reached(trial.StageSealed, "failed: "+err.Error(), u.Now())
	} else {
		rec.Reached(trial.StageSealed, sealed, u.Now())
	}
	rec.Reached(trial.StageChecking, "", u.Now())
	_ = st.Save(rec)

	start := u.Now()
	last := -1
	var passedAt time.Time
	coreDone, allDone, awaiting := false, false, false
	passRounds := 0
	for round := 0; ; round++ {
		res := trial.Evaluate(rec.Before, pr.Readings(ctx, rec.Before))
		corePass, allPass, countedPass := true, true, true
		for _, r := range res {
			if r.Status != trial.Pass {
				allPass = false
				if r.Kind != trial.KindFull {
					corePass = false
				}
				if trial.Counts(r, s.Strictness) {
					countedPass = false
				}
			}
			if r.Name == "forwarding" && r.Status == trial.Pass && rec.UpAt.IsZero() {
				rec.UpAt = u.Now().UTC()
			}
		}
		now := u.Now()
		// The manual-confirm clock runs from the checks that count under health-strictness: one that
		// doesn't count is shown and never holds it (A-2661).
		if countedPass && passedAt.IsZero() {
			passedAt = now
		}
		if !countedPass {
			passedAt = time.Time{}
		}
		in := trial.Input{Results: res, Elapsed: now.Sub(start), Keep: u.P.RunFlag(FlagKeep), Revert: u.P.RunFlag(FlagRevert)}
		if !passedAt.IsZero() {
			in.PassedFor = now.Sub(passedAt)
		}
		d := trial.Decide(s, in)
		// The counted checks must pass in settleRounds rounds in a row before the commit: a socket bound
		// a moment after the core's first apply (a container's port, an addon) is not in the first
		// reading of the listener check.
		if countedPass {
			passRounds++
		} else {
			passRounds = 0
		}
		if d.Action == trial.ActCommit && passRounds < settleRounds {
			d.Action = trial.ActWait
		}
		rec.Checks = res
		// Fed once per round, and a round ends only when every reading has returned: a check that
		// hangs, or a box too stuck to run this loop, lets the timer run out, which is a revert. A
		// check that answers "not yet" is the health timeout's to judge, which then fails the trial
		// cleanly, with the check named (A-608).
		_ = wd.Feed()
		last = max(last, d.Progress)
		changed := false
		if corePass && !coreDone {
			coreDone, changed = true, true
			rec.Reached(trial.StageChecksCore, "", now)
		}
		if allPass && !allDone {
			allDone, changed = true, true
			rec.Reached(trial.StageChecksFull, "", now)
		}
		switch d.Action {
		case trial.ActCommit:
			return d, u.commitTrial(rec, wd)
		case trial.ActFail:
			return d, u.failTrial(rec, d)
		case trial.ActAwaitKeep:
			if !awaiting {
				awaiting, changed = true, true
				rec.Reached(trial.StageAwaitingKeep, fmt.Sprintf("until %s", passedAt.Add(s.ConfirmTimeout).UTC().Format(time.RFC3339)), now)
			}
		}
		if changed || round%15 == 0 {
			_ = st.Save(rec)
		}
		if ctx.Err() != nil {
			return d, ctx.Err()
		}
		sleep(2 * time.Second)
	}
}

// settleRounds is how many rounds in a row every counted check passes before the trial commits: about ten
// seconds at the loop's two-second round.
const settleRounds = 5

func (u *Updater) commitTrial(rec *trial.Record, wd Watchdog) error {
	st := u.store()
	rec.Reached(trial.StageCommitting, "", u.Now())
	// The stage is on disk before the default moves: it is what tells the next boot's report a commit cut
	// short from a pending version chosen at the menu (A-2912). Without it nothing moves, the watchdog is
	// not handed over, and the timer reverts the box as for any trial that can't finish.
	if err := st.Save(rec); err != nil {
		return fmt.Errorf("the commit of %s didn't start: its record can't be written: %w", rec.BE, err)
	}
	p, _ := u.loadPrepared()
	var errs []error
	if err := u.bem().Commit(rec.BE); err != nil {
		return fmt.Errorf("committing %s: %w", rec.BE, err)
	}
	newMenu, menuSHA := "", ""
	if p != nil && p.BE == rec.BE {
		newMenu, menuSHA = p.ZBM, p.ZBMSHA256
		if menuSHA == "" {
			// A record written by an fw-update from before the hash was kept: the signed manifest
			// it was made from holds the same hash.
			menuSHA = p.Manifest["zbm-sha256"]
		}
		// The committed release's floor, from its signed manifest (A-810).
		errs = append(errs, u.P.RaiseFloor(p.Manifest["security-floor"]))
	}
	errs = append(errs, efi.EndTrial(u.FW), u.resetTrialMenus(newMenu, menuSHA))
	rec.Result, rec.Ended = trial.ResultCommitted, u.Now().UTC()
	errs = append(errs, st.Save(rec), st.Close(rec), u.savePrepared(nil), u.P.Clear("update-trial"))
	if gone, err := u.Retain(rec.Settings.Keep); err != nil {
		errs = append(errs, err)
	} else if len(gone) > 0 {
		u.logf("removed %v, beyond keep-versions", gone)
	}
	errs = append(errs, wd.Handover())
	u.logf("committed %s: it's the default from now on", rec.ToVersion)
	all := errors.Join(errs...)
	if all != nil {
		// What went wrong after the default moved is an alarm, not only a line in a log.
		_ = u.P.Raise(Alarm{Kind: "update-trial", Severity: "warning", Time: u.Now().UTC(),
			Detail: fmt.Sprintf("%s was committed, but not everything that follows was done: %v", rec.ToVersion, all)})
	}
	return all
}

func (u *Updater) failTrial(rec *trial.Record, d trial.Decision) error {
	rec.Result, rec.Reason, rec.Ended = d.Result, d.Reason, u.Now().UTC()
	_ = u.store().Save(rec)
	_ = u.bem().SetState(rec.BE, bootenv.Failed, d.Reason)
	u.logf("the trial of %s failed: %s. Rebooting to %s", rec.ToVersion, d.Reason, rec.FromVersion)
	// Nothing feeds the timer from here, so a reboot that hangs is reset too.
	return u.Sys.Reboot()
}

// Keep confirms a trial waiting for confirm=manual. For a version left pending as the default with no
// trial, it commits it, saying that no health check ran (A-2912).
func (u *Updater) Keep() error {
	if rec, ok := u.Unconfirmed(); ok {
		return u.keepUnconfirmed(rec)
	}
	if _, err := u.IsTrial(); err != nil {
		return err
	}
	return u.P.SetRunFlag(FlagKeep)
}

// Revert ends a trial now: the health check marks it failed, and reboots to the old version. For a
// version left pending as the default with no trial, it puts the default back and reboots (A-2912).
func (u *Updater) Revert() error {
	if rec, ok := u.Unconfirmed(); ok {
		return u.revertUnconfirmed(rec)
	}
	if _, err := u.IsTrial(); err != nil {
		return err
	}
	return u.P.SetRunFlag(FlagRevert)
}

// KindUnconfirmed is the alarm for a pending version that runs as the default with no trial.
const KindUnconfirmed = "update-unconfirmed"

// Unconfirmed finds the state A-2912 finishes: the running version is pending, its record is open, the
// boot did not come through the trial's entry, and the pool's default is already this version (it was
// set by hand). No trial runs and no timer will end it, so keep or revert must.
func (u *Updater) Unconfirmed() (*trial.Record, bool) {
	rec, err := u.IsTrial()
	if !errors.Is(err, ErrNotThroughTrial) || rec == nil || rec.Has(trial.StageCommitting) {
		return nil, false
	}
	running, err := u.P.Running()
	if err != nil {
		return nil, false
	}
	def, err := u.ZFS.Bootfs()
	if err != nil || def != running {
		return nil, false
	}
	return rec, true
}

// noWatchdog stands in where nothing was opened: a version kept with no trial has no timer to hand over.
type noWatchdog struct{}

func (noWatchdog) Open(int) (string, error) { return "", errors.New("no trial is running") }
func (noWatchdog) Feed() error              { return nil }
func (noWatchdog) Handover() error          { return nil }

func (u *Updater) keepUnconfirmed(rec *trial.Record) error {
	err := u.commitTrial(rec, noWatchdog{})
	_ = u.P.Clear(KindUnconfirmed)
	// It is a commit with no health check behind it, and the alarm says so.
	_ = u.P.Raise(Alarm{Kind: "update-trial", Severity: "warning", Time: u.Now().UTC(),
		Detail: fmt.Sprintf("%s was kept without a trial: it was chosen as the default by hand, so no health check ran", rec.ToVersion)})
	return err
}

func (u *Updater) revertUnconfirmed(rec *trial.Record) error {
	prev := bootenv.Dataset(rec.From)
	if rec.From == "" || !u.ZFS.Exists(prev) {
		return fmt.Errorf("the version this one replaced, %q, is not on the box, so the default can't go back to it: choose a version with be activate", rec.From)
	}
	if err := u.ZFS.SetBootfs(prev); err != nil {
		return err
	}
	var errs []error
	errs = append(errs, u.ZFS.Sync(), u.bem().SetState(rec.BE, bootenv.Failed, "reverted by an operator"),
		efi.EndTrial(u.FW), u.resetTrialMenus("", ""))
	rec.Result, rec.Reason, rec.Ended = trial.ResultReverted, "reverted by an operator: it was the default with no trial", u.Now().UTC()
	errs = append(errs, u.store().Save(rec), u.store().Close(rec), u.savePrepared(nil), u.P.Clear(KindUnconfirmed))
	if err := errors.Join(errs...); err != nil {
		// The default has moved by now and the record may be closed: say so, as nothing reboots.
		return fmt.Errorf("the default is %s again and the box was not rebooted, because a later step failed: %w", rec.FromVersion, err)
	}
	u.logf("reverted %s: the default is %s again", rec.ToVersion, rec.FromVersion)
	return u.Sys.Reboot()
}

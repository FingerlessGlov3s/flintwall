package box

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/update/efi"
)

// The board self-test (A-344; update-flow-design.md step 7). It proves two things about this board
// that an update relies on: that the firmware honours BootNext, and which watchdog timer really resets
// the box. It takes one reboot for the first and one for each timer that does reset, so it is asked for,
// never run by itself, and the core refuses it unless the operator says confirm=yes.
//
//	start -> (arm the trial entry, reboot) -> bootnext checked at the next boot
//	      -> timer:<driver> armed, left unfed, and waited on:
//	           the box resets  -> the next boot records the driver as proved
//	           it does not     -> the driver cannot reset this board; the next is tried
//	      -> done: Proved is the first that reset, or empty and said

// SelfTestPhases.
const (
	PhaseBootNext   = "bootnext"
	phaseTimerPref  = "timer:"
	timerTestSecond = 30
	// timerSlack is how long past its timeout a timer is waited on before it is said not to reset.
	timerSlack = 20 * time.Second
	// bootAllowance is how long the firmware, the boot menu and the kernel may take between a reset and
	// the kernel's own start, which is what the uptime counts from. Past timeout, slack and this, a
	// restart is not taken for the timer's (A-1745).
	bootAllowance = 90 * time.Second
)

// TimerHW is the timers, as the self-test uses them.
type TimerHW interface {
	// Drivers are the watchdog drivers worth trying on this board, the most likely first.
	Drivers() []string
	// Arm loads the driver and opens its timer with a short timeout, feeding it once, and returns with
	// the timer running and nobody feeding it, other timers stopped.
	Arm(driver string, seconds int) error
	// Disarm stops the timer with the magic close and unloads the driver, for one that did not reset.
	Disarm(driver string) error
}

// ErrSelfTestBusy is a self-test asked for while an update is in progress or one is running.
var ErrSelfTestBusy = errors.New("E-UPDATE-BUSY: an update is in progress or a self-test is: finish or cancel it first")

// SelfTestStart begins it: the trial entry is made BootNext and the box reboots; the proof is read at
// the next boot (SelfTestContinue).
func (u *Updater) SelfTestStart(ctx context.Context) error {
	if rec, err := u.store().Load(); err == nil && rec.Result == "" {
		return ErrSelfTestBusy
	}
	if p, _ := u.loadPrepared(); p != nil {
		return ErrSelfTestBusy
	}
	// The reboot reverts a commit waiting for /confirm, and safe mode ends with it: say so first, as
	// /system/reboot does.
	cs, cerr := u.Core.Status(ctx)
	switch {
	case cerr != nil:
		return fmt.Errorf("the core isn't answering, so it isn't known that a reboot is safe: %w", cerr)
	case cs.Confirm != nil:
		return errors.New("E-UPDATE-BUSY: a commit waits for its confirmation, and the self-test reboots the box, which reverts it: confirm it first")
	case cs.Safe != nil:
		return errors.New("E-UPDATE-BUSY: the box is in safe mode, and the self-test reboots it: leave safe mode first")
	}
	prev, perr := readSelftest(u.P)
	if perr == nil && prev.Phase != "" {
		return ErrSelfTestBusy
	}
	// TRIAL.EFI is a copy of the normal menu between trials, so the proof boots the same menu through
	// the other entry.
	if err := u.resetTrialMenus("", ""); err != nil {
		return err
	}
	esps, err := u.liveESPs()
	if err != nil || len(esps) == 0 {
		return fmt.Errorf("E-UPDATE-ESP: no ESP to boot from: %v", err)
	}
	num, err := efi.TrialEntryOn(u.FW, esps[0].Disk, esps[0].Part, esps[0].PartUUID)
	if err != nil {
		return err
	}
	st := SelfTest{Phase: PhaseBootNext, Updated: u.Now().UTC(), Entry: num}
	if perr == nil {
		// What an earlier self-test saw of a timer with no reset flag carries on, so a second can
		// confirm the first (A-2375).
		st.Unflagged, st.UnflaggedResets = prev.Unflagged, prev.UnflaggedResets
		st.Accepted, st.AcceptedBy, st.AcceptedAt = prev.Accepted, prev.AcceptedBy, prev.AcceptedAt
	}
	// The phase is saved before BootNext is set, so a boot through the entry after a power cut is a
	// self-test's, as a trial's is.
	if err := writeSelftest(u.P, st); err != nil {
		_ = efi.EndTrial(u.FW)
		return err
	}
	if err := efi.SetTrialNext(u.FW, num); err != nil {
		// BootNext was not kept, so no boot is coming: the phase goes, or every later self-test is refused
		// as busy and the next boot of any kind arms the timers.
		return u.failSelfTest(st, err)
	}
	u.logf("self-test: rebooting once by BootNext to entry %s", num)
	return u.Sys.Reboot()
}

// SelfTestContinue runs at every boot, before the report: it carries a self-test on from the phase it
// reached, and does nothing when none is running. It returns whether it did anything.
func (u *Updater) SelfTestContinue(ctx context.Context, hw TimerHW, sleep func(time.Duration)) (bool, error) {
	st, err := readSelftest(u.P)
	if err != nil || st.Phase == "" {
		return false, nil
	}
	switch {
	case st.Phase == PhaseBootNext:
		cur, err := efi.ReadBootVar(u.P.Efivars, "BootCurrent")
		if err != nil {
			return true, u.failSelfTest(st, fmt.Errorf("BootCurrent can't be read: %w", err))
		}
		st.BootNext = "ignored"
		if cur == st.Entry {
			st.BootNext = "honoured"
		}
		_ = efi.EndTrial(u.FW)
		u.logf("self-test: BootNext %s (asked for %s, booted %s)", st.BootNext, st.Entry, cur)
		return true, u.runTimers(ctx, st, hw, sleep, nil)
	case strings.HasPrefix(st.Phase, phaseTimerPref):
		driver := strings.TrimPrefix(st.Phase, phaseTimerPref)
		// This boot follows a timer that was left unfed: whether it was the timer that reset the box
		// is what the timer's boot status says.
		switch u.P.WatchdogReset(driver) {
		case "yes":
			st.Timers = append(st.Timers, TimerResult{Driver: driver, Result: "reset", At: u.Now().UTC()})
			st.Proved = driver
			st.forgetUnflagged(driver)
			st.Phase, st.Updated = "", u.Now().UTC()
			u.logf("self-test: %s reset the box", driver)
			return true, u.finishSelfTest(st)
		case "unknown":
			// No driver on this board says why it last reset (i6300esb, the VM's timer, has no cause
			// flag), so the timer can't be proved by its own word. A restart that began inside the
			// timeout and slack after the arm, on a boot the board calls unclean, is taken as very
			// likely its doing: recorded as reset-unflagged, shown in status, never as proved (A-1745).
			if u.unflaggedReset(st.Updated) {
				st.Timers = append(st.Timers, TimerResult{Driver: driver, Result: "reset-unflagged", At: u.Now().UTC()})
				if st.Unflagged == driver {
					st.UnflaggedResets++
				} else {
					st.Unflagged, st.UnflaggedResets = driver, 1
				}
				st.Phase, st.Updated = "", u.Now().UTC()
				u.logf("self-test: the box restarted soon after %s was armed, on an unclean boot, and no timer says why: %s is recorded as reset-unflagged, not proved", driver, driver)
				return true, u.finishSelfTest(st)
			}
			st.Timers = append(st.Timers, TimerResult{Driver: driver, Result: "no-reset", At: u.Now().UTC()})
			st.forgetUnflagged(driver)
			u.logf("self-test: the box restarted, and %s did not say it was the reason", driver)
			return true, u.runTimers(ctx, st, hw, sleep, &driver)
		default:
			// The box came back some other way (power, a hang), or a timer that can say did not: not
			// proof of this timer. It is recorded as not shown to reset, and the remaining drivers are
			// tried.
			st.Timers = append(st.Timers, TimerResult{Driver: driver, Result: "no-reset", At: u.Now().UTC()})
			st.forgetUnflagged(driver)
			u.logf("self-test: the box restarted, and %s did not say it was the reason", driver)
			return true, u.runTimers(ctx, st, hw, sleep, &driver)
		}
	}
	return true, u.failSelfTest(st, fmt.Errorf("unknown phase %q", st.Phase))
}

// unflaggedReset is whether this boot's kernel started no later than the timer's timeout, the slack
// and the time a boot takes after it was armed, and the board calls the boot unclean (fw-mounts' count).
func (u *Updater) unflaggedReset(armed time.Time) bool {
	if u.P.Unclean() == 0 {
		return false
	}
	booted, ok := u.P.Booted(u.Now())
	if !ok {
		return false
	}
	gap := booted.Sub(armed)
	return gap >= 0 && gap <= timerTestSecond*time.Second+timerSlack+bootAllowance
}

// runTimers tries each driver after `after` (or from the first), one at a time. A timer that does not
// reset within its timeout and slack is disarmed and the next is tried; one that does is seen at the
// next boot.
func (u *Updater) runTimers(ctx context.Context, st SelfTest, hw TimerHW, sleep func(time.Duration), after *string) error {
	drivers := hw.Drivers()
	if after != nil {
		if i := slices.Index(drivers, *after); i >= 0 {
			drivers = drivers[i+1:]
		}
	}
	for _, d := range drivers {
		if slices.ContainsFunc(st.Timers, func(t TimerResult) bool { return t.Driver == d }) {
			continue
		}
		st.Phase, st.Updated = phaseTimerPref+d, u.Now().UTC()
		if err := writeSelftest(u.P, st); err != nil {
			return err
		}
		if err := hw.Arm(d, timerTestSecond); err != nil {
			// A driver that finds no chip, or cannot be opened, is not a timer on this board.
			st.Timers = append(st.Timers, TimerResult{Driver: d, Result: "not-found", At: u.Now().UTC()})
			st.forgetUnflagged(d)
			u.logf("self-test: %s: %v", d, err)
			continue
		}
		u.logf("self-test: %s armed for %d s and left unfed", d, timerTestSecond)
		sleep(timerTestSecond*time.Second + timerSlack)
		// Still running: it did not reset the box.
		st.Timers = append(st.Timers, TimerResult{Driver: d, Result: "no-reset", At: u.Now().UTC()})
		st.forgetUnflagged(d)
		if err := hw.Disarm(d); err != nil {
			u.logf("self-test: %s: %v", d, err)
		}
	}
	st.Phase, st.Updated = "", u.Now().UTC()
	if st.Proved == "" {
		u.logf("self-test: no timer on this board was shown to reset it")
	}
	return u.finishSelfTest(st)
}

func (u *Updater) failSelfTest(st SelfTest, why error) error {
	st.Phase, st.Updated = "", u.Now().UTC()
	st.Error = why.Error()
	_ = efi.EndTrial(u.FW)
	return errors.Join(why, writeSelftest(u.P, st))
}

// finishSelfTest keeps the result and, when a timer was proved, records it for the boot to use.
func (u *Updater) finishSelfTest(st SelfTest) error {
	// The trial entry comes out of BootOrder again at the end, whatever happened: the reference box's
	// firmware put it back into BootOrder at the reset a timer caused, after the BootNext boot had
	// taken it out (A-1953).
	if err := efi.EndTrial(u.FW); err != nil {
		u.logf("self-test: taking the trial entry out of BootOrder: %v", err)
	}
	if err := writeSelftest(u.P, st); err != nil {
		return err
	}
	if st.Proved != "" && u.Record != nil {
		return u.Record(st.Proved)
	}
	return nil
}

// forgetUnflagged drops the count of a driver that this self-test found does not reset the box as it
// did, or that reports its resets after all: acceptance needs two in a row (A-2375).
func (st *SelfTest) forgetUnflagged(driver string) {
	if st.Unflagged == driver {
		st.Unflagged, st.UnflaggedResets = "", 0
	}
}

// ErrAcceptRefused is an acceptance asked for before the evidence is there.
var ErrAcceptRefused = errors.New("E-UPDATE-SELFTEST-ACCEPT")

// SelfTestAccept records a watchdog timer that resets the board but has no reset flag as this board's
// timer, on the operator's word (A-2375). It is allowed only for the driver the last two self-tests in a
// row saw restart the box as unflagged resets, with no self-test running; it keeps the driver for the
// board as a proved one is kept, and says in the self-test record that acceptance proved it, by whom.
func (u *Updater) SelfTestAccept(driver, by string) error {
	st, err := readSelftest(u.P)
	if err != nil {
		return fmt.Errorf("%w: no self-test has been run", ErrAcceptRefused)
	}
	switch {
	case st.Phase != "":
		return fmt.Errorf("%w: a self-test is running", ErrAcceptRefused)
	case driver == "" || st.Unflagged != driver:
		return fmt.Errorf("%w: %q is not a timer the last self-test saw restart the box with no reset flag", ErrAcceptRefused, driver)
	case st.UnflaggedResets < 2:
		return fmt.Errorf("%w: %s restarted the box in one self-test only: run the self-test again, and if it restarts the box as before, accept it", ErrAcceptRefused, driver)
	case u.Record == nil:
		return fmt.Errorf("%w: nothing to record it with", ErrAcceptRefused)
	}
	if err := u.Record(driver); err != nil {
		return err
	}
	st.Proved, st.Accepted, st.AcceptedBy, st.AcceptedAt = driver, driver, by, u.Now().UTC()
	st.Unflagged, st.UnflaggedResets = "", 0
	st.Updated = u.Now().UTC()
	u.logf("self-test: %s accepted as this board's watchdog by %s after two self-tests restarted the box as before", driver, by)
	return writeSelftest(u.P, st)
}

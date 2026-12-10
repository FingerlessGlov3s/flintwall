package box

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/update/efi"
)

type fakeTimers struct {
	drivers []string
	failArm map[string]bool
	armed   []string
	disarm  []string
}

func (f *fakeTimers) Drivers() []string { return f.drivers }
func (f *fakeTimers) Arm(d string, s int) error {
	if f.failArm[d] {
		return errors.New("no chip")
	}
	f.armed = append(f.armed, d)
	return nil
}
func (f *fakeTimers) Disarm(d string) error { f.disarm = append(f.disarm, d); return nil }

// resetStatus makes the timers' boot status say the last reset was a timer's (WDIOF_CARDRESET), or not.
func resetStatus(t *testing.T, r *rig, reset bool) {
	t.Helper()
	d := filepath.Join(r.u.P.SysWDT, "watchdog0")
	os.MkdirAll(d, 0o755)
	v := "0x0\n"
	if reset {
		v = "0x20\n"
	}
	os.WriteFile(filepath.Join(d, "bootstatus"), []byte(v), 0o644)
	os.WriteFile(filepath.Join(d, "options"), []byte("0x8120\n"), 0o644)
}

func startedSelfTest(t *testing.T, r *rig) SelfTest {
	t.Helper()
	if err := r.u.SelfTestStart(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, err := readSelftest(r.u.P)
	if err != nil || st.Phase != PhaseBootNext || st.Entry == "" {
		t.Fatalf("%+v %v", st, err)
	}
	return st
}

type stopped struct{}

// T-UPD-16, as the decision table: the proof of BootNext, and each timer in turn.
func TestSelfTestHonouredThenTheSecondTimerResets(t *testing.T) {
	r := newRig(t)
	st := startedSelfTest(t, r)
	if r.sys.reboots != 1 || r.fw.B.Next != st.Entry {
		t.Fatalf("reboots %d, BootNext %q, entry %q", r.sys.reboots, r.fw.B.Next, st.Entry)
	}
	r.boot("fw-1.0.0", st.Entry) // the firmware honoured BootNext
	hw := &fakeTimers{drivers: []string{"wdat_wdt", "i6300esb", "iTCO_wdt"}}
	var waited []time.Duration
	// The box resets while i6300esb is armed and waited on: the process is gone.
	sleep := func(d time.Duration) {
		waited = append(waited, d)
		if slices.Contains(hw.armed, "i6300esb") {
			panic(stopped{})
		}
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				if _, ok := r.(stopped); !ok {
					panic(r)
				}
			}
		}()
		r.u.SelfTestContinue(context.Background(), hw, sleep)
	}()
	if !slices.Equal(hw.armed, []string{"wdat_wdt", "i6300esb"}) || !slices.Equal(hw.disarm, []string{"wdat_wdt"}) {
		t.Fatalf("armed %v, disarmed %v", hw.armed, hw.disarm)
	}
	if len(waited) != 2 || waited[0] != (timerTestSecond*time.Second+timerSlack) {
		t.Errorf("waited %v", waited)
	}
	mid, _ := readSelftest(r.u.P)
	if mid.Phase != "timer:i6300esb" || mid.BootNext != "honoured" || len(mid.Timers) != 1 || mid.Timers[0].Result != "no-reset" {
		t.Fatalf("%+v", mid)
	}
	if r.fw.B.Next != "" {
		t.Errorf("the trial entry is still BootNext: %q", r.fw.B.Next)
	}

	// The next boot: the timer says it reset the box.
	resetStatus(t, r, true)
	var recorded string
	r.u.Record = func(d string) error { recorded = d; return nil }
	did, err := r.u.SelfTestContinue(context.Background(), hw, func(time.Duration) { t.Error("slept after a proof") })
	if err != nil || !did {
		t.Fatal(did, err)
	}
	done, _ := readSelftest(r.u.P)
	if done.Phase != "" || done.Proved != "i6300esb" || recorded != "i6300esb" || len(done.Timers) != 2 || done.Timers[1].Result != "reset" {
		t.Fatalf("%+v recorded %q", done, recorded)
	}
	// And the next boot has nothing to do (control: an idle boot touches nothing).
	hw2 := &fakeTimers{}
	if did, err := r.u.SelfTestContinue(context.Background(), hw2, nil); did || err != nil || len(hw2.armed) != 0 {
		t.Errorf("an idle boot: %v %v %v", did, err, hw2.armed)
	}
	if got := mustStatus(t, r).SelfTest; got == nil || got.Proved != "i6300esb" {
		t.Errorf("status: %+v", got)
	}
}

func mustStatus(t *testing.T, r *rig) *Status {
	t.Helper()
	s, err := r.u.Status(0, "0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSelfTestNoTimerResetsAndBootNextIgnored(t *testing.T) {
	r := newRig(t)
	st := startedSelfTest(t, r)
	r.boot("fw-1.0.0", "0001") // the firmware booted its usual entry: BootNext ignored
	hw := &fakeTimers{drivers: []string{"wdat_wdt", "gone_wdt", "iTCO_wdt"}, failArm: map[string]bool{"gone_wdt": true}}
	var recorded string
	r.u.Record = func(d string) error { recorded = d; return nil }
	did, err := r.u.SelfTestContinue(context.Background(), hw, func(time.Duration) {})
	if err != nil || !did {
		t.Fatal(did, err)
	}
	done, _ := readSelftest(r.u.P)
	if done.BootNext != "ignored" || done.Phase != "" || done.Proved != "" || recorded != "" {
		t.Fatalf("%+v %q (entry %s)", done, recorded, st.Entry)
	}
	var results []string
	for _, tr := range done.Timers {
		results = append(results, tr.Driver+"="+tr.Result)
	}
	if strings.Join(results, ",") != "wdat_wdt=no-reset,gone_wdt=not-found,iTCO_wdt=no-reset" {
		t.Errorf("%v", results)
	}
	if !slices.Equal(hw.disarm, []string{"wdat_wdt", "iTCO_wdt"}) {
		t.Errorf("disarmed %v", hw.disarm)
	}
	// A board with no driver at all finishes with none, and says so.
	r2 := newRig(t)
	st2 := startedSelfTest(t, r2)
	r2.boot("fw-1.0.0", st2.Entry)
	if _, err := r2.u.SelfTestContinue(context.Background(), &fakeTimers{}, func(time.Duration) {}); err != nil {
		t.Fatal(err)
	}
	if d, _ := readSelftest(r2.u.P); d.BootNext != "honoured" || d.Proved != "" || len(d.Timers) != 0 || d.Phase != "" {
		t.Errorf("%+v", d)
	}
}

// A boot after an unfed timer that the timer does not claim is not a proof of it: the box may have lost
// power. It is recorded as not shown to reset, and the drivers after it are tried.
func TestSelfTestRestartThatIsNotTheTimers(t *testing.T) {
	r := newRig(t)
	st := startedSelfTest(t, r)
	st.Phase, st.BootNext = "timer:wdat_wdt", "honoured"
	if err := writeSelftest(r.u.P, st); err != nil {
		t.Fatal(err)
	}
	resetStatus(t, r, false)
	hw := &fakeTimers{drivers: []string{"wdat_wdt", "i6300esb"}}
	r.u.Record = func(string) error { t.Error("recorded a driver with no proof"); return nil }
	if _, err := r.u.SelfTestContinue(context.Background(), hw, func(time.Duration) {}); err != nil {
		t.Fatal(err)
	}
	d, _ := readSelftest(r.u.P)
	if d.Proved != "" || len(d.Timers) != 2 || d.Timers[0].Result != "no-reset" || d.Timers[1].Driver != "i6300esb" {
		t.Errorf("%+v", d)
	}
	if !slices.Equal(hw.armed, []string{"i6300esb"}) {
		t.Errorf("armed %v", hw.armed)
	}
}

func TestSelfTestRefusals(t *testing.T) {
	r := newRig(t)
	// An update in progress.
	if _, err := r.u.Install(context.Background(), r.release(t, "1.1.0", 2), Options{NoReboot: true, Prepare: true}); err != nil {
		t.Fatal(err)
	}
	if err := r.u.SelfTestStart(context.Background()); err == nil || !strings.Contains(err.Error(), "E-UPDATE-BUSY") {
		t.Fatalf("with an update prepared: %v", err)
	}
	if r.sys.reboots != 0 || r.fw.B.Next != "" {
		t.Error("a refused self-test rebooted or armed")
	}
	_ = r.u.Cancel()
	// A self-test already running.
	writeSelftest(r.u.P, SelfTest{Phase: "timer:x"})
	if err := r.u.SelfTestStart(context.Background()); err == nil || !strings.Contains(err.Error(), "E-UPDATE-BUSY") {
		t.Fatalf("with one running: %v", err)
	}
	// Control: on an idle box it starts.
	writeSelftest(r.u.P, SelfTest{})
	if err := r.u.SelfTestStart(context.Background()); err != nil {
		t.Fatalf("an idle box: %v", err)
	}
	// An unknown phase ends in a recorded error, never a hang.
	writeSelftest(r.u.P, SelfTest{Phase: "nonsense"})
	if _, err := r.u.SelfTestContinue(context.Background(), &fakeTimers{}, nil); err == nil {
		t.Error("an unknown phase passed")
	}
	if d, _ := readSelftest(r.u.P); d.Phase != "" || d.Error == "" {
		t.Errorf("%+v", d)
	}
}

// unflaggedRig is a box that restarted `after` the timer was armed, with a driver that can't say why
// (its options lack WDIOF_CARDRESET), the boot's uptime `up` seconds, and `unclean` boots in a row with
// no shutdown (A-1745).
func unflaggedRig(t *testing.T, after time.Duration, up string, unclean string) (*rig, *fakeTimers) {
	t.Helper()
	r := newRig(t)
	st := startedSelfTest(t, r)
	st.Phase, st.BootNext, st.Updated = "timer:i6300esb", "honoured", r.clock.Add(-after)
	if err := writeSelftest(r.u.P, st); err != nil {
		t.Fatal(err)
	}
	d := filepath.Join(r.u.P.SysWDT, "watchdog0")
	os.MkdirAll(d, 0o755)
	os.WriteFile(filepath.Join(d, "bootstatus"), []byte("0x0\n"), 0o644)
	os.WriteFile(filepath.Join(d, "options"), []byte("0x8100\n"), 0o644)
	r.u.P.Uptime = filepath.Join(r.dir, "uptime")
	os.WriteFile(r.u.P.Uptime, []byte(up+" 100.0\n"), 0o644)
	os.WriteFile(r.u.P.BootRun, []byte(unclean+" 1\n"), 0o644)
	r.u.Record = func(string) error { t.Error("recorded a driver that was not proved"); return nil }
	return r, &fakeTimers{drivers: []string{"i6300esb", "iTCO_wdt"}}
}

// A timer that reports no reset cause, and a restart that began inside its timeout and slack, on an
// unclean boot, is reset-unflagged: recorded and shown, never proved, and no other timer is tried.
func TestSelfTestRestartAfterAnUnflaggedTimer(t *testing.T) {
	r, hw := unflaggedRig(t, 80*time.Second, "30.5", "1")
	if _, err := r.u.SelfTestContinue(context.Background(), hw, func(time.Duration) {}); err != nil {
		t.Fatal(err)
	}
	d, _ := readSelftest(r.u.P)
	if d.Unflagged != "i6300esb" || d.Proved != "" || d.Phase != "" || len(d.Timers) != 1 || d.Timers[0].Result != "reset-unflagged" {
		t.Fatalf("%+v", d)
	}
	if len(hw.armed) != 0 {
		t.Errorf("another timer was tried: %v", hw.armed)
	}
	if got := mustStatus(t, r).SelfTest; got == nil || got.Unflagged != "i6300esb" {
		t.Errorf("status: %+v", got)
	}
}

// The reference box's firmware put the trial entry into BootOrder at the boot after a timer reset it,
// and the self-test ended with it there (A-1953). Whichever way the self-test ends, the trial entry is
// out of BootOrder afterwards, and the box's own entries keep their order. Control: the entry was in
// BootOrder before the boot that ended the self-test.
func TestSelfTestEndsWithTheTrialEntryOutOfBootOrder(t *testing.T) {
	for name, reset := range map[string]bool{"a timer that says it reset the box": true, "an unflagged reset": false} {
		var r *rig
		var hw *fakeTimers
		if reset {
			r = newRig(t)
			st := startedSelfTest(t, r)
			st.Phase, st.BootNext = "timer:i6300esb", "honoured"
			writeSelftest(r.u.P, st)
			resetStatus(t, r, true)
			r.u.Record = func(string) error { return nil }
			hw = &fakeTimers{drivers: []string{"i6300esb"}}
		} else {
			r, hw = unflaggedRig(t, 80*time.Second, "30.5", "1")
		}
		st, _ := readSelftest(r.u.P)
		before := slices.Clone(r.fw.B.Order)
		r.fw.B.Order = append(r.fw.B.Order, st.Entry) // what the firmware did at the reset
		if !r.fw.B.InOrder(st.Entry) {
			t.Fatalf("%s: control: the trial entry %s should be in BootOrder %v", name, st.Entry, r.fw.B.Order)
		}
		if _, err := r.u.SelfTestContinue(context.Background(), hw, func(time.Duration) {}); err != nil {
			t.Fatal(name, err)
		}
		if r.fw.B.InOrder(st.Entry) {
			t.Errorf("%s: the trial entry %s is still in BootOrder %v", name, st.Entry, r.fw.B.Order)
		}
		if !slices.Equal(r.fw.B.Order, before) {
			t.Errorf("%s: BootOrder %v, want the box's own %v", name, r.fw.B.Order, before)
		}
	}
}

// Its controls: each of the three conditions failing alone leaves the timer unproved and unflagged.
func TestSelfTestUnflaggedNeedsEveryCondition(t *testing.T) {
	for name, c := range map[string]struct {
		after time.Duration
		up    string
		clean string
	}{
		"a boot that ended with a shutdown": {80 * time.Second, "30", "0"},
		"a restart long after the timeout":  {20 * time.Minute, "30", "2"},
		"a boot that began before the arm":  {5 * time.Second, "300", "2"},
	} {
		r, hw := unflaggedRig(t, c.after, c.up, c.clean)
		if _, err := r.u.SelfTestContinue(context.Background(), hw, func(time.Duration) {}); err != nil {
			t.Fatal(name, err)
		}
		d, _ := readSelftest(r.u.P)
		if d.Unflagged != "" || d.Proved != "" || len(d.Timers) < 1 || d.Timers[0].Result != "no-reset" {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

// The reference box's firmware puts the trial entry back into BootOrder at every boot after a trial
// took it out, not only after a timer's reset (a plain reboot after an update did it too, A-1953). With
// no trial open, each boot's report takes it out again, and leaves the box's own order as it was.
// Control: the firmware did put it there.
func TestBootReportTakesTheTrialEntryOutOfBootOrder(t *testing.T) {
	r := newRig(t)
	num, err := efi.ArmTrial(r.fw, "/dev/sda", 1)
	if err != nil {
		t.Fatal(err)
	}
	r.fw.Boot() // the trial's boot by BootNext
	if err := efi.EndTrial(r.fw); err != nil {
		t.Fatal(err)
	}
	r.fw.AddToOrder = true
	r.boot("fw-1.0.0", r.fw.Boot()) // a plain reboot: the firmware adds the entry
	if !r.fw.B.InOrder(num) {
		t.Fatalf("control: the firmware should have put %s in BootOrder %v", num, r.fw.B.Order)
	}
	if o, err := r.u.BootReport(context.Background()); err != nil || !o.None {
		t.Fatalf("%+v %v", o, err)
	}
	if r.fw.B.InOrder(num) || !slices.Equal(r.fw.B.Order, []string{"0001"}) {
		t.Errorf("BootOrder %v after the report, want [0001]", r.fw.B.Order)
	}
}

// secondUnflaggedRun is a second self-test on a rig whose first ended as reset-unflagged: it starts,
// then the box restarts `after` the timer was armed with the given uptime and unclean count.
func secondUnflaggedRun(t *testing.T, r *rig, hw *fakeTimers, after time.Duration, up, unclean string) {
	t.Helper()
	st := startedSelfTest(t, r)
	st.Phase, st.BootNext, st.Updated = "timer:i6300esb", "honoured", r.clock.Add(-after)
	if err := writeSelftest(r.u.P, st); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(r.u.P.Uptime, []byte(up+" 100.0\n"), 0o644)
	os.WriteFile(r.u.P.BootRun, []byte(unclean+" 1\n"), 0o644)
	if _, err := r.u.SelfTestContinue(context.Background(), hw, func(time.Duration) {}); err != nil {
		t.Fatal(err)
	}
}

// A-2375: a timer with no reset flag is accepted only after a second self-test reset the board as the
// first did; before that, for another driver, or after a run where it did not reset, it is refused and
// nothing is recorded.
func TestSelfTestAcceptNeedsTwoUnflaggedResets(t *testing.T) {
	r, hw := unflaggedRig(t, 80*time.Second, "30.5", "1")
	if _, err := r.u.SelfTestContinue(context.Background(), hw, func(time.Duration) {}); err != nil {
		t.Fatal(err)
	}
	if d, _ := readSelftest(r.u.P); d.UnflaggedResets != 1 {
		t.Fatalf("after one: %+v", d)
	}
	// One self-test only: refused.
	if err := r.u.SelfTestAccept("i6300esb", "admin"); !errors.Is(err, ErrAcceptRefused) {
		t.Fatalf("accepted after one self-test: %v", err)
	}
	secondUnflaggedRun(t, r, hw, 80*time.Second, "30.5", "1")
	d, _ := readSelftest(r.u.P)
	if d.Unflagged != "i6300esb" || d.UnflaggedResets != 2 || d.Proved != "" {
		t.Fatalf("after two: %+v", d)
	}
	// Another driver, an empty one, and no way to record: refused.
	for _, drv := range []string{"iTCO_wdt", ""} {
		if err := r.u.SelfTestAccept(drv, "admin"); !errors.Is(err, ErrAcceptRefused) {
			t.Errorf("accepted %q: %v", drv, err)
		}
	}
	r.u.Record = nil
	if err := r.u.SelfTestAccept("i6300esb", "admin"); !errors.Is(err, ErrAcceptRefused) {
		t.Errorf("accepted with nothing to record with: %v", err)
	}
	// Control: with two self-tests and the right driver it is accepted and recorded.
	var recorded []string
	r.u.Record = func(d string) error { recorded = append(recorded, d); return nil }
	if err := r.u.SelfTestAccept("i6300esb", "admin"); err != nil {
		t.Fatal(err)
	}
	d, _ = readSelftest(r.u.P)
	if !slices.Equal(recorded, []string{"i6300esb"}) || d.Proved != "i6300esb" || d.Accepted != "i6300esb" || d.AcceptedBy != "admin" || d.Unflagged != "" || d.UnflaggedResets != 0 {
		t.Fatalf("%+v recorded %v", d, recorded)
	}
	if got := mustStatus(t, r).SelfTest; got == nil || got.Accepted != "i6300esb" {
		t.Errorf("status: %+v", got)
	}
	// Accepting again has nothing left to accept.
	if err := r.u.SelfTestAccept("i6300esb", "admin"); !errors.Is(err, ErrAcceptRefused) {
		t.Errorf("accepted twice: %v", err)
	}
}

// A second self-test in which the timer did not reset the board as the first did leaves the count
// at nothing, so the acceptance is refused (the control of the test above).
func TestSelfTestAcceptForgottenWhenTheSecondRunDiffers(t *testing.T) {
	r, hw := unflaggedRig(t, 80*time.Second, "30.5", "1")
	if _, err := r.u.SelfTestContinue(context.Background(), hw, func(time.Duration) {}); err != nil {
		t.Fatal(err)
	}
	// Second run: a restart long after the timeout, so the timer is not shown to reset.
	secondUnflaggedRun(t, r, hw, 20*time.Minute, "30", "2")
	d, _ := readSelftest(r.u.P)
	if d.Unflagged != "" || d.UnflaggedResets != 0 {
		t.Fatalf("%+v", d)
	}
	r.u.Record = func(string) error { t.Error("recorded"); return nil }
	if err := r.u.SelfTestAccept("i6300esb", "admin"); !errors.Is(err, ErrAcceptRefused) {
		t.Errorf("accepted: %v", err)
	}
}

// A self-test running refuses an acceptance, even with two on record.
func TestSelfTestAcceptRefusedWhileOneRuns(t *testing.T) {
	r, hw := unflaggedRig(t, 80*time.Second, "30.5", "1")
	r.u.SelfTestContinue(context.Background(), hw, func(time.Duration) {})
	secondUnflaggedRun(t, r, hw, 80*time.Second, "30.5", "1")
	startedSelfTest(t, r)
	r.u.Record = func(string) error { t.Error("recorded"); return nil }
	if err := r.u.SelfTestAccept("i6300esb", "admin"); !errors.Is(err, ErrAcceptRefused) {
		t.Errorf("accepted during a self-test: %v", err)
	}
}

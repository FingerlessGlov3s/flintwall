package box

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/efi"
	"flintwall.org/flintwall/internal/update/preflight"
	"flintwall.org/flintwall/internal/update/trial"
)

// trialMenuArms says whether TRIAL.EFI holds a trial's command line, as the rig's ESP has it.
func trialMenuArms(t *testing.T, r *rig) bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(r.sys.esp, filepath.FromSlash(efi.TrialFile)))
	if err != nil {
		return false
	}
	line, err := efi.Cmdline(b)
	if err != nil {
		t.Fatal(err)
	}
	return efi.IsTrialCmdline(line)
}

// failNext is a firmware that does not keep BootNext.
type failNext struct{ *efi.FakeFirmware }

func (f failNext) SetNext(string) error { return errors.New("efibootmgr: the variable can't be written") }

// A cancel of an activation, a retry or an install puts TRIAL.EFI back to the normal menu, so a
// boot through the trial entry afterwards does not run a version with no record. The control is that the
// menu does hold the trial's line while it is armed.
func TestCancelPutsTheTrialMenuBack(t *testing.T) {
	ctx := context.Background()
	t.Run("activation", func(t *testing.T) {
		r := newRig(t)
		commitedOnNew(t, r)
		if trialMenuArms(t, r) {
			t.Fatal("control: the menu arms a trial before anything is armed")
		}
		if err := r.u.Activate(ctx, "fw-1.0.0", true, Options{NoReboot: true}); err != nil {
			t.Fatal(err)
		}
		if !trialMenuArms(t, r) {
			t.Fatal("control: an armed activation left TRIAL.EFI as the normal menu")
		}
		if err := r.u.Cancel(); err != nil {
			t.Fatal(err)
		}
		if trialMenuArms(t, r) {
			t.Error("TRIAL.EFI still arms a trial after the cancel of an activation")
		}
		if !r.z.Exists(bootenv.Dataset("fw-1.0.0")) {
			t.Error("the version the menu named is gone")
		}
	})
	t.Run("install", func(t *testing.T) {
		r := newRig(t)
		r.install(t, "1.1.0", 2)
		if !trialMenuArms(t, r) {
			t.Fatal("control: an armed install left TRIAL.EFI as the normal menu")
		}
		if err := r.u.Cancel(); err != nil {
			t.Fatal(err)
		}
		if trialMenuArms(t, r) {
			t.Error("TRIAL.EFI still arms a trial after the cancel of an install")
		}
	})
	t.Run("arm fails after the menus are written", func(t *testing.T) {
		r := newRig(t)
		r.u.FW = failNext{r.fw}
		_, err := r.u.Install(ctx, r.release(t, "1.1.0", 2), Options{NoReboot: true})
		if err == nil {
			t.Fatal("control: the arm went ahead with BootNext failing")
		}
		if trialMenuArms(t, r) {
			t.Error("a failed arm left TRIAL.EFI arming a trial")
		}
	})
}

// A prepared.json that outlived its commit names the running version. The boot's report removes
// it, a cancel removes it instead of refusing, and installs are no longer busy. Control: the same file
// before the report does block an install.
func TestPreparedLeftBehindACommitIsRemoved(t *testing.T) {
	setup := func(t *testing.T) (*rig, *Prepared) {
		r := newRig(t)
		r.install(t, "1.1.0", 2)
		p, _ := r.u.loadPrepared()
		r.fw.AddToOrder = true
		r.boot("fw-1.1.0", r.fw.Boot())
		if d, _, err := r.runTrial(t, fakeProbe{read: healthyFor}); err != nil || d.Action != "commit" {
			t.Fatalf("%+v %v", d, err)
		}
		if q, _ := r.u.loadPrepared(); q != nil {
			t.Fatalf("control: the commit left prepared.json: %+v", q)
		}
		// The power cut between the record's close and the file's removal.
		if err := r.u.savePrepared(p); err != nil {
			t.Fatal(err)
		}
		return r, p
	}
	t.Run("boot report", func(t *testing.T) {
		r, _ := setup(t)
		if _, err := r.u.Install(context.Background(), r.release(t, "1.2.0", 3), Options{Check: true}); err == nil {
			t.Fatal("control: an install with a stale prepared.json was not refused")
		}
		r.fw.B.Next = ""
		r.boot("fw-1.1.0", "0001")
		if _, err := r.u.BootReport(context.Background()); err != nil {
			t.Fatal(err)
		}
		if q, _ := r.u.loadPrepared(); q != nil {
			t.Errorf("the boot's report left prepared.json: %+v", q)
		}
		if _, err := r.u.Install(context.Background(), r.release(t, "1.2.0", 3), Options{Check: true}); err != nil {
			t.Errorf("an install after the report: %v", err)
		}
	})
	t.Run("cancel", func(t *testing.T) {
		r, _ := setup(t)
		if err := r.u.Cancel(); err != nil {
			t.Fatalf("cancel: %v", err)
		}
		if q, _ := r.u.loadPrepared(); q != nil {
			t.Errorf("cancel left prepared.json: %+v", q)
		}
		if !r.z.Exists(bootenv.Dataset("fw-1.1.0")) {
			t.Error("cancel discarded the running version")
		}
	})
	t.Run("a preparation for another version is kept", func(t *testing.T) {
		r := newRig(t)
		r.u.savePrepared(&Prepared{BE: "fw-1.1.0", Version: "1.1.0"})
		_, _ = r.u.BootReport(context.Background())
		if q, _ := r.u.loadPrepared(); q == nil {
			t.Error("the report removed a preparation that is not the running version's")
		}
	})
}

// The directories a killed fw-update may have left an ESP mounted at are released, and nothing
// else under the run directory is. The control is each table line that must be left alone.
func TestReleaseTargetsTakeInAStaleESP(t *testing.T) {
	run := "/run/flintwall/update"
	table := strings.Join([]string{
		"/dev/sda1 " + run + "/esp-sda1 vfat rw 0 0",
		"/dev/sdb1 " + run + "/esp-sdb1 vfat ro 0 0",
		"zroot/ROOT/fw-1.1.0 " + run + "/be zfs ro 0 0",
		"/dev/sdc1 /boot/efi vfat rw 0 0",
		"/dev/sdd1 /run/flintwall/other/esp-sdd1 vfat rw 0 0",
		"tmpfs " + run + "/espresso tmpfs rw 0 0",
		"zroot/ROOT/fw-1.0.0 / zfs ro 0 0",
	}, "\n")
	got := ReleaseTargets(table, run, []string{run + "/migrate", run + "/be"})
	want := map[string]bool{run + "/esp-sda1": true, run + "/esp-sdb1": true, run + "/be": true}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("took %s", g)
		}
	}
	if got := ReleaseTargets("/dev/sda1 "+run+"/esp-sda1 vfat rw 0 0", run, nil); len(got) != 1 {
		t.Errorf("an ESP alone: %v", got)
	}
}

// A self-test whose BootNext is not kept leaves no phase behind, so a second one goes ahead and
// the next boot arms no timers. Control: with working firmware the phase is there and the reboot happens.
func TestSelfTestWhoseBootNextFailsLeavesNoPhase(t *testing.T) {
	r := newRig(t)
	good := r.u.FW
	r.u.FW = failNext{r.fw}
	err := r.u.SelfTestStart(context.Background())
	if err == nil {
		t.Fatal("control: the start went ahead with BootNext failing")
	}
	if r.sys.reboots != 0 {
		t.Errorf("rebooted %d times", r.sys.reboots)
	}
	st, rerr := readSelftest(r.u.P)
	if rerr != nil || st.Phase != "" {
		t.Errorf("phase %q left behind: %+v %v", st.Phase, st, rerr)
	}
	if st.Error == "" {
		t.Error("the failure is not in the record")
	}
	// The next boot of any kind does nothing with it.
	hw := &fakeTimers{drivers: []string{"i6300esb"}}
	if did, err := r.u.SelfTestContinue(context.Background(), hw, func(time.Duration) {}); did || err != nil {
		t.Errorf("the next boot carried on a self-test: %v %v", did, err)
	}
	if len(hw.armed) != 0 {
		t.Errorf("the next boot armed timers: %v", hw.armed)
	}
	// A second start with working firmware is not refused as busy.
	r.u.FW = good
	if err := r.u.SelfTestStart(context.Background()); err != nil {
		t.Errorf("a second start: %v", err)
	}
	if st, _ := readSelftest(r.u.P); st.Phase != PhaseBootNext || r.sys.reboots != 1 {
		t.Errorf("control: phase %q, reboots %d", st.Phase, r.sys.reboots)
	}
}

// handPending is OS test 15's state: an update armed, then the default set to it by hand and the box
// booted by the normal entry.
func handPending(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	if _, err := r.u.Install(context.Background(), r.releaseWith(t, "1.1.0", 2, relOpts{floor: "1.0.5"}), Options{NoReboot: true}); err != nil {
		t.Fatal(err)
	}
	r.fw.B.Next = ""
	if err := r.z.SetBootfs(bootenv.Dataset("fw-1.1.0")); err != nil {
		t.Fatal(err)
	}
	r.boot("fw-1.1.0", "0001")
	return r
}

// A-2912: a pending version running as the default with no trial says so, raises an alarm and
// is finished by keep, which commits it with a warning that no health check ran.
func TestKeepFinishesAVersionPendingAsTheDefault(t *testing.T) {
	r := handPending(t)
	ctx := context.Background()
	if _, err := r.u.BootReport(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := r.u.Status(7, "")
	if err != nil {
		t.Fatal(err)
	}
	if s.State != "unconfirmed" || !strings.Contains(s.Reason, "1.0.0") {
		t.Errorf("state %q, reason %q", s.State, s.Reason)
	}
	alarm := func(kind string) *Alarm {
		al, _ := r.u.P.Alarms()
		for i := range al {
			if al[i].Kind == kind {
				return &al[i]
			}
		}
		return nil
	}
	if alarm(KindUnconfirmed) == nil {
		t.Error("no alarm while the version is unconfirmed")
	}
	if err := r.u.Keep(); err != nil {
		t.Fatalf("keep: %v", err)
	}
	if st, _ := r.z.Get(bootenv.Dataset("fw-1.1.0"), bootenv.PropTrial); st != bootenv.Committed {
		t.Errorf("state %q after keep", st)
	}
	if _, err := r.u.store().Load(); !errors.Is(err, trial.ErrNoRecord) {
		t.Errorf("the record is still open: %v", err)
	}
	if alarm(KindUnconfirmed) != nil {
		t.Error("the alarm stays after keep")
	}
	if a := alarm("update-trial"); a == nil || !strings.Contains(a.Detail, "no health check ran") {
		t.Errorf("no warning that no health check ran: %+v", a)
	}
	if f, _ := r.u.P.Floor(); f != "1.0.5" {
		t.Errorf("floor %q", f)
	}
	if _, err := r.u.Install(ctx, r.release(t, "1.2.0", 3), Options{Check: true}); err != nil {
		t.Errorf("an install after keep: %v", err)
	}
	if s, _ := r.u.Status(7, ""); s.State == "unconfirmed" || s.State == "on-trial" {
		t.Errorf("state %q after keep", s.State)
	}
}

// revert puts the default back to the version before, closes the record, reboots, and keeps the version.
func TestRevertFinishesAVersionPendingAsTheDefault(t *testing.T) {
	r := handPending(t)
	if err := r.u.Revert(); err != nil {
		t.Fatalf("revert: %v", err)
	}
	if def, _ := r.z.Bootfs(); def != bootenv.Dataset("fw-1.0.0") {
		t.Errorf("default %q", def)
	}
	if r.sys.reboots != 1 {
		t.Errorf("reboots %d", r.sys.reboots)
	}
	if !r.z.Exists(bootenv.Dataset("fw-1.1.0")) {
		t.Error("the version was removed")
	}
	if st, _ := r.z.Get(bootenv.Dataset("fw-1.1.0"), bootenv.PropTrial); st != bootenv.Failed {
		t.Errorf("state %q", st)
	}
	h, _ := r.u.store().History()
	if len(h) != 1 || h[0].Result != trial.ResultReverted {
		t.Errorf("history %+v", h)
	}
	if trialMenuArms(t, r) {
		t.Error("TRIAL.EFI still arms a trial")
	}
	// Reverting to a version that is gone is refused before anything moves.
	r2 := handPending(t)
	_ = r2.z.Destroy(bootenv.Dataset("fw-1.0.0"))
	if err := r2.u.Revert(); err == nil {
		t.Error("revert went ahead with no version to return to")
	}
	if def, _ := r2.z.Bootfs(); def != bootenv.Dataset("fw-1.1.0") || r2.sys.reboots != 0 {
		t.Errorf("a refused revert moved things: default %q, reboots %d", def, r2.sys.reboots)
	}
}

// The controls: a real trial, and a version chosen at the menu with the default not moved, are not
// "unconfirmed": keep and revert behave as before for them.
func TestUnconfirmedIsOnlyTheDefaultWithNoTrial(t *testing.T) {
	r := newRig(t)
	r.install(t, "1.1.0", 2)
	r.fw.AddToOrder = true
	r.boot("fw-1.1.0", r.fw.Boot())
	if s, _ := r.u.Status(7, ""); s.State != "on-trial" {
		t.Errorf("a real trial reads %q", s.State)
	}
	if _, ok := r.u.Unconfirmed(); ok {
		t.Error("a real trial is unconfirmed")
	}
	// A menu choice with the default still on the old version.
	r2 := newRig(t)
	r2.install(t, "1.1.0", 2)
	r2.fw.B.Next = ""
	r2.boot("fw-1.1.0", "0001")
	if _, ok := r2.u.Unconfirmed(); ok {
		t.Error("a menu choice with the default unmoved is unconfirmed")
	}
	if err := r2.u.Keep(); !errors.Is(err, ErrNotThroughTrial) {
		t.Errorf("keep: %v", err)
	}
	if err := r2.u.Revert(); !errors.Is(err, ErrNotThroughTrial) {
		t.Errorf("revert: %v", err)
	}
}

// A status read with the key chain warning writes the alarm once, and leaves the file alone on
// every read after, so another program's alarm raised between two reads is never overwritten by a read.
func TestStatusReadDoesNotRewriteAnUnchangedAlarm(t *testing.T) {
	r := newRig(t)
	p := r.u.P
	a := Alarm{Kind: "update-key-chain", Severity: "warning", Detail: "the key chain stops part-way", Time: r.clock}
	if err := p.RaiseUnchanged(a); err != nil {
		t.Fatal(err)
	}
	path := p.state(alarmFile)
	before, _ := os.ReadFile(path)
	// Something else raises an alarm.
	if err := p.Raise(Alarm{Kind: "update-trial", Severity: "error", Detail: "x", Time: r.clock}); err != nil {
		t.Fatal(err)
	}
	mid, _ := os.ReadFile(path)
	later := a
	later.Time = r.clock.Add(time.Minute)
	if err := p.RaiseUnchanged(later); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(mid) || string(mid) == string(before) {
		t.Errorf("the unchanged raise rewrote the file:\n%s", after)
	}
	// Control: a changed detail is written, and keeps the other alarm.
	changed := a
	changed.Detail = "something else"
	if err := p.RaiseUnchanged(changed); err != nil {
		t.Fatal(err)
	}
	al, _ := p.Alarms()
	if len(al) != 2 {
		t.Fatalf("%+v", al)
	}
	for _, x := range al {
		if x.Kind == "update-key-chain" && x.Detail != "something else" {
			t.Errorf("not rewritten: %+v", x)
		}
	}
}

// The unconfirmed alarm goes when the record ends another way, here by a boot of the old version.
func TestUnconfirmedAlarmGoesWhenTheOldVersionBoots(t *testing.T) {
	r := handPending(t)
	ctx := context.Background()
	if _, err := r.u.BootReport(ctx); err != nil {
		t.Fatal(err)
	}
	has := func() bool {
		al, _ := r.u.P.Alarms()
		for _, a := range al {
			if a.Kind == KindUnconfirmed {
				return true
			}
		}
		return false
	}
	if _, err := r.u.Status(7, ""); err != nil || !has() {
		t.Fatalf("control: no alarm while unconfirmed (%v)", err)
	}
	// The default goes back by hand and the old version boots.
	if err := r.z.SetBootfs(bootenv.Dataset("fw-1.0.0")); err != nil {
		t.Fatal(err)
	}
	r.boot("fw-1.0.0", "0001")
	if _, err := r.u.BootReport(ctx); err != nil {
		t.Fatal(err)
	}
	if has() {
		t.Error("the alarm outlived the record")
	}
}

// A power cut after the trial menus were written and before the record was saved leaves TRIAL.EFI
// naming the version. The boot's report, and cancel, put it back; with nothing prepared they write nothing.
func TestAStrayTrialMenuIsPutBack(t *testing.T) {
	trialLine := func(r *rig) string {
		b, err := os.ReadFile(filepath.Join(r.sys.esp, filepath.FromSlash(efi.TrialFile)))
		if err != nil {
			return "" // not written yet
		}
		line, _ := efi.Cmdline(b)
		return line
	}
	for _, via := range []string{"report", "cancel"} {
		r := newRig(t)
		ctx := context.Background()
		if _, err := r.u.Install(ctx, r.release(t, "1.1.0", 2), Options{Prepare: true}); err != nil {
			t.Fatal(err)
		}
		if efi.IsTrialCmdline(trialLine(r)) {
			t.Fatalf("%s: control: the trial's line is there before the menus are written", via)
		}
		if _, err := r.u.writeTrialMenus(bootenv.Dataset("fw-1.1.0"), "", "", 120); err != nil {
			t.Fatal(err)
		}
		if !efi.IsTrialCmdline(trialLine(r)) {
			t.Fatalf("%s: control: the trial menus were not written", via)
		}
		if via == "report" {
			if _, err := r.u.BootReport(ctx); err != nil {
				t.Fatal(err)
			}
		} else if err := r.u.Cancel(); err != nil {
			t.Fatal(err)
		}
		if efi.IsTrialCmdline(trialLine(r)) {
			t.Errorf("%s: TRIAL.EFI still names the version", via)
		}
	}
}

// The trial commits only after its counted checks have passed in several rounds in a row, so a
// socket bound a moment after the first pass is read before the commit; a check that stops passing starts
// the count again.
func TestTrialCommitsAfterTheChecksHoldForSeveralRounds(t *testing.T) {
	r := newRig(t)
	if _, err := r.u.Install(context.Background(), r.release(t, "1.1.0", 2), Options{NoReboot: true}); err != nil {
		t.Fatal(err)
	}
	r.boot("fw-1.1.0", r.fw.Boot())
	calls := 0
	probe := fakeProbe{read: func(b trial.Before) trial.Readings {
		calls++
		x := healthyFor(b)
		if calls == 3 { // one round in which /config is not mounted yet
			x.Mounted["/config"] = false
		}
		return x
	}}
	d, _, err := r.runTrial(t, probe)
	if err != nil || d.Action != trial.ActCommit {
		t.Fatalf("%+v %v", d, err)
	}
	if want := 2 + settleRounds; calls < want {
		t.Errorf("committed after %d readings, wanted at least %d (two, one failing round, then %d passing in a row)", calls, want, settleRounds)
	}
}

// A version an install has prepared is not removed; once the preparation is cancelled it is gone anyway.
func TestRemoveRefusesAPreparedVersion(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.u.Install(ctx, r.release(t, "1.1.0", 2), Options{Prepare: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.u.Remove("fw-1.1.0", bootenv.Dataset("fw-1.0.0")); err == nil || !strings.Contains(err.Error(), "E-UPDATE-BUSY") {
		t.Fatalf("a prepared version was removed: %v", err)
	}
	if !r.z.Exists(bootenv.Dataset("fw-1.1.0")) {
		t.Fatal("the prepared version is gone")
	}
	if err := r.u.Cancel(); err != nil {
		t.Fatal(err)
	}
	// Control: with nothing prepared the refusal is not this one.
	if _, err := r.u.Remove("fw-9.9.9", bootenv.Dataset("fw-1.0.0")); err == nil || strings.Contains(err.Error(), "E-UPDATE-BUSY") {
		t.Errorf("control: %v", err)
	}
}

// A zfs list that fails at the boot's report is not "its boot environment is gone": the record stays
// open and the version keeps its state. The control is a dataset that is really gone, which closes it.
func TestReportDoesNotCallAFailedListGone(t *testing.T) {
	arm := func() *rig {
		r := newRig(t)
		if _, err := r.u.Install(context.Background(), r.release(t, "1.1.0", 2), Options{NoReboot: true}); err != nil {
			t.Fatal(err)
		}
		r.boot("fw-1.1.0", r.fw.Boot())
		r.fw.AddToOrder = true
		r.boot("fw-1.0.0", r.fw.Boot()) // the trial did not commit: the old version is running
		return r
	}
	r := arm()
	r.z.Fail["lookup "+bootenv.Dataset("fw-1.1.0")] = errors.New("zfs list: the pool is busy")
	if _, err := r.u.BootReport(context.Background()); err == nil {
		t.Fatal("a failed read was reported as an answer")
	}
	rec, err := r.u.store().Load()
	if err != nil || rec.Result != "" {
		t.Fatalf("the record was closed or lost: %v %+v", err, rec)
	}
	if st, _ := r.z.Get(bootenv.Dataset("fw-1.1.0"), bootenv.PropTrial); st != bootenv.Pending {
		t.Errorf("the version's state moved to %q", st)
	}
	// The next boot reads it, and the report goes on as it should.
	if _, err := r.u.BootReport(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st, _ := r.z.Get(bootenv.Dataset("fw-1.1.0"), bootenv.PropTrial); st != bootenv.Failed {
		t.Errorf("after a good read the state is %q", st)
	}
	// Control: really gone says so.
	r = arm()
	for _, ds := range []string{bootenv.Config("fw-1.1.0"), bootenv.Dataset("fw-1.1.0")} {
		snaps, _ := r.z.Snapshots(ds)
		for _, sn := range snaps {
			_ = r.z.Destroy(sn)
		}
		if err := r.z.Destroy(ds); err != nil {
			t.Fatalf("control: making %s gone: %v", ds, err)
		}
	}
	o, err := r.u.BootReport(context.Background())
	if err != nil || !strings.Contains(o.Reason, "is gone") {
		t.Errorf("control: %v %q", err, o.Reason)
	}
}

// Found by OS test 56: the arm is a command of its own that takes no acknowledgements, so the degraded-pool
// acknowledgement the install was given has to travel in the preparation, or the trial's record never says the
// pool was acknowledged. The control is the same preparation without it.
func TestArmKnowsTheInstallsDegradedPoolAcknowledgement(t *testing.T) {
	for _, acked := range []bool{true, false} {
		r := newRig(t)
		ctx := context.Background()
		if _, err := r.u.Install(ctx, r.release(t, "1.1.0", 2), Options{Prepare: true}); err != nil {
			t.Fatal(err)
		}
		p, err := r.u.loadPrepared()
		if err != nil || p == nil {
			t.Fatalf("prepared: %v", err)
		}
		p.Rows = append(p.Rows, preflight.Row{Name: "pool", Status: preflight.Warn, Ack: preflight.AckDegraded})
		if acked {
			p.Acks = []string{preflight.AckDegraded}
		}
		if err := r.u.savePrepared(p); err != nil {
			t.Fatal(err)
		}
		if err := r.u.Arm(ctx, Options{NoReboot: true}); err != nil {
			t.Fatal(err)
		}
		rec, err := r.u.store().Load()
		if err != nil {
			t.Fatal(err)
		}
		if rec.Before.PoolDegraded != acked {
			t.Errorf("acknowledged=%v but the record says pool-degraded=%v", acked, rec.Before.PoolDegraded)
		}
	}
}

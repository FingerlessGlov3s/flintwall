package box

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/efi"
	"flintwall.org/flintwall/internal/update/trial"
)

// commitedOnNew installs 1.1.0 and commits it, so the box runs fw-1.1.0 and fw-1.0.0 is a retained version
// with its own config. The control for each test below is that both exist before anything is cancelled.
func commitedOnNew(t *testing.T, r *rig) {
	t.Helper()
	ctx := context.Background()
	if _, err := r.u.Install(ctx, r.release(t, "1.1.0", 2), Options{NoReboot: true}); err != nil {
		t.Fatal(err)
	}
	r.fw.AddToOrder = true
	r.boot("fw-1.1.0", r.fw.Boot())
	if d, _, err := r.runTrial(t, fakeProbe{read: healthyFor}); err != nil || d.Action != "commit" {
		t.Fatalf("%+v %v", d, err)
	}
	for _, n := range []string{"fw-1.0.0", "fw-1.1.0"} {
		if !r.z.Exists(bootenv.Dataset(n)) || !r.z.Exists(bootenv.Config(n)) {
			t.Fatalf("control: %s or its config is missing before anything is cancelled", n)
		}
	}
}

// Cancel discards only what this install made. An activation and a retry arm a version that
// was already on the box, and cancelling them gives it back as it was.
func TestCancelOfAnActivationKeepsTheVersion(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	commitedOnNew(t, r)
	if err := r.u.Activate(ctx, "fw-1.0.0", true, Options{NoReboot: true}); err != nil {
		t.Fatal(err)
	}
	if st, _ := r.z.Get(bootenv.Dataset("fw-1.0.0"), bootenv.PropTrial); st != bootenv.Pending {
		t.Fatalf("armed state %q", st)
	}
	if err := r.u.Cancel(); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	for _, n := range []string{"fw-1.0.0", "fw-1.1.0"} {
		if !r.z.Exists(bootenv.Dataset(n)) || !r.z.Exists(bootenv.Config(n)) {
			t.Errorf("%s or its config is gone after the cancel: %v", n, r.z.Log)
		}
	}
	if st, _ := r.z.Get(bootenv.Dataset("fw-1.0.0"), bootenv.PropTrial); st == bootenv.Pending || st == bootenv.Prepared {
		t.Errorf("fw-1.0.0 is still marked %q", st)
	}
	if p, _ := r.u.loadPrepared(); p != nil {
		t.Errorf("prepared.json is still there: %+v", p)
	}
	if r.fw.B.Next != "" {
		t.Errorf("BootNext %q", r.fw.B.Next)
	}
	// The version can be activated again: nothing was lost.
	if err := r.u.Activate(ctx, "fw-1.0.0", true, Options{NoReboot: true}); err != nil {
		t.Errorf("activating again: %v", err)
	}
}

// The core sends the same cancel when arming fails. Activating while a commit waits for its confirm is
// refused by Arm, and the cancel that follows must not take the version with it.
func TestCancelAfterAFailedArmKeepsTheVersion(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	commitedOnNew(t, r)
	r.core.confirm = true
	err := r.u.Activate(ctx, "fw-1.0.0", true, Options{NoReboot: true})
	if err == nil || !strings.Contains(err.Error(), "confirm") {
		t.Fatalf("activate with a confirm pending: %v", err)
	}
	if err := r.u.Cancel(); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if !r.z.Exists(bootenv.Dataset("fw-1.0.0")) || !r.z.Exists(bootenv.Config("fw-1.0.0")) {
		t.Fatalf("fw-1.0.0 or its config is gone after the cancel: %v", r.z.Log)
	}
	// Control: with the confirm answered the same activation goes through.
	r.core.confirm = false
	if err := r.u.Activate(ctx, "fw-1.0.0", true, Options{NoReboot: true}); err != nil {
		t.Errorf("control: %v", err)
	}
}

// A retry of a failed version put back by a cancel is a failed version again, with its reason.
func TestCancelOfARetryKeepsTheFailedVersion(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.u.Install(ctx, r.release(t, "1.1.0", 2), Options{NoReboot: true}); err != nil {
		t.Fatal(err)
	}
	r.boot("fw-1.1.0", r.fw.Boot())
	_ = r.u.bem().SetState("fw-1.1.0", bootenv.Failed, "the core never answered")
	// The failed trial's record is closed by the boot's report on the old version.
	r.fw.AddToOrder = true
	r.boot("fw-1.0.0", r.fw.Boot())
	_, _ = r.u.BootReport(ctx)
	if st, _ := r.z.Get(bootenv.Dataset("fw-1.1.0"), bootenv.PropTrial); st != bootenv.Failed {
		t.Fatalf("control: state %q", st)
	}
	if err := r.u.Retry(ctx, "fw-1.1.0", Options{NoReboot: true}, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.u.Cancel(); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if !r.z.Exists(bootenv.Dataset("fw-1.1.0")) {
		t.Fatalf("the failed version is gone after the cancel: %v", r.z.Log)
	}
	if st, _ := r.z.Get(bootenv.Dataset("fw-1.1.0"), bootenv.PropTrial); st != bootenv.Failed {
		t.Errorf("state after the cancel %q", st)
	}
	if why, _ := r.z.Get(bootenv.Dataset("fw-1.1.0"), bootenv.PropReason); why == "" {
		t.Error("the reason it failed was lost")
	}
}

// Discard is for a boot environment an install made: it refuses one that has been booted and kept.
func TestDiscardRefusesAKeptVersion(t *testing.T) {
	r := newRig(t)
	commitedOnNew(t, r)
	for _, n := range []string{"fw-1.0.0", "fw-1.1.0"} {
		if err := r.u.bem().Discard(n); err == nil {
			t.Errorf("Discard(%s) went ahead on a committed version", n)
		}
		if !r.z.Exists(bootenv.Dataset(n)) {
			t.Errorf("%s was destroyed", n)
		}
	}
}

// A name whose config dataset is still there (an orphan) is passed over, so the next install of the
// version doesn't fail at the config clone.
func TestNextBootEnvironmentNameSkipsAnOrphanConfig(t *testing.T) {
	r := newRig(t)
	if err := r.z.Create(bootenv.Config("fw-1.1.0"), map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.u.Install(context.Background(), r.release(t, "1.1.0", 2), Options{NoReboot: true}); err != nil {
		t.Fatalf("install over an orphan config: %v", err)
	}
	if !r.z.Exists(bootenv.Dataset("fw-1.1.0-2")) {
		t.Errorf("expected fw-1.1.0-2: %v", r.z.Log)
	}
}

// Power lost after the commit made the new version the default and before the record had its
// result. The next boot is by the normal entry; its report finishes the commit instead of leaving a
// record open that refuses every later update.
func TestBootReportFinishesACommitCutShort(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.u.Install(ctx, r.releaseWith(t, "1.1.0", 2, relOpts{floor: "1.0.5"}), Options{NoReboot: true}); err != nil {
		t.Fatal(err)
	}
	rec, _ := r.u.store().Load()
	r.fw.AddToOrder = true
	r.boot("fw-1.1.0", r.fw.Boot())
	// Only what commitTrial does first: the committing stage saved, then the default moved.
	rec.Reached(trial.StageCommitting, "", r.clock)
	if err := r.u.store().Save(rec); err != nil {
		t.Fatal(err)
	}
	if err := r.u.bem().Commit(rec.BE); err != nil {
		t.Fatal(err)
	}
	// Control: the record is open, and an install is refused.
	if _, err := r.u.Install(ctx, r.release(t, "1.2.0", 3), Options{Check: true}); err == nil {
		t.Fatal("control: an install ran with a record open")
	}
	// The box boots again by the normal entry.
	r.fw.B.Next = ""
	r.boot("fw-1.1.0", "0001")
	o, err := r.u.BootReport(ctx)
	if err != nil {
		t.Fatalf("%+v %v", o, err)
	}
	if _, err := r.u.store().Load(); !errors.Is(err, trial.ErrNoRecord) {
		t.Errorf("the record is still open: %v", err)
	}
	if st, _ := r.z.Get(bootenv.Dataset("fw-1.1.0"), bootenv.PropTrial); st != bootenv.Committed {
		t.Errorf("state %q", st)
	}
	if f, _ := r.u.P.Floor(); f != "1.0.5" {
		t.Errorf("the floor is %q, not the release's", f)
	}
	if r.fw.B.InOrder(rec.Entry) {
		t.Error("the trial entry is still in BootOrder")
	}
	h, _ := r.u.store().History()
	if len(h) != 1 || h[0].Result != trial.ResultCommitted {
		t.Errorf("history %+v", h)
	}
	if _, err := r.u.Install(ctx, r.release(t, "1.2.0", 3), Options{Check: true}); err != nil {
		t.Errorf("an install after the report: %v", err)
	}
}

// Control for the above: a boot that IS the trial, with the default not yet moved, is left alone.
func TestBootReportLeavesARunningTrialAlone(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.install(t, "1.1.0", 2)
	r.fw.AddToOrder = true
	r.boot("fw-1.1.0", r.fw.Boot())
	if o, err := r.u.BootReport(ctx); err != nil || !o.None {
		t.Fatalf("%+v %v", o, err)
	}
	if _, err := r.u.store().Load(); err != nil {
		t.Errorf("the open trial's record was closed: %v", err)
	}
}

// nextSpy reads the open trial record at the moment BootNext is set.
type nextSpy struct {
	*efi.FakeFirmware
	st    trial.Store
	entry string
	seen  bool
}

func (n *nextSpy) SetNext(num string) error {
	if rec, err := n.st.Load(); err == nil && !n.seen {
		n.entry, n.seen = rec.Entry, true
	}
	return n.FakeFirmware.SetNext(num)
}

// The record holds the trial entry's number before BootNext is set, so a boot through the entry
// after a power cut in between is known to be a trial.
func TestRecordNamesTheEntryBeforeBootNextIsSet(t *testing.T) {
	r := newRig(t)
	spy := &nextSpy{FakeFirmware: r.fw, st: r.u.store()}
	r.u.FW = spy
	r.install(t, "1.1.0", 2)
	if !spy.seen {
		t.Fatal("control: BootNext was never set while a record was open")
	}
	if spy.entry == "" {
		t.Error("BootNext was set before the record held the entry's number")
	}
	rec, _ := r.u.store().Load()
	if rec.Entry == "" || rec.Entry != r.fw.B.Next {
		t.Errorf("record entry %q, BootNext %q", rec.Entry, r.fw.B.Next)
	}
}

// The self-test reboots the box, so it says no with a commit waiting for /confirm, as
// /system/reboot does. Control: the same call goes ahead once the confirm is answered.
func TestSelfTestRefusesWithAConfirmPending(t *testing.T) {
	r := newRig(t)
	r.core.confirm = true
	err := r.u.SelfTestStart(context.Background())
	if err == nil || !strings.Contains(err.Error(), "its confirmation") {
		t.Fatalf("self-test with a confirm pending: %v", err)
	}
	if r.sys.reboots != 0 || r.fw.B.Next != "" {
		t.Errorf("it went ahead: reboots %d, BootNext %q", r.sys.reboots, r.fw.B.Next)
	}
	r.core.confirm = false
	if err := r.u.SelfTestStart(context.Background()); err != nil || r.sys.reboots != 1 {
		t.Errorf("control: %v, reboots %d", err, r.sys.reboots)
	}
}

// An install killed while the new image's checks run leaves its boot environment marked
// preparing and mounted, and ZFS can't destroy a mounted dataset. The cancel takes the mounts down and
// discards it, so the next install is not refused. The control is that without the unmount it stays.
func TestCancelAfterAKilledInstallTakesTheMountsDown(t *testing.T) {
	for _, release := range []bool{false, true} {
		r := newRig(t)
		ds := bootenv.Dataset("fw-1.1.0")
		if err := r.z.Create(ds, map[string]string{bootenv.PropTrial: bootenv.Preparing, bootenv.PropFrom: "fw-1.0.0"}); err != nil {
			t.Fatal(err)
		}
		migrate := filepath.Join(r.u.P.Run, "migrate")
		if err := r.z.Mount(ds, migrate); err != nil {
			t.Fatal(err)
		}
		if release {
			r.sys.onRelease = func(bool) { _ = r.z.Unmount(migrate) }
		}
		err := r.u.Cancel()
		if release {
			if err != nil || r.z.Exists(ds) {
				t.Errorf("with the mount taken down: %v, exists %v", err, r.z.Exists(ds))
			}
		} else if err == nil || !r.z.Exists(ds) {
			t.Errorf("control: with the mount left, the cancel should say so: %v, exists %v", err, r.z.Exists(ds))
		}
		if r.sys.released == 0 {
			t.Error("the mounts were not asked to be released")
		}
	}
}

func TestMountsUnderListsTheDeepestFirst(t *testing.T) {
	table := "zroot/ROOT/fw-1.1.0 /run/fw/migrate zfs ro 0 0\ntmpfs /run/fw/migrate/run tmpfs rw 0 0\nzroot/data/config /run/fw/migrate/config zfs rw 0 0\nzroot/x /run/fw/migrated zfs rw 0 0\nzroot/ROOT/fw-1.0.0 / zfs ro 0 0\n"
	got := MountsUnder(table, "/run/fw/migrate", "/run/fw/be")
	if len(got) != 3 || got[2] != "/run/fw/migrate" {
		t.Errorf("%v", got)
	}
	for _, g := range got {
		if g == "/run/fw/migrated" || g == "/" {
			t.Errorf("took %s", g)
		}
	}
}

// A pool member that is not online is named by its path until the box restarts. Its ESP can't
// be written, so it is left out and said, under the degraded-pool acknowledgement, and the rest are used.
func TestDiskStatesReadsTheHealthColumn(t *testing.T) {
	out := "zroot\t30G\t2G\t28G\t-\t-\t0%\t6%\t1.00x\tDEGRADED\t-\n" +
		"  mirror-0\t30G\t2G\t28G\t-\t-\t0%\t6%\t-\tDEGRADED\t-\n" +
		"    /dev/sda2\t30G\t-\t-\t-\t-\t-\t-\t-\tONLINE\t-\n" +
		"    /dev/sdb2\t-\t-\t-\t-\t-\t-\t-\t-\tUNAVAIL\t-\n"
	got := diskStates(out)
	if got["/dev/sdb"] != "UNAVAIL" || got["/dev/sda"] != "" || len(got) != 1 {
		t.Errorf("%v", got)
	}
}

type twoDisks struct {
	*fakeSys
	offline string
}

func (s twoDisks) ESPs() ([]ESPDev, error) {
	return []ESPDev{{Disk: "/dev/sda", Device: "/dev/sda1", Part: 1, Offline: s.offline}, {Disk: "/dev/sdb", Device: "/dev/sdb1", Part: 1}}, nil
}

func TestAnOfflineDisksESPIsLeftOut(t *testing.T) {
	r := newRig(t)
	r.u.Sys = twoDisks{fakeSys: r.sys, offline: "UNAVAIL"}
	// Control: with both online both ESPs are written.
	esps, err := r.u.writeTrialMenus(bootenv.Dataset("fw-1.1.0"), "", "", 120)
	if err != nil || len(esps) != 1 {
		// the rig's one mount point serves every device, so two writes to it are fine; one device is left out
		t.Fatalf("one disk offline: %v %v", esps, err)
	}
	if esps[0].Device != "/dev/sdb1" {
		t.Errorf("wrote %v", esps)
	}
	r.u.Sys = twoDisks{fakeSys: r.sys}
	esps, err = r.u.writeTrialMenus(bootenv.Dataset("fw-1.1.0"), "", "", 120)
	if err != nil || len(esps) != 2 {
		t.Errorf("control, both online: %v %v", esps, err)
	}
	// Every disk offline is a refusal, not a silent success.
	r.u.Sys = allOffline{fakeSys: r.sys}
	if _, err := r.u.writeTrialMenus(bootenv.Dataset("fw-1.1.0"), "", "", 120); err == nil {
		t.Error("no ESP could be written and nothing said so")
	}
}

type allOffline struct{ *fakeSys }

func (s allOffline) ESPs() ([]ESPDev, error) {
	return []ESPDev{{Disk: "/dev/sda", Device: "/dev/sda1", Part: 1, Offline: "FAULTED"}}, nil
}

// What goes wrong after a commit moved the default is an alarm, and a key chain that can't be
// worked out is one. The controls: a clean commit raises nothing, and a readable chain clears the alarm.
func TestACommitThatCouldNotFinishRaisesAnAlarm(t *testing.T) {
	r := newRig(t)
	menu := fakePE("zbm.timeout=5 flintwall.pool=123 i6300esb.heartbeat=120 new")
	if _, err := r.u.Install(context.Background(), r.releaseWith(t, "1.1.0", 2, relOpts{zbm: menu}), Options{NoReboot: true}); err != nil {
		t.Fatal(err)
	}
	p, _ := r.u.loadPrepared()
	if err := os.WriteFile(p.ZBM, []byte("not the menu"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.fw.AddToOrder = true
	r.boot("fw-1.1.0", r.fw.Boot())
	if _, _, err := r.runTrial(t, fakeProbe{read: healthyFor}); err == nil {
		t.Fatal("control: the commit with a menu that does not match reported nothing")
	}
	al, _ := r.u.P.Alarms()
	if len(al) != 1 || al[0].Kind != "update-trial" || al[0].Severity != "warning" || !strings.Contains(al[0].Detail, "boot menu") {
		t.Errorf("alarms %+v", al)
	}
}

func TestACleanCommitRaisesNoAlarm(t *testing.T) {
	r := newRig(t)
	commitedOnNew(t, r)
	if al, _ := r.u.P.Alarms(); len(al) != 0 {
		t.Errorf("alarms %+v", al)
	}
}

func TestKeyChainAlarmFollowsTheChain(t *testing.T) {
	r := newRig(t)
	if _, err := r.u.Status(5, ""); err != nil {
		t.Fatal(err)
	}
	if al, _ := r.u.P.Alarms(); len(al) != 0 {
		t.Fatalf("control: a readable chain raised %+v", al)
	}
	good, _ := os.ReadFile(r.u.P.ImageKeys)
	if err := os.WriteFile(r.u.P.ImageKeys, []byte("this is not a key list\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := r.u.Status(5, ""); err != nil {
		t.Fatal(err)
	}
	al, _ := r.u.P.Alarms()
	if len(al) != 1 || al[0].Kind != "update-key-chain" || al[0].Severity != "error" {
		t.Fatalf("alarms %+v", al)
	}
	if err := os.WriteFile(r.u.P.ImageKeys, good, 0o644); err != nil {
		t.Fatal(err)
	}
	_, _ = r.u.Status(5, "")
	if al, _ := r.u.P.Alarms(); len(al) != 0 {
		t.Errorf("the alarm stayed after the chain read again: %+v", al)
	}
}

// A pending version chosen at the menu, with the pool's default moved to it by hand, is not a commit
// that was cut short: nothing started a commit, so the record has no committing stage. It stays
// pending, with its record open and the floor where it was, until the normal rule commits it (M10's
// audit, item 17; OS test 15). The control is TestBootReportFinishesACommitCutShort, the same state
// with the committing stage recorded.
func TestBootReportLeavesAMenuChosenVersionPending(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.u.Install(ctx, r.releaseWith(t, "1.1.0", 2, relOpts{floor: "1.0.5"}), Options{NoReboot: true}); err != nil {
		t.Fatal(err)
	}
	// What OS test 15 does: BootNext removed, the default set to the pending version, a boot by the
	// normal entry.
	r.fw.B.Next = ""
	if err := r.z.SetBootfs(bootenv.Dataset("fw-1.1.0")); err != nil {
		t.Fatal(err)
	}
	r.boot("fw-1.1.0", "0001")
	if _, err := r.u.IsTrial(); !errors.Is(err, ErrNotThroughTrial) {
		t.Fatalf("control: this boot should be the menu's, not the trial's: %v", err)
	}
	if o, err := r.u.BootReport(ctx); err != nil {
		t.Fatalf("%+v %v", o, err)
	}
	if st, _ := r.z.Get(bootenv.Dataset("fw-1.1.0"), bootenv.PropTrial); st != bootenv.Pending {
		t.Errorf("a version chosen at the menu is %q, not pending", st)
	}
	rec, err := r.u.store().Load()
	if err != nil || rec.Result != "" {
		t.Errorf("the record was closed or given a result: %+v %v", rec, err)
	}
	if f, _ := r.u.P.Floor(); f == "1.0.5" {
		t.Error("the floor rose to the release's without a commit")
	}
	if h, _ := r.u.store().History(); len(h) != 0 {
		t.Errorf("history %+v", h)
	}
}

// The commit moves the default only once the record says the commit started, so a later boot can tell
// a cut commit from a version chosen at the menu. A record that can't be written stops the commit
// before anything moves: the trial ends with the error, nothing hands the watchdog over, and the
// timer reverts the box, as any trial that can't finish does.
func TestCommitStartsOnlyOnceTheRecordSaysSo(t *testing.T) {
	r := newRig(t)
	r.install(t, "1.1.0", 2)
	r.fw.AddToOrder = true
	r.boot("fw-1.1.0", r.fw.Boot())
	// The record's replacement file can't be made: every save from here fails.
	if err := os.Mkdir(filepath.Join(r.u.P.State, "trial.json.tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	d, wd, err := r.runTrial(t, fakeProbe{read: healthyFor})
	if err == nil {
		t.Fatalf("the commit went on with no committing stage saved: %+v", d)
	}
	if b, _ := r.z.Bootfs(); b != bootenv.Dataset("fw-1.0.0") {
		t.Errorf("the default moved to %s", b)
	}
	if st, _ := r.z.Get(bootenv.Dataset("fw-1.1.0"), bootenv.PropTrial); st != bootenv.Pending {
		t.Errorf("state %q", st)
	}
	if wd.handed != 0 {
		t.Error("the watchdog was handed over")
	}
	// Control: with the record writable, the same trial commits.
	r2 := newRig(t)
	r2.install(t, "1.1.0", 2)
	r2.fw.AddToOrder = true
	r2.boot("fw-1.1.0", r2.fw.Boot())
	if d, _, err := r2.runTrial(t, fakeProbe{read: healthyFor}); err != nil || d.Action != trial.ActCommit {
		t.Fatalf("control: %+v %v", d, err)
	}
	if b, _ := r2.z.Bootfs(); b != bootenv.Dataset("fw-1.1.0") {
		t.Errorf("control: bootfs %s", b)
	}
}

// cutZFS runs a hook as soon as the pool's default moves: the moment a power cut would leave the
// record as it was then.
type cutZFS struct {
	bootenv.ZFS
	onBootfs func()
}

func (c cutZFS) SetBootfs(name string) error {
	err := c.ZFS.SetBootfs(name)
	if err == nil && c.onBootfs != nil {
		c.onBootfs()
	}
	return err
}

// The real commit, cut at the moment the default moved: the record as it was on disk then is what the
// next boot finds, and its report finishes the commit. This holds commitTrial to saving its committing
// stage before the default moves, which the report relies on (A-2912).
func TestBootReportFinishesARealCommitCutWhenTheDefaultMoved(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.install(t, "1.1.0", 2)
	r.fw.AddToOrder = true
	r.boot("fw-1.1.0", r.fw.Boot())
	recFile := filepath.Join(r.u.P.State, "trial.json")
	var atCut []byte
	r.u.ZFS = cutZFS{ZFS: r.z, onBootfs: func() { atCut, _ = os.ReadFile(recFile) }}
	if d, _, err := r.runTrial(t, fakeProbe{read: healthyFor}); err != nil || d.Action != trial.ActCommit {
		t.Fatalf("%+v %v", d, err)
	}
	r.u.ZFS = r.z
	if len(atCut) == 0 {
		t.Fatal("no record on disk when the default moved")
	}
	// The power cut: the record is what it was when the default moved, and history has nothing yet.
	if err := os.WriteFile(recFile, atCut, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(r.u.P.State, "history.json"))
	r.boot("fw-1.1.0", "0001")
	if o, err := r.u.BootReport(ctx); err != nil {
		t.Fatalf("%+v %v", o, err)
	}
	if _, err := r.u.store().Load(); !errors.Is(err, trial.ErrNoRecord) {
		t.Errorf("the record is still open: %v", err)
	}
	if h, _ := r.u.store().History(); len(h) != 1 || h[0].Result != trial.ResultCommitted {
		t.Errorf("history %+v", h)
	}
}

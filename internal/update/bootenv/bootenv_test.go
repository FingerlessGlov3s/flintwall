package bootenv

import (
	"errors"
	"strings"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { c.t = c.t.Add(time.Hour); return c.t }

// installed is a pool as the installer leaves it.
func installed(t *testing.T) (*FakeZFS, *Manager) {
	t.Helper()
	z := NewFakeZFS(Pool, Root, Data, Data+"/state", Data+"/log", Dataset("fw-1.0.0"), Config("fw-1.0.0"))
	_ = z.SetBootfs(Dataset("fw-1.0.0"))
	c := &clock{t: time.Date(2026, 11, 7, 0, 0, 0, 0, time.UTC)}
	return z, &Manager{ZFS: z, Now: c.now, MountDir: "/run/flintwall/update/be"}
}

// update makes a boot environment from running as fw-update would, and commits it.
func update(t *testing.T, m *Manager, from, version string, rev int) string {
	t.Helper()
	name, err := m.Create(Spec{Version: version, Counter: 1, Schema: 1, From: from, InstalledBy: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := m.State(name); st != Preparing {
		t.Fatalf("a new boot environment is %q before anything is written", st)
	}
	if err := m.Seal(name); err != nil {
		t.Fatal(err)
	}
	if err := m.CloneConfig(name, from, rev); err != nil {
		t.Fatal(err)
	}
	if err := m.SetState(name, Prepared, ""); err != nil {
		t.Fatal(err)
	}
	if err := m.SetState(name, Pending, ""); err != nil {
		t.Fatal(err)
	}
	if err := m.Commit(name); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestUpdateAndList(t *testing.T) {
	z, m := installed(t)
	name := update(t, m, "fw-1.0.0", "1.1.0", 7)
	if name != "fw-1.1.0" {
		t.Errorf("name %s", name)
	}
	if got, _ := z.Get(Dataset(name), "readonly"); got != "on" {
		t.Error("not read-only")
	}
	if !z.Exists(Dataset(name)+"@image") || !z.Exists(Data+"/state@update-fw-1.1.0") || !z.Exists(Config("fw-1.0.0")+"@update-fw-1.1.0") {
		t.Errorf("snapshots: %v", z.Log)
	}
	if z.Origin(Config(name)) != Config("fw-1.0.0")+"@update-fw-1.1.0" {
		t.Errorf("the config isn't a clone of the running one's: %s", z.Origin(Config(name)))
	}
	if b, _ := z.Bootfs(); b != Dataset(name) {
		t.Errorf("bootfs %s", b)
	}
	// bootfs is set before the mark, and a sync comes last.
	i, j := strings.Index(strings.Join(z.Log, "\n"), "bootfs "+Dataset(name)), strings.Index(strings.Join(z.Log, "\n"), "set "+PropTrial+"=committed")
	if i < 0 || j < 0 || i > j || z.Log[len(z.Log)-1] != "sync" {
		t.Errorf("commit order: %v", z.Log)
	}
	bes, err := m.List(Dataset(name))
	if err != nil {
		t.Fatal(err)
	}
	if len(bes) != 2 || bes[0].Name != name || !bes[0].Running || !bes[0].Default || bes[0].State != Committed ||
		bes[0].ConfigRevision != 7 || bes[0].InstalledBy != "admin" || bes[1].Version != "1.0.0" || len(bes[1].DependentConfigs) != 1 {
		t.Errorf("%+v", bes)
	}
}

func TestNames(t *testing.T) {
	if NextName("1.1.0", []string{"fw-1.0.0"}) != "fw-1.1.0" ||
		NextName("1.1.0", []string{"fw-1.1.0"}) != "fw-1.1.0-2" ||
		NextName("1.1.0", []string{"fw-1.1.0", "fw-1.1.0-2"}) != "fw-1.1.0-3" {
		t.Error("NextName")
	}
	_, m := installed(t)
	n1 := update(t, m, "fw-1.0.0", "1.1.0", 1)
	n2, _ := m.Create(Spec{Version: "1.1.0", From: n1})
	if n2 != "fw-1.1.0-2" {
		t.Errorf("a reinstall collided: %s", n2)
	}
}

// T-UPD-17's unit half: four updates in a row keep three previous versions, and removing the
// oldest promotes the clones that depend on its config, which ZFS would refuse to destroy otherwise.
func TestRetentionPromotes(t *testing.T) {
	z, m := installed(t)
	run := "fw-1.0.0"
	for i, v := range []string{"1.1.0", "1.2.0", "1.3.0", "1.4.0"} {
		run = update(t, m, run, v, 10+i)
	}
	bes, _ := m.List(Dataset(run))
	victims := RetentionVictims(bes, 3)
	if len(victims) != 1 || victims[0].Name != "fw-1.0.0" {
		t.Fatalf("victims: %+v", victims)
	}
	// The control: ZFS refuses to destroy the oldest config directly, as configs are cloned from it.
	if err := z.Destroy(Config("fw-1.0.0")); err == nil {
		t.Fatal("the fake let an origin be destroyed, so this test can't fail")
	}
	plan, err := m.Remove("fw-1.0.0", Dataset(run))
	if err != nil {
		t.Fatalf("%v\n%v", err, plan.Steps)
	}
	if !strings.Contains(strings.Join(plan.Steps, "\n"), "promote "+Config("fw-1.1.0")) {
		t.Errorf("no promote: %v", plan.Steps)
	}
	if z.Exists(Dataset("fw-1.0.0")) || z.Exists(Config("fw-1.0.0")) {
		t.Error("it's still there")
	}
	// Every remaining config is whole, and the chain of clones still holds.
	for _, n := range []string{"fw-1.1.0", "fw-1.2.0", "fw-1.3.0", "fw-1.4.0"} {
		if !z.Exists(Config(n)) || !z.Exists(Dataset(n)) {
			t.Errorf("%s lost", n)
		}
	}
	if o := z.Origin(Config("fw-1.2.0")); o != Config("fw-1.1.0")+"@update-fw-1.2.0" {
		t.Errorf("fw-1.2.0's config's origin: %s", o)
	}
	// The state snapshot made when leaving it went with it.
	if z.Exists(Data + "/state@update-fw-1.1.0") {
		t.Error("the state snapshot of the update from the removed version stayed")
	}
	// Next round: 1.1.0 goes, and so on.
	run = update(t, m, run, "1.5.0", 20)
	bes, _ = m.List(Dataset(run))
	victims = RetentionVictims(bes, 3)
	if len(victims) != 1 || victims[0].Name != "fw-1.1.0" {
		t.Fatalf("second round: %+v", victims)
	}
	if _, err := m.Remove("fw-1.1.0", Dataset(run)); err != nil {
		t.Fatal(err)
	}
	// A pinned one is never a victim, and doesn't count.
	_ = m.Pin("fw-1.2.0", true)
	run = update(t, m, run, "1.6.0", 21)
	bes, _ = m.List(Dataset(run))
	if v := RetentionVictims(bes, 3); len(v) != 0 {
		t.Errorf("three unpinned and one pinned: %+v", v)
	}
	run = update(t, m, run, "1.7.0", 22)
	bes, _ = m.List(Dataset(run))
	victims = RetentionVictims(bes, 3)
	if len(victims) != 1 || victims[0].Name != "fw-1.3.0" {
		t.Errorf("with 1.2.0 pinned: %+v", victims)
	}
}

func TestRemoveRefuses(t *testing.T) {
	_, m := installed(t)
	n := update(t, m, "fw-1.0.0", "1.1.0", 1)
	if _, err := m.Remove(n, Dataset(n)); err == nil || !strings.Contains(err.Error(), "running") {
		t.Errorf("the running one: %v", err)
	}
	if _, err := m.Remove(n, Dataset("fw-1.0.0")); err == nil || !strings.Contains(err.Error(), "default") {
		t.Errorf("the default: %v", err)
	}
	p, _ := m.Create(Spec{Version: "1.2.0", From: n})
	_ = m.Seal(p)
	_ = m.SetState(p, Pending, "")
	if _, err := m.Remove(p, Dataset(n)); err == nil || !strings.Contains(err.Error(), "armed") {
		t.Errorf("armed: %v", err)
	}
	if _, err := m.Remove("fw-9.9.9", Dataset(n)); err == nil {
		t.Error("an unknown one")
	}
}

func TestCleanInterruptedAndDiscard(t *testing.T) {
	z, m := installed(t)
	// A power cut after the config clone, before the mark moved on.
	name, _ := m.Create(Spec{Version: "1.1.0", From: "fw-1.0.0"})
	_ = m.Seal(name)
	_ = m.CloneConfig(name, "fw-1.0.0", 3)
	// One that's whole and prepared stays.
	other, _ := m.Create(Spec{Version: "1.2.0", From: "fw-1.0.0"})
	_ = m.Seal(other)
	_ = m.CloneConfig(other, "fw-1.0.0", 3)
	_ = m.SetState(other, Prepared, "")
	gone, err := m.CleanInterrupted()
	if err != nil || len(gone) != 1 || gone[0] != name {
		t.Fatalf("%v %v", gone, err)
	}
	for _, d := range []string{Dataset(name), Config(name), Config("fw-1.0.0") + "@update-" + name, Data + "/state@update-" + name, Dataset(name) + "@image"} {
		if z.Exists(d) {
			t.Errorf("%s left behind", d)
		}
	}
	if !z.Exists(Dataset(other)) || !z.Exists(Config(other)) {
		t.Error("a prepared one was removed")
	}
	if err := m.Discard(other); err != nil || z.Exists(Dataset(other)) {
		t.Errorf("discard: %v", err)
	}
	// A failure while mounted leaves nothing mounted after a discard.
	name, _ = m.Create(Spec{Version: "1.3.0", From: "fw-1.0.0"})
	if err := m.Discard(name); err != nil || len(z.Mounted()) != 0 || z.Exists(Dataset(name)) {
		t.Errorf("discard while mounted: %v %v", err, z.Mounted())
	}
}

func TestReclone(t *testing.T) {
	z, m := installed(t)
	name, _ := m.Create(Spec{Version: "1.1.0", From: "fw-1.0.0"})
	_ = m.Seal(name)
	_ = m.CloneConfig(name, "fw-1.0.0", 5)
	did, err := m.Reclone(name, "fw-1.0.0", 5)
	if err != nil || did {
		t.Errorf("same revision: %v %v", did, err)
	}
	did, err = m.Reclone(name, "fw-1.0.0", 6)
	if err != nil || !did {
		t.Fatalf("a commit since: %v %v", did, err)
	}
	if v, _ := z.Get(Config(name), PropConfigRev); v != "6" {
		t.Errorf("revision %s", v)
	}
}

func TestFailedAndPinned(t *testing.T) {
	z, m := installed(t)
	n := update(t, m, "fw-1.0.0", "1.1.0", 1)
	_ = z.SetBootfs(Dataset("fw-1.0.0"))
	if err := m.SetState(n, Failed, "health check: core\nnot answering"); err != nil {
		t.Fatal(err)
	}
	bes, _ := m.List(Dataset("fw-1.0.0"))
	if bes[0].State != Failed || bes[0].Reason != "health check: core not answering" {
		t.Errorf("%+v", bes[0])
	}
	// A failed one newer than the running version stays; once the running one is a newer
	// committed version it goes, whatever keep says. The copy with a later committed version is the
	// control that the same entry is a victim.
	if v := RetentionVictims(bes, 0); len(v) != 0 {
		t.Errorf("a failed version newer than the running one was a victim: %+v", v)
	}
	later := append([]BE{{Name: "fw-1.2.0", Running: true, Default: true, State: Committed, Installed: bes[0].Installed.Add(time.Hour)}}, bes...)
	if v := RetentionVictims(later, 3); len(v) != 1 || v[0].Name != n {
		t.Errorf("%+v", v)
	}
	_ = m.Pin(n, true)
	bes, _ = m.List(Dataset("fw-1.0.0"))
	if !bes[0].Pinned || len(RetentionVictims(append([]BE{later[0]}, bes...), 0)) != 0 {
		t.Error("pinned")
	}
}

// Follow-up: removing a boot environment takes the config snapshot it was cloned from with it,
// or installing the same version again fails with "dataset already exists" (OS test 15, a trial
// of a release removed after it failed, then the same release again).
func TestRemoveLeavesNoUpdateSnapshotOnItsParent(t *testing.T) {
	z, m := installed(t)
	n := update(t, m, "fw-1.0.0", "1.1.0", 5)
	// it failed its trial and the box is back on 1.0.0
	if err := m.SetState(n, Failed, "test"); err != nil {
		t.Fatal(err)
	}
	_ = z.SetBootfs(Dataset("fw-1.0.0"))
	if _, err := m.Remove(n, Dataset("fw-1.0.0")); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{Config("fw-1.0.0") + "@update-" + n, Data + "/state@update-" + n} {
		if z.Exists(s) {
			t.Errorf("%s left behind", s)
		}
	}
	// the control: the same version can be prepared again
	again, err := m.Create(Spec{Version: "1.1.0", Counter: 1, Schema: 1, From: "fw-1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	_ = m.Seal(again)
	if err := m.CloneConfig(again, "fw-1.0.0", 5); err != nil {
		t.Fatalf("installing the same version again: %v", err)
	}
}

// The snapshots an update takes of the config and the state dataset are held, so nothing but the
// boot environment code can destroy them; that code can, on a recut, a discard or a removal. The
// control is that a snapshot of something else is not held.
func TestUpdateSnapshotsAreHeldAndTheOwnerCanStillRemoveThem(t *testing.T) {
	z, m := installed(t)
	name, _ := m.Create(Spec{Version: "1.1.0", From: "fw-1.0.0"})
	_ = m.Seal(name)
	if err := m.CloneConfig(name, "fw-1.0.0", 5); err != nil {
		t.Fatal(err)
	}
	cfg, state := Config("fw-1.0.0")+"@"+UpdateSnap(name), Data+"/state@"+UpdateSnap(name)
	for _, s := range []string{cfg, state} {
		if h := z.Holds(s); len(h) != 1 || h[0] != "flintwall-update" {
			t.Errorf("%s: holds %v", s, h)
		}
	}
	if h := z.Holds(Dataset(name) + "@image"); len(h) != 0 {
		t.Errorf("the image snapshot is held by %v", h)
	}
	// Something else's hold stops even the owner: the fake, like zfs, will not destroy a snapshot with a tag it did not put.
	_ = z.Hold(state, "someone-else")
	if err := z.Destroy(state); err == nil {
		t.Error("a snapshot held by another tag was destroyed")
	}
	z.snaps[state].holds = nil
	// A recut destroys and takes the snapshot again, held again.
	if err := m.Recut(name, "fw-1.0.0", 6); err != nil {
		t.Fatalf("recut: %v", err)
	}
	if h := z.Holds(cfg); len(h) != 1 {
		t.Errorf("after a recut: holds %v", h)
	}
	if err := m.Discard(name); err != nil || z.Exists(cfg) {
		t.Errorf("discard: %v, config snapshot left: %v", err, z.Exists(cfg))
	}
}

// frees is what removing a version would free, as ZFS counts it (UPD-REST-5): the dataset's and its config
// clone's, and where the clone has dependents or ZFS cannot say, the dataset's alone. It differs from the
// size where blocks are shared.
func TestListSaysWhatRemovingFrees(t *testing.T) {
	z, m := installed(t)
	name := update(t, m, "fw-1.0.0", "1.1.0", 7)
	z.SetUsed(Dataset(name), 500)
	z.SetUsed(Config(name), 40)
	z.SetFrees(Dataset(name), 120)
	z.SetFrees(Config(name), 30)
	bes, _ := m.List(Dataset(name))
	var cur, old *BE
	for i := range bes {
		if bes[i].Name == name {
			cur = &bes[i]
		} else {
			old = &bes[i]
		}
	}
	if cur == nil || cur.Used != 500 || cur.Frees != 150 {
		t.Fatalf("the new version: used and frees %+v", cur)
	}
	// The old version's config has the new one cloned from it: only its dataset can go, so only that is counted,
	// and ZFS's own refusal for the clone's origin is not an error shown.
	if old == nil || len(old.DependentConfigs) != 1 || old.Frees != old.Used {
		t.Errorf("the older version, whose config has a clone: %+v", old)
	}
	// Control: the size alone would have said 540.
	if cur.Used+cur.ConfigUsed == cur.Frees {
		t.Error("frees is the sum of the sizes, which is what it is not")
	}
}

// A failed version is newer than the good one it was installed from, so counting failed
// versions towards keep-versions pushed the last known-good version out. The expected victims come
// from the policy (keep counts versions that can be gone back to; a failed one goes only once a
// newer version has committed), not from the function.
func TestRetentionKeepsKnownGoodOverFailed(t *testing.T) {
	at := func(d int) time.Time { return time.Date(2026, 11, d, 0, 0, 0, 0, time.UTC) }
	bes := []BE{
		{Name: "fw-1.3.0", Running: true, Default: true, State: Committed, Installed: at(4)},
		{Name: "fw-1.2.0", State: Failed, Installed: at(3)},
		{Name: "fw-1.1.0", State: Failed, Installed: at(2)},
		{Name: "fw-1.0.0", State: Committed, Installed: at(1)},
	}
	names := func(v []BE) string {
		var s []string
		for _, b := range v {
			s = append(s, b.Name)
		}
		return strings.Join(s, ",")
	}
	// keep=1: the one known-good previous version stays; both failed ones, older than the running
	// committed version, go.
	if got := names(RetentionVictims(bes, 1)); got != "fw-1.2.0,fw-1.1.0" {
		t.Errorf("keep=1: victims %q, want the two failed ones and not fw-1.0.0", got)
	}
	// Positive control: with keep=0 the good previous version is a victim too.
	if got := names(RetentionVictims(bes, 0)); got != "fw-1.2.0,fw-1.1.0,fw-1.0.0" {
		t.Errorf("keep=0: victims %q", got)
	}
	// A failed version newer than everything that is good stays, to be looked at: the box is back on
	// the version it was installed from.
	bes2 := []BE{
		{Name: "fw-1.0.0", Running: true, Default: true, State: Committed, Installed: at(1)},
		{Name: "fw-1.1.0", State: Failed, Installed: at(2)},
	}
	if got := names(RetentionVictims(bes2, 0)); got != "" {
		t.Errorf("a failed version after the running one was removed: %q", got)
	}
}

// A retried version's config clone may hold a snapshot of its own (the core's hourly one, taken while the
// version ran): the recut destroys it with the clone, as the lab's retry could not on 2026-11-24. The
// control is that the snapshot is there before and the clone is new after.
func TestRecutDestroysASnapshotTheCloneTookItself(t *testing.T) {
	z, m := installed(t)
	name, _ := m.Create(Spec{Version: "1.1.0", From: "fw-1.0.0"})
	_ = m.Seal(name)
	if err := m.CloneConfig(name, "fw-1.0.0", 5); err != nil {
		t.Fatal(err)
	}
	own := Config(name) + "@fw-hourly-20261124T0800Z"
	if err := z.Snapshot(own); err != nil || !z.Exists(own) {
		t.Fatalf("control: the clone's own snapshot: %v", err)
	}
	if err := m.Recut(name, "fw-1.0.0", 6); err != nil {
		t.Fatalf("recut with a snapshot on the clone: %v", err)
	}
	if z.Exists(own) {
		t.Error("the old clone's snapshot is still there")
	}
	if rev, _ := z.Get(Config(name), PropConfigRev); rev != "6" {
		t.Errorf("the new clone's revision is %q", rev)
	}
}

// A retry on a box that now runs another version than the failed one was installed from: the
// old clone's own snapshot goes, and the new clone is cut from the running config.
func TestRecutFromAnotherVersionThanTheFirstCut(t *testing.T) {
	z, m := installed(t)
	name, _ := m.Create(Spec{Version: "1.1.0", From: "fw-1.0.0"})
	_ = m.Seal(name)
	if err := m.CloneConfig(name, "fw-1.0.0", 5); err != nil {
		t.Fatal(err)
	}
	running, _ := m.Create(Spec{Version: "1.2.0", From: "fw-1.0.0"})
	_ = m.Seal(running)
	if err := m.CloneConfig(running, "fw-1.0.0", 6); err != nil {
		t.Fatal(err)
	}
	oldSnap := Config("fw-1.0.0") + "@" + UpdateSnap(name)
	if !z.Exists(oldSnap) {
		t.Fatal("control: the first cut's snapshot is not there")
	}
	if err := m.Recut(name, running, 7); err != nil {
		t.Fatalf("recut from the running version: %v", err)
	}
	if z.Exists(oldSnap) {
		t.Error("the first cut's snapshot is still there")
	}
	if o := z.Origin(Config(name)); o != Config(running)+"@"+UpdateSnap(name) {
		t.Errorf("the new clone's origin is %s", o)
	}
	// With the running config gone nothing is destroyed.
	if err := m.Recut(name, "fw-9.9.9", 8); err == nil || !z.Exists(Config(name)) {
		t.Errorf("a recut with no config to cut from went ahead: %v", err)
	}
}

// A boot environment with no recorded schema learns it from its manifest once, and the answer is
// written as the property. The control is one that records its own, which is never asked.
func TestListLearnsAnUnrecordedSchema(t *testing.T) {
	z := NewFakeZFS(Pool, Root, Data)
	m := &Manager{ZFS: z, Now: time.Now, MountDir: "/run/be"}
	asked := map[string]int{}
	m.ReadSchema = func(b BE) (int, error) {
		asked[b.Name]++
		if b.Name == "fw-bad" {
			return 0, errors.New("no manifest")
		}
		return 3, nil
	}
	for _, n := range []string{"fw-old", "fw-new", "fw-bad"} {
		if err := z.Create(Dataset(n), map[string]string{PropVersion: strings.TrimPrefix(n, "fw-")}); err != nil {
			t.Fatal(err)
		}
	}
	_ = z.Set(Dataset("fw-new"), map[string]string{PropSchema: "4"})
	for i := 0; i < 2; i++ {
		bes, err := m.List("")
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]int{}
		for _, b := range bes {
			got[b.Name] = b.Schema
		}
		if got["fw-old"] != 3 || got["fw-new"] != 4 || got["fw-bad"] != 0 {
			t.Fatalf("round %d: %v", i, got)
		}
	}
	if asked["fw-new"] != 0 || asked["fw-old"] != 1 {
		t.Fatalf("a recorded schema is not asked, and a learned one once: %v", asked)
	}
}

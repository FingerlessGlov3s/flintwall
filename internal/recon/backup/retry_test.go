package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/upload"
)

// retryRig is a box with local-keep 3 and two targets, each keeping 3, holding the backups of
// revisions 1 to 3.
func retryRig(t *testing.T, extra ...map[string]any) *rig {
	t.Helper()
	targets := []map[string]any{sftpTarget("up", 3), sftpTarget("down", 3)}
	targets = append(targets, extra...)
	r := newRig(t, goodPass, targets...)
	for i := 0; i < 3; i++ {
		if _, err := r.run(); err != nil {
			t.Fatal(err)
		}
		r.advance(time.Hour)
	}
	return r
}

func revsOf(names []string) []int {
	var out []int
	for _, n := range names {
		if p, ok := backup.ParseName(n); ok {
			out = append(out, p.Rev)
		}
	}
	slices.Sort(out)
	return out
}

// While one target is down, the retries push the file the failed run made to it and make nothing
// new: the older backups on the box and at the working target stay. The last step is the
// control: the target comes back and gets the file.
func TestRetryMakesNothingNewAndPrunesNothing(t *testing.T) {
	r := retryRig(t)
	ctx := context.Background()
	r.targets["down"].failPut = errors.New("refused")
	if _, err := r.run(); err == nil {
		t.Fatal("the failing target did not fail the run")
	}
	made := r.made
	localBefore := revsOf(r.local())
	upBefore := revsOf(r.targets["up"].names())
	if !slices.Equal(localBefore, []int{2, 3, 4}) || !slices.Equal(upBefore, []int{2, 3, 4}) {
		t.Fatalf("after the failed run: box %v, working target %v", localBefore, upBefore)
	}
	for i := 0; i < 6; i++ {
		r.now = r.now.Add(2 * time.Minute) // one retry period is a minute
		r.s.schedule(ctx, r.env)
	}
	if r.made != made {
		t.Errorf("the retries made %d new backups", r.made-made)
	}
	if got := revsOf(r.local()); !slices.Equal(got, localBefore) {
		t.Errorf("box: %v, was %v", got, localBefore)
	}
	if got := revsOf(r.targets["up"].names()); !slices.Equal(got, upBefore) {
		t.Errorf("working target: %v, was %v", got, upBefore)
	}
	if got := revsOf(r.targets["down"].names()); !slices.Equal(got, []int{1, 2, 3}) {
		t.Errorf("the failing target holds %v", got)
	}
	if r.targets["down"].contacts < 3 {
		t.Errorf("the failing target was tried %d times", r.targets["down"].contacts)
	}
	// Control: it comes back, and gets the file the failed run made, whole.
	r.targets["down"].failPut = nil
	r.now = r.now.Add(2 * time.Minute)
	r.s.schedule(ctx, r.env)
	if got := revsOf(r.targets["down"].names()); !slices.Equal(got, []int{2, 3, 4}) {
		t.Errorf("after it came back: %v", got)
	}
	if r.made != made {
		t.Error("the retry that worked made a backup")
	}
	if a := r.alerts(); len(a) != 0 {
		t.Errorf("alarms after the retry worked: %v", a)
	}
	c := r.targets["down"].contacts
	r.now = r.now.Add(time.Hour)
	r.s.schedule(ctx, r.env)
	if r.targets["down"].contacts != c {
		t.Error("kept retrying after a success")
	}
}

// A retry of a file the box no longer has makes a backup for the failing target alone, and prunes
// nothing at the box or at the working target.
func TestRetryWithoutTheFileMakesOneForTheFailingTarget(t *testing.T) {
	r := retryRig(t)
	ctx := context.Background()
	r.targets["down"].failPut = errors.New("refused")
	if _, err := r.run(); err == nil {
		t.Fatal("no failure")
	}
	for _, n := range r.local() {
		removeLocal(t, r, n)
	}
	upBefore := revsOf(r.targets["up"].names())
	r.targets["down"].failPut = nil
	r.advance(time.Hour)
	r.now = r.now.Add(2 * time.Minute)
	r.s.schedule(ctx, r.env)
	if got := revsOf(r.targets["up"].names()); !slices.Equal(got, upBefore) {
		t.Errorf("working target: %v, was %v", got, upBefore)
	}
	if len(r.local()) != 0 {
		t.Errorf("a retry for one target kept a copy on the box: %v", r.local())
	}
	if got := revsOf(r.targets["down"].names()); !slices.Equal(got, []int{2, 3, 5}) {
		t.Errorf("the target holds %v", got)
	}
}

// run-now for one target does not cancel what another target is owed.
func TestRunNowForOneTargetKeepsTheOthersRetry(t *testing.T) {
	r := retryRig(t)
	ctx := context.Background()
	r.targets["down"].failPut = errors.New("refused")
	if _, err := r.run(); err == nil {
		t.Fatal("no failure")
	}
	if _, err := r.s.runAll(ctx, r.env, "up", "run-now"); err != nil {
		t.Fatal(err)
	}
	r.s.mu.Lock()
	owed := !r.s.retryAt.IsZero()
	r.s.mu.Unlock()
	if !owed {
		t.Fatal("run-now on the working target cancelled the retry the other is owed")
	}
	// Control: when the failing target works again and is retried, the retry is cleared.
	r.targets["down"].failPut = nil
	r.now = r.now.Add(2 * time.Minute)
	r.s.schedule(ctx, r.env)
	r.s.mu.Lock()
	left := !r.s.retryAt.IsZero()
	r.s.mu.Unlock()
	if left {
		t.Error("the retry stays after every target works")
	}
}

// run-now for a target that is turned off is refused, and makes nothing.
func TestRunNowForADisabledTargetIsRefused(t *testing.T) {
	off := sftpTarget("off", 3)
	off["push"] = false
	r := retryRig(t, off)
	made := r.made
	_, err := r.s.runAll(context.Background(), r.env, "off", "run-now")
	if err == nil || !strings.Contains(err.Error(), "off") {
		t.Fatalf("%v", err)
	}
	if r.made != made || r.targets["off"].contacts != 0 {
		t.Errorf("made %d, contacts %d", r.made-made, r.targets["off"].contacts)
	}
	// Control: the same call for an enabled target works.
	if _, err := r.s.runAll(context.Background(), r.env, "up", "run-now"); err != nil {
		t.Fatal(err)
	}
}

// A core that restarts after a failed push still retries it.
func TestRetrySurvivesARestart(t *testing.T) {
	r := retryRig(t)
	ctx := context.Background()
	r.targets["down"].failPut = errors.New("refused")
	if _, err := r.run(); err == nil {
		t.Fatal("no failure")
	}
	r.targets["down"].failPut = nil
	again := New(r.s.o)
	r.s = again
	r.now = r.now.Add(2 * time.Minute)
	again.schedule(ctx, r.env) // the first call loads the saved status
	r.now = r.now.Add(2 * time.Minute)
	again.schedule(ctx, r.env)
	if got := revsOf(r.targets["down"].names()); !slices.Equal(got, []int{2, 3, 4}) {
		t.Errorf("after a restart: %v", got)
	}
	// Control: a restart with nothing owed retries nothing.
	r2 := retryRig(t)
	c := r2.targets["down"].contacts
	r2.s = New(r2.s.o)
	r2.now = r2.now.Add(10 * time.Minute)
	r2.s.schedule(ctx, r2.env)
	if r2.targets["down"].contacts != c {
		t.Error("a restart with nothing owed made a retry")
	}
}

func removeLocal(t *testing.T, r *rig, name string) {
	t.Helper()
	if err := removeFile(r.s.o.Dir, name); err != nil {
		t.Fatal(err)
	}
}

func removeFile(dir, name string) error { return os.Remove(filepath.Join(dir, name)) }

// A-3181: measured: a run for one target whose push fails kept no file, so each retry made
// a whole backup, volumes included, for as long as the target stayed down. Counted here over three
// retries: before the fix, three more backups; now the file is kept and sent again, and none is made.
// The file goes once its push works, so a run for one target still leaves no copy on the box. The
// control is the working target's run-now, which keeps nothing and owes nothing.
func TestARunForOneTargetIsResentNotMadeAgain(t *testing.T) {
	r := retryRig(t)
	ctx := context.Background()
	localBefore := r.local()
	r.targets["down"].failPut = errors.New("refused")
	if _, err := r.s.runAll(ctx, r.env, "down", "run-now"); err == nil {
		t.Fatal("the failing target did not fail the run")
	}
	made := r.made
	for i := 0; i < 3; i++ {
		r.now = r.now.Add(2 * time.Minute) // one retry period is a minute
		r.s.schedule(ctx, r.env)
	}
	t.Logf("backups made by three retries: %d", r.made-made)
	if r.made != made {
		t.Errorf("three retries made %d whole backups, want none: the failed run's file is sent again", r.made-made)
	}
	if r.targets["down"].contacts < 4 {
		t.Errorf("the failing target was tried %d times", r.targets["down"].contacts)
	}
	// It comes back: the file arrives, and the box holds no copy of a run for one target.
	r.targets["down"].failPut = nil
	r.now = r.now.Add(2 * time.Minute)
	r.s.schedule(ctx, r.env)
	if got := revsOf(r.targets["down"].names()); len(got) == 0 || got[len(got)-1] != 4 {
		t.Errorf("the target holds %v, want the failed run's revision 4 at the end", got)
	}
	if got := r.local(); !slices.Equal(got, localBefore) {
		t.Errorf("the box holds %v after the push worked, was %v", got, localBefore)
	}
	r.s.mu.Lock()
	owed := !r.s.retryAt.IsZero()
	r.s.mu.Unlock()
	if owed {
		t.Error("still retrying after the push worked")
	}
	// Control: run-now for the working target keeps nothing on the box.
	if _, err := r.s.runAll(ctx, r.env, "up", "run-now"); err != nil {
		t.Fatal(err)
	}
	if got := r.local(); !slices.Equal(got, localBefore) {
		t.Errorf("control: a run for one target left %v on the box, was %v", got, localBefore)
	}
}

// A-3440: the file kept for one target's retry is the box's one file for that target. A second
// run-now on a target that is down, a full run that reaches it, and the target being removed each leave
// no file behind. The control is the first failed run, which keeps its file for the retries.
func TestAFileKeptForOneTargetIsNotLeftBehind(t *testing.T) {
	ctx := context.Background()
	count := func(r *rig) int { return len(r.local()) }
	t.Run("run-now twice", func(t *testing.T) {
		r := retryRig(t)
		base := count(r)
		r.targets["down"].failPut = errors.New("refused")
		if _, err := r.s.runAll(ctx, r.env, "down", "run-now"); err == nil {
			t.Fatal("no failure")
		}
		if got := count(r); got != base+1 {
			t.Fatalf("control: the first failed run keeps one file: %d files, was %d", got, base)
		}
		r.advance(time.Hour)
		for i := 0; i < 2; i++ {
			if _, err := r.s.runAll(ctx, r.env, "down", "run-now"); err == nil {
				t.Fatal("no failure")
			}
		}
		if got := count(r); got != base+1 {
			t.Errorf("%d files on the box after three failed run-now, want %d: one kept for the target", got, base+1)
		}
	})
	t.Run("a full run reaches the target", func(t *testing.T) {
		r := retryRig(t)
		r.targets["down"].failPut = errors.New("refused")
		if _, err := r.s.runAll(ctx, r.env, "down", "run-now"); err == nil {
			t.Fatal("no failure")
		}
		r.targets["down"].failPut = nil
		r.advance(time.Hour)
		if _, err := r.run(); err != nil {
			t.Fatal(err)
		}
		for _, n := range r.local() {
			if p, _ := backup.ParseName(n); p.Rev == 4 {
				t.Errorf("the kept file of revision 4 is still on the box: %v", r.local())
			}
		}
	})
	t.Run("the target is removed", func(t *testing.T) {
		r := retryRig(t)
		base := count(r)
		r.targets["down"].failPut = errors.New("refused")
		if _, err := r.s.runAll(ctx, r.env, "down", "run-now"); err == nil {
			t.Fatal("no failure")
		}
		b := r.cfg.Edit()
		b.Delete(system.BackupTargetPath, "01J00000000000000000000001")
		r.cfg = b.Done()
		r.now = r.now.Add(2 * time.Minute)
		r.s.schedule(ctx, r.env)
		if got := count(r); got != base {
			t.Errorf("%d files on the box after the target was removed, want %d", got, base)
		}
	})
}

// A-4092: the sweep of a kept file whose target was removed runs at every look of the
// schedule, not only in a retry that is due: a retry that a run in between cleared never swept it. The
// clock is not moved past the retry time, so only the look can do it; the control is the same state
// with the target still there, which keeps its file.
func TestAKeptFileOfARemovedTargetGoesAtTheNextLook(t *testing.T) {
	ctx := context.Background()
	r := retryRig(t)
	base := len(r.local())
	r.targets["down"].failPut = errors.New("refused")
	if _, err := r.s.runAll(ctx, r.env, "down", "run-now"); err == nil {
		t.Fatal("no failure")
	}
	r.s.mu.Lock()
	r.s.retryAt = time.Time{} // a full run in between cleared the retry
	r.s.mu.Unlock()
	r.s.schedule(ctx, r.env)
	if got := len(r.local()); got != base+1 {
		t.Fatalf("control: the target is still there and its file went: %d files, want %d", got, base+1)
	}
	b := r.cfg.Edit()
	b.Delete(system.BackupTargetPath, "01J00000000000000000000001")
	r.cfg = b.Done()
	r.s.schedule(ctx, r.env)
	if got := len(r.local()); got != base {
		t.Errorf("%d files on the box after the target was removed and the schedule looked, want %d", got, base)
	}
}

// A-4092: an upload is held to the name rule the box's own actions use, to the free space a
// backup needs, and a part file that has been still for a day is swept. Each refusal has its acceptance
// beside it.
func TestABackupUploadIsHeldToTheBoxsRulesAndItsPartsSwept(t *testing.T) {
	r := retryRig(t)
	long := strings.Repeat("a", 202) + backup.Suffix // 208 characters: the upload's own rule takes it, delete's does not
	if _, err := r.s.up.Receive(upChunk(long, 0, "x", false), nil); err == nil || !strings.Contains(err.Error(), "must be a backup file's name") {
		t.Errorf("a name delete would refuse was taken: %v", err)
	}
	// The control: the longest name the box's rule takes passes the name check (it then fails on the header).
	ok := strings.Repeat("a", 201) + backup.Suffix // 207, the longest name the box's rule takes
	if err := checkFile(ok); err != nil {
		t.Fatal(err)
	}
	if _, err := r.s.up.Receive(upChunk(ok, 0, "x", false), nil); err != nil && strings.Contains(err.Error(), "must be a backup file's name") {
		t.Errorf("a name the box's rule takes was refused for its name: %v", err)
	}
	// Room.
	r.s.o.FreeSpace = func(string) (int64, error) { return 1 << 20, nil }
	if _, err := r.s.up.Receive(upChunk("b"+backup.Suffix, 0, "x", false), nil); err == nil || !strings.Contains(err.Error(), "E-BACKUP-4") {
		t.Errorf("an upload with no room was taken: %v", err)
	}
	r.s.o.FreeSpace = func(string) (int64, error) { return 1 << 40, nil }
	if _, err := r.s.up.Receive(upChunk("b"+backup.Suffix, 0, "x", false), nil); err != nil && strings.Contains(err.Error(), "E-BACKUP-4") {
		t.Errorf("an upload with room was refused for room: %v", err)
	}
	// The sweep: a part file still for a day goes, a fresh one stays.
	dir := r.s.o.Dir
	stale := filepath.Join(dir, ".upload-old"+backup.Suffix+".part")
	fresh := filepath.Join(dir, ".upload-new"+backup.Suffix+".part")
	for _, p := range []string{stale, fresh} {
		if err := os.WriteFile(p, []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	r.s.sweepParts(time.Now())
	if _, err := os.Stat(stale); err == nil {
		t.Error("a part file still for a day was kept")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Errorf("a fresh part file was swept: %v", err)
	}
}

func upChunk(name string, off int64, data string, done bool) upload.Chunk {
	return upload.Chunk{Name: name, Offset: off, Data: []byte(data), Done: done}
}

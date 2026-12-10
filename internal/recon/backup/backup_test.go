package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/backup/dataset"
	"flintwall.org/flintwall/internal/backup/remote"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
)

type memSecrets map[string][]byte

func (m memSecrets) Get(ref string) ([]byte, error) {
	if v, ok := m[ref]; ok {
		return v, nil
	}
	return nil, fmt.Errorf("no %s", ref)
}

// fakeTarget is a directory in memory. A target can be told to fail, or to store less than it was
// given, so the checks that catch those have something to catch.
type fakeTarget struct {
	mu       sync.Mutex
	files    map[string][]byte
	failPut  error
	truncate bool
	failDel  error
	contacts int
}

func (f *fakeTarget) Put(_ context.Context, name string, r io.Reader, size int64) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if int64(len(data)) != size {
		return fmt.Errorf("%s: %d bytes given for a size of %d", name, len(data), size)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.contacts++
	if f.failPut != nil {
		return f.failPut
	}
	// As the real targets do, a name that is taken is refused, not replaced.
	if _, ok := f.files[name]; ok {
		return fmt.Errorf("%s: %w", name, fs.ErrExist)
	}
	if f.truncate {
		data = data[:len(data)/2]
	}
	f.files[name] = append([]byte{}, data...)
	return nil
}
func (f *fakeTarget) List(context.Context) ([]remote.Object, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []remote.Object
	for n, d := range f.files {
		out = append(out, remote.Object{Name: n, Size: int64(len(d))})
	}
	return out, nil
}
func (f *fakeTarget) Get(_ context.Context, name string) (io.ReadCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if d, ok := f.files[name]; ok {
		return io.NopCloser(bytes.NewReader(d)), nil
	}
	return nil, fs.ErrNotExist
}
func (f *fakeTarget) Delete(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failDel != nil {
		return f.failDel
	}
	delete(f.files, name)
	return nil
}
func (f *fakeTarget) Close() error { return nil }
func (f *fakeTarget) names() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for n := range f.files {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

type rig struct {
	t       *testing.T
	s       *Subsystem
	env     *recon.ActionEnv
	sec     memSecrets
	cfg     *schema.Config
	targets map[string]*fakeTarget
	now     time.Time
	rev     int
	made    int
	mkErr   error
	recons  int
}

func (r *rig) clock() time.Time { return r.now }

func newRig(t *testing.T, bak map[string]any, targets ...map[string]any) *rig {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, sec: memSecrets{}, targets: map[string]*fakeTarget{}, now: time.Date(2026, 11, 6, 3, 0, 0, 0, time.UTC), rev: 1}
	b := schema.EmptyConfig().Edit()
	put := func(path, id string, fields map[string]any) {
		o := reg.Object(path)
		row := schema.NewRow(id, "")
		for k, v := range fields {
			f := o.Field(k)
			if f.Secret() {
				ref := schema.SecretRefPrefix + schema.NewID()
				r.sec[ref] = []byte(v.(string))
				v = ref
			}
			val, err := f.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", path, k, err)
			}
			row = row.With(k, val)
		}
		b.Put(path, row)
	}
	put(system.BackupPath, schema.SingletonID, bak)
	for i, tf := range targets {
		put(system.BackupTargetPath, fmt.Sprintf("01J00000000000000000000%03d", i), tf)
		r.targets[tf["name"].(string)] = &fakeTarget{files: map[string][]byte{}}
	}
	r.cfg = b.Done()
	r.s = New(Options{Dir: filepath.Join(t.TempDir(), "backups"), Secrets: r.sec, Now: r.clock, Retry: time.Minute,
		Open: func(_ context.Context, row schema.EffRow) (remote.Target, error) {
			return r.targets[row.Get("name").Str()], nil
		}})
	r.env = &recon.ActionEnv{
		Running: func() *schema.Effective { return &schema.Effective{Registry: reg, Config: r.cfg, Running: true} },
		Reconcile: func(context.Context, string) error {
			r.recons++
			return nil
		},
		MakeBackup: func(w io.Writer, pass string, secrets bool, datasets []backup.DatasetImage, send func(int, io.Writer) error) (backup.Header, error) {
			if r.mkErr != nil {
				return backup.Header{}, r.mkErr
			}
			r.made++
			h := backup.Header{Box: "edge", Revision: r.rev, Time: r.now, HasSecrets: secrets, SchemaVersion: 1}
			p := backup.Payload{Config: []byte(`{"format":"flintwall-config","objects":{}}`), Datasets: datasets}
			if len(datasets) == 0 {
				data, err := backup.Seal(h, p, pass)
				if err == nil {
					_, err = w.Write(data)
				}
				return h, err
			}
			bw, h, err := backup.NewWriter(w, h, p, pass)
			if err != nil {
				return h, err
			}
			for i := range datasets {
				if _, err := bw.Volume(func(vw io.Writer) error { return send(i, vw) }); err != nil {
					return h, err
				}
			}
			return h, bw.Close()
		},
	}
	return r
}

// advance moves the clock and the revision on, as a day of commits would.
func (r *rig) advance(d time.Duration) { r.now = r.now.Add(d); r.rev++ }

func (r *rig) run() (map[string]any, error) {
	return r.s.runAll(context.Background(), r.env, "", "run-now")
}

func (r *rig) alerts() map[string]string {
	e := r.env.Running()
	d, err := r.s.Desired(e)
	if err != nil {
		r.t.Fatal(err)
	}
	out := map[string]string{}
	for _, a := range r.s.Alerts(context.Background(), d) {
		out[a.Kind] = a.Detail
	}
	return out
}

func (r *rig) status(path, name string) map[string]any {
	e := r.env.Running()
	for _, row := range e.Rows(path) {
		if path == system.BackupPath || row.Get("name").Str() == name {
			st, err := r.s.Status(context.Background(), row)
			if err != nil {
				r.t.Fatal(err)
			}
			return st
		}
	}
	r.t.Fatalf("no row %s %s", path, name)
	return nil
}

func (r *rig) local() []string {
	ents, _ := os.ReadDir(r.s.o.Dir)
	var out []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), backup.Suffix) && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
	}
	return out
}

var goodPass = map[string]any{"passphrase": "correct horse battery", "local-keep": 3}

func sftpTarget(name string, keep int) map[string]any {
	return map[string]any{"name": name, "type": "sftp", "keep": keep}
}

func TestRunKeepsLocalAndPrunesTargetsOwnFilesOnly(t *testing.T) {
	r := newRig(t, goodPass, sftpTarget("offsite", 2))
	tg := r.targets["offsite"]
	// Files that aren't this box's: another box's backup, and something else. They must survive.
	other := backup.Name("other", 7, r.now.Add(-100*24*time.Hour))
	tg.files[other] = []byte("theirs")
	tg.files["notes.txt"] = []byte("mine to leave")
	old := backup.Name("edge", 0, r.now.Add(-200*24*time.Hour))
	tg.files[old] = []byte("an older backup of ours")
	var newest string
	for i := 0; i < 5; i++ {
		res, err := r.run()
		if err != nil {
			t.Fatal(err)
		}
		newest = res["file"].(string)
		r.advance(24 * time.Hour)
	}
	if got := len(r.local()); got != 3 {
		t.Errorf("local-keep 3 left %d: %v", got, r.local())
	}
	names := tg.names()
	own := 0
	for _, n := range names {
		if p, ok := backup.ParseName(n); ok && p.Box == "edge" {
			own++
		}
	}
	if own != 2 {
		t.Errorf("keep 2 left %d of ours: %v", own, names)
	}
	if !slices.Contains(names, other) || !slices.Contains(names, "notes.txt") {
		t.Errorf("a file that isn't ours was removed: %v", names)
	}
	if slices.Contains(names, old) {
		t.Error("our older file was kept, so retention isn't pruning (the control for the check above)")
	}
	st := r.status(system.BackupTargetPath, "offsite")
	if st["state"] != "ok" || st["files"] != 2 {
		t.Errorf("%v", st)
	}
	// The newest is there, and it opens with the passphrase.
	if p, ok := backup.ParseName(newest); !ok || p.Rev != 5 || !p.Time.Equal(r.now.Add(-24*time.Hour)) {
		t.Errorf("the last run's file is %s", newest)
	}
	if st["last-file"] != newest {
		t.Errorf("last-file %v, want %s", st["last-file"], newest)
	}
	data, err := remote.GetBytes(context.Background(), tg, newest, 1<<30)
	if err != nil {
		t.Fatalf("%s: %v (have %v)", newest, err, names)
	}
	if _, _, err := backup.Open(data, "correct horse battery"); err != nil {
		t.Error(err)
	}
}

// Two backups in the same second at the same revision, as a scheduled run and one after a commit
// can be, both survive on the box and at the target: neither takes the other's name. The control
// is a third run with keeps of 2, which does remove one, so the counts could have seen a loss.
func TestTwoBackupsInOneSecondBothSurvive(t *testing.T) {
	r := newRig(t, map[string]any{"passphrase": "correct horse battery", "local-keep": 2}, sftpTarget("a", 2))
	tg := r.targets["a"]
	var files []string
	for i := 0; i < 2; i++ {
		res, err := r.run() // the clock and the revision stay where they are
		if err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
		files = append(files, res["file"].(string))
	}
	if files[0] == files[1] {
		t.Fatalf("both runs named their file %s", files[0])
	}
	for _, f := range files {
		if p, ok := backup.ParseName(f); !ok || p.Rev != r.rev || !p.Time.Equal(r.now) {
			t.Errorf("%s is not named for the same revision and time", f)
		}
		if !slices.Contains(r.local(), f) {
			t.Errorf("%s is not on the box: %v", f, r.local())
		}
		data, err := remote.GetBytes(context.Background(), tg, f, 1<<30)
		if err != nil {
			t.Errorf("%s is not at the target: %v", f, tg.names())
			continue
		}
		if _, _, err := backup.Open(data, "correct horse battery"); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	if st := r.status(system.BackupTargetPath, "a"); st["files"] != 2 || st["pruned"] != 0 {
		t.Errorf("status %v", st)
	}
	if al := r.alerts(); len(al) != 0 {
		t.Errorf("alerts %v", al)
	}
	if _, err := r.run(); err != nil {
		t.Fatal(err)
	}
	if len(r.local()) != 2 || len(tg.names()) != 2 {
		t.Errorf("control: a third run with keeps of 2 left %v on the box and %v at the target", r.local(), tg.names())
	}
}

// A run with the clock wrong. Three days of runs with a right clock, then the clock dies
// (1970) and a commit is made: by time, the new backup was the oldest and the first deleted, on the
// box and at the target. Now nothing is deleted anywhere, the new file is kept, and an alarm on each
// says why. When the clock is right again and the 1970 file removed, retention runs and the alarm
// clears: the control.
func TestAWrongClockHoldsRetentionWithAnAlarm(t *testing.T) {
	r := newRig(t, map[string]any{"passphrase": "correct horse battery", "local-keep": 2}, sftpTarget("a", 2))
	tg := r.targets["a"]
	for i := 0; i < 3; i++ {
		if _, err := r.run(); err != nil {
			t.Fatal(err)
		}
		r.advance(24 * time.Hour)
	}
	beforeLocal, beforeTarget := r.local(), tg.names()
	if len(beforeLocal) != 2 || len(tg.names()) != 2 {
		t.Fatalf("control: keeps of 2 left %v and %v", beforeLocal, tg.names())
	}
	good := r.now
	r.now = time.Unix(0, 0).UTC()
	res, err := r.run()
	if err != nil {
		t.Fatal(err)
	}
	dead := res["file"].(string)
	if !slices.Contains(r.local(), dead) || !slices.Contains(tg.names(), dead) {
		t.Errorf("the backup made with a dead clock was deleted: box %v, target %v", r.local(), tg.names())
	}
	for _, n := range append(beforeLocal, beforeTarget...) {
		if !slices.Contains(append(r.local(), tg.names()...), n) {
			t.Errorf("%s was deleted while the clock was wrong", n)
		}
	}
	al := r.alerts()
	if !strings.Contains(al["backup-prune-held"], dead) || !strings.Contains(al["backup-prune-held:a"], dead) {
		t.Errorf("no alarm names the file: %v", al)
	}
	if al["backup-failed"] != "" || al["backup-target-failed:a"] != "" {
		t.Errorf("a held retention isn't a failed backup: %v", al)
	}
	// Put right: the clock is back, the wrong file is removed by hand, and the next run prunes.
	r.now = good
	os.Remove(filepath.Join(r.s.o.Dir, dead))
	tg.Delete(context.Background(), dead)
	r.advance(24 * time.Hour)
	if _, err := r.run(); err != nil {
		t.Fatal(err)
	}
	if len(r.local()) != 2 || len(tg.names()) != 2 {
		t.Errorf("control: retention after the fix left %v and %v", r.local(), tg.names())
	}
	if al := r.alerts(); al["backup-prune-held"] != "" || al["backup-prune-held:a"] != "" {
		t.Errorf("the alarm stayed after retention ran: %v", al)
	}
}

// A file on the box under the name a backup is given is never replaced: the write fails and the
// file stays whole. The first write to the name is the control.
func TestAnExistingFileIsNeverReplaced(t *testing.T) {
	r := newRig(t, goodPass, sftpTarget("a", 5))
	if _, err := r.s.dir(); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(r.s.o.Dir, backup.Name("edge", 1, r.now))
	tmp := func(data string) string {
		p := filepath.Join(r.s.o.Dir, ".making-"+data+backup.Suffix)
		os.WriteFile(p, []byte(data), 0o600)
		return p
	}
	if err := placeNew(tmp("first"), name); err != nil {
		t.Fatalf("control: %v", err)
	}
	second := tmp("second")
	if err := placeNew(second, name); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a second file under %s: %v", name, err)
	}
	if got, _ := os.ReadFile(name); string(got) != "first" {
		t.Errorf("the file holds %q", got)
	}
}

func TestFailureRaisesAnAlarmAndSuccessClearsIt(t *testing.T) {
	r := newRig(t, goodPass, sftpTarget("a", 5), sftpTarget("b", 5))
	if _, err := r.run(); err != nil || len(r.alerts()) != 0 {
		t.Fatalf("a first good run: %v %v", err, r.alerts())
	}
	r.targets["b"].failPut = errors.New("connection refused")
	r.advance(time.Hour)
	before := r.recons
	if _, err := r.run(); err == nil || !strings.Contains(err.Error(), "b") {
		t.Fatalf("a run with b down: %v", err)
	}
	al := r.alerts()
	if len(al) != 1 || !strings.Contains(al["backup-target-failed:b"], "connection refused") {
		t.Fatalf("alerts %v", al)
	}
	if st := r.status(system.BackupTargetPath, "b"); st["state"] != "failed" || !strings.Contains(st["last-error"].(string), "refused") {
		t.Errorf("%v", st)
	}
	// a was still reached and its status is its own.
	if st := r.status(system.BackupTargetPath, "a"); st["state"] != "ok" {
		t.Errorf("a: %v", st)
	}
	if res := r.status(system.BackupPath, ""); !strings.HasPrefix(res["last-result"].(string), "failed") {
		t.Errorf("last-result %v", res["last-result"])
	}
	if r.recons == before {
		t.Error("the engine wasn't asked to refresh its alarms")
	}
	// It comes back: the alarm clears, and the backup that follows is the newest at b.
	r.targets["b"].failPut = nil
	r.advance(time.Hour)
	if _, err := r.run(); err != nil {
		t.Fatal(err)
	}
	if al := r.alerts(); len(al) != 0 {
		t.Errorf("alarm didn't clear: %v", al)
	}
	if st := r.status(system.BackupTargetPath, "b"); st["state"] != "ok" || st["last-error"] != "" {
		t.Errorf("%v", st)
	}
	if res := r.status(system.BackupPath, ""); res["last-result"] != "ok" {
		t.Errorf("last-result %v", res["last-result"])
	}
}

func TestPruneFailureIsAFailure(t *testing.T) {
	r := newRig(t, goodPass, sftpTarget("a", 1))
	for i := 0; i < 3; i++ {
		r.run()
		r.advance(time.Hour)
	}
	r.targets["a"].failDel = errors.New("permission denied")
	if _, err := r.run(); err == nil {
		t.Fatal("a target that can't remove old files passed")
	}
	if !strings.Contains(r.alerts()["backup-target-failed:a"], "permission denied") {
		t.Errorf("%v", r.alerts())
	}
}

func TestPushIsVerifiedBySize(t *testing.T) {
	r := newRig(t, goodPass, sftpTarget("a", 5))
	if _, err := r.run(); err != nil {
		t.Fatalf("the honest target: %v", err)
	}
	r.targets["a"].truncate = true
	r.advance(time.Hour)
	if _, err := r.run(); err == nil || !strings.Contains(r.alerts()["backup-target-failed:a"], "bytes") {
		t.Fatalf("a target that kept half the file passed: %v", err)
	}
	if len(r.alerts()) != 1 {
		t.Errorf("%v", r.alerts())
	}
}

func TestLocalFailureAndNoPassphrase(t *testing.T) {
	r := newRig(t, goodPass, sftpTarget("a", 5))
	r.mkErr = errors.New("the secret store is locked")
	if _, err := r.run(); err == nil {
		t.Fatal("a failed backup passed")
	}
	if !strings.Contains(r.alerts()["backup-failed"], "locked") {
		t.Errorf("%v", r.alerts())
	}
	if r.targets["a"].contacts != 0 {
		t.Error("a target was pushed to with no backup")
	}
	r.mkErr = nil
	if _, err := r.run(); err != nil || len(r.alerts()) != 0 {
		t.Errorf("recovery: %v %v", err, r.alerts())
	}
	// No passphrase set.
	r2 := newRig(t, map[string]any{"local-keep": 3}, sftpTarget("a", 5))
	if _, err := r2.run(); err == nil || !strings.Contains(err.Error(), "passphrase") {
		t.Errorf("no passphrase: %v", err)
	}
	if r2.made != 0 {
		t.Error("a backup was made with no passphrase")
	}
}

func TestDisabledTargetIsNotContacted(t *testing.T) {
	off := sftpTarget("off", 5)
	off["push"] = false
	r := newRig(t, goodPass, sftpTarget("on", 5), off)
	if _, err := r.run(); err != nil {
		t.Fatal(err)
	}
	if r.targets["on"].contacts == 0 {
		t.Error("the enabled target wasn't pushed to (control)")
	}
	if r.targets["off"].contacts != 0 {
		t.Error("a target that is off was contacted")
	}
	if st := r.status(system.BackupTargetPath, "off"); st["state"] != "off" {
		t.Errorf("%v", st)
	}
}

func TestNextRun(t *testing.T) {
	at := func(d, h, m int) time.Time { return time.Date(2026, 11, d, h, m, 0, 0, time.UTC) }
	for _, c := range []struct {
		after    time.Time
		interval string
		hhmm     string
		want     time.Time
	}{
		{at(6, 2, 0), "1d", "03:00", at(6, 3, 0)},
		{at(6, 3, 0), "1d", "03:00", at(7, 3, 0)},
		{at(6, 14, 30), "1d", "03:00", at(7, 3, 0)},
		{at(6, 4, 0), "6h", "03:00", at(6, 9, 0)},
		{at(6, 1, 0), "6h", "03:00", at(6, 3, 0)},
		{at(6, 1, 0), "4h", "03:00", at(6, 3, 0)},
		{at(6, 0, 30), "6h", "03:00", at(6, 3, 0)},
		{at(6, 22, 0), "6h", "03:00", at(7, 3, 0)},
		{at(6, 10, 0), "2d", "00:00", at(8, 0, 0)},
	} {
		if got := NextRun(c.after, c.interval, c.hhmm); !got.Equal(c.want) {
			t.Errorf("after %s every %s at %s: %s, want %s", c.after.Format(time.RFC3339), c.interval, c.hhmm, got.Format(time.RFC3339), c.want.Format(time.RFC3339))
		}
	}
}

func TestSchedule(t *testing.T) {
	cfg := map[string]any{"passphrase": "correct horse battery", "schedule": true, "schedule-interval": "1d", "schedule-time": "03:00"}
	r := newRig(t, cfg, sftpTarget("a", 5))
	r.now = time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()
	// The first sighting starts the clock and makes nothing.
	r.s.schedule(ctx, r.env)
	if r.made != 0 {
		t.Fatal("turning the schedule on made a backup at once")
	}
	r.now = time.Date(2026, 11, 7, 2, 59, 0, 0, time.UTC)
	r.s.schedule(ctx, r.env)
	if r.made != 0 {
		t.Fatal("ran before its time")
	}
	r.now = time.Date(2026, 11, 7, 3, 0, 1, 0, time.UTC)
	r.s.schedule(ctx, r.env)
	if r.made != 1 {
		t.Fatalf("made %d at the scheduled time", r.made)
	}
	r.s.schedule(ctx, r.env)
	if r.made != 1 {
		t.Fatal("ran twice for one slot")
	}
	if st := r.status(system.BackupPath, ""); st["next-run"] != "2026-11-08T03:00:00Z" {
		t.Errorf("next-run %v", st["next-run"])
	}
	// The box was off for three days: one run is made up, not three.
	r.now = time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC)
	r.s.schedule(ctx, r.env)
	r.s.schedule(ctx, r.env)
	if r.made != 2 {
		t.Fatalf("made %d after missed slots", r.made)
	}
	// A failed run is tried again after the retry time, without waiting a day, and not before.
	r.targets["a"].failPut = errors.New("down")
	r.now = time.Date(2026, 11, 11, 3, 0, 5, 0, time.UTC)
	r.s.schedule(ctx, r.env)
	if r.made != 3 {
		t.Fatalf("made %d", r.made)
	}
	r.now = r.now.Add(30 * time.Second)
	r.s.schedule(ctx, r.env)
	if r.made != 3 {
		t.Fatal("retried too soon")
	}
	r.targets["a"].failPut = nil
	r.now = r.now.Add(time.Minute)
	r.s.schedule(ctx, r.env)
	// The retry sends the file the failed run made: it makes no new one.
	if r.made != 3 || len(r.targets["a"].names()) != 3 {
		t.Fatalf("made %d, target has %v: the retry didn't send the file", r.made, r.targets["a"].names())
	}
	if len(r.alerts()) != 0 {
		t.Errorf("%v", r.alerts())
	}
	r.now = r.now.Add(5 * time.Minute)
	r.s.schedule(ctx, r.env)
	if r.made != 3 {
		t.Fatal("kept retrying after a success")
	}
	// Schedule off: nothing, however long.
	off := newRig(t, map[string]any{"passphrase": "correct horse battery"})
	off.s.schedule(ctx, off.env)
	off.now = off.now.Add(1000 * time.Hour)
	off.s.schedule(ctx, off.env)
	if off.made != 0 {
		t.Error("ran with the schedule off")
	}
}

func TestOnChangeRunsAfterTheLastOfABurst(t *testing.T) {
	cfg := map[string]any{"passphrase": "correct horse battery", "on-change": true}
	r := newRig(t, cfg, sftpTarget("a", 5))
	r.s.o.Debounce = 50 * time.Millisecond
	commits := make(chan struct{}, 8)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.s.Run(ctx, r.env, commits); close(done) }()
	for i := 0; i < 3; i++ {
		commits <- struct{}{}
		time.Sleep(10 * time.Millisecond)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && len(r.targets["a"].names()) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)
	cancel()
	<-done
	if r.made != 1 {
		t.Errorf("a burst of 3 commits made %d backups", r.made)
	}
	if len(r.targets["a"].names()) != 1 {
		t.Errorf("%v", r.targets["a"].names())
	}
	// With on-change off, a commit makes nothing.
	r2 := newRig(t, goodPass, sftpTarget("a", 5))
	r2.s.o.Debounce = 20 * time.Millisecond
	c2 := make(chan struct{}, 1)
	ctx2, cancel2 := context.WithCancel(context.Background())
	d2 := make(chan struct{})
	go func() { r2.s.Run(ctx2, r2.env, c2); close(d2) }()
	c2 <- struct{}{}
	time.Sleep(200 * time.Millisecond)
	cancel2()
	<-d2
	if r2.made != 0 {
		t.Error("a commit made a backup with on-change off")
	}
}

// fileBytes reads the file a download action answered, as the download route would.
func fileBytes(t *testing.T, out map[string]any) []byte {
	t.Helper()
	f, ok := out["file"].(*recon.File)
	if !ok {
		t.Fatalf("the action answered no file: %v", out)
	}
	rc, err := f.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(b)) != f.Size {
		t.Fatalf("the file is %d bytes, said %d", len(b), f.Size)
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != f.SHA256 {
		t.Fatal("the hash the action gave is not the file's")
	}
	return b
}

// upChunks sends data to the upload action in chunks of size, as the CLI does, and answers the last reply.
func upChunks(act func(string, map[string]any) (map[string]any, error), name string, data []byte, size int) (map[string]any, error) {
	var last map[string]any
	for off := 0; off < len(data) || off == 0; off += size {
		end := min(off+size, len(data))
		args := map[string]any{"file": name, "offset": float64(off), "data": base64.StdEncoding.EncodeToString(data[off:end])}
		if end == len(data) {
			args["done"] = true
		}
		var err error
		if last, err = act("upload", args); err != nil {
			return last, err
		}
		if end == len(data) {
			break
		}
	}
	return last, nil
}

func TestActionsOnLocalFiles(t *testing.T) {
	r := newRig(t, goodPass, sftpTarget("a", 5))
	ctx := recon.WithActionEnv(context.Background(), r.env)
	act := func(name string, args map[string]any) (map[string]any, error) {
		return r.s.Action(ctx, system.BackupPath, name, nil, "", args)
	}
	out, err := act("create", nil)
	if err != nil {
		t.Fatal(err)
	}
	file := out["file"].(string)
	dl, err := act("download", map[string]any{"file": file})
	if err != nil || dl["file"].(*recon.File).Size == 0 {
		t.Fatalf("%v %v", dl, err)
	}
	data := fileBytes(t, dl)
	// A name that reaches out of the directory is refused, though the file it reaches is there: it is
	// the same file as a plain name in the directory gets, which is the control.
	outside := filepath.Join(filepath.Dir(r.s.o.Dir), "outside.fwbak")
	if err := os.WriteFile(outside, []byte("not in the directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.s.o.Dir, "inside.fwbak"), []byte("in the directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	if dl, err := act("download", map[string]any{"file": "inside.fwbak"}); err != nil || dl["file"].(*recon.File).Size != 16 || string(fileBytes(t, dl)) != "in the directory" {
		t.Fatalf("a plain name: %v %v", dl, err)
	}
	os.Remove(filepath.Join(r.s.o.Dir, "inside.fwbak"))
	for _, bad := range []string{"../outside.fwbak", "a/b.fwbak", "..", "x", "x.fwbak.part", "", "/etc/passwd"} {
		if _, err := act("download", map[string]any{"file": bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	// Upload checks the header, and won't overwrite.
	if _, err := upChunks(act, "junk.fwbak", []byte("not a backup"), 1<<20); err == nil {
		t.Error("an upload of something that isn't a backup was taken")
	}
	if _, err := os.Stat(filepath.Join(r.s.o.Dir, "junk.fwbak")); err == nil {
		t.Error("a refused upload left its file")
	}
	if _, err := upChunks(act, file, data, 1<<20); err == nil {
		t.Error("an upload overwrote a backup")
	}
	if _, err := act("delete", map[string]any{"file": file}); err != nil {
		t.Fatal(err)
	}
	up, err := upChunks(act, file, data, 100)
	if err != nil || up["uploaded"] != true || up["file"] != file || up["box"] == "" {
		t.Fatalf("after delete: %v %v", up, err)
	}
	if again := fileBytes(t, mustDownload(t, act, file)); !bytes.Equal(again, data) {
		t.Error("the file uploaded in chunks is not the file downloaded")
	}
	l, _ := act("list", nil)
	if lines := l["backups"].([]string); len(lines) != 1 || !strings.HasPrefix(lines[0], file) {
		t.Errorf("%v", l)
	}
	// restore-preview fetches from a target when asked, and hands the engine the bytes.
	var got []byte
	r.env.RestoreBackup = func(_ string, rd io.Reader, _ string, _ bool) (map[string]any, error) {
		got, _ = io.ReadAll(rd)
		return map[string]any{"ok": true}, nil
	}
	remoteFile := backup.Name("edge", 99, r.now)
	r.targets["a"].files[remoteFile] = []byte("from the target")
	if _, err := act("restore-preview", map[string]any{"file": remoteFile, "target": "a", "passphrase": "x"}); err != nil {
		t.Fatal(err)
	}
	if string(got) != "from the target" {
		t.Errorf("got %q", got)
	}
	if _, err := act("restore-preview", map[string]any{"file": remoteFile, "target": "nope", "passphrase": "x"}); err == nil {
		t.Error("an unknown target was accepted")
	}
	_ = filepath.Join
}

// fakeVolumes is the container volumes' side: what a backup asks it, and what it was told to put back.
type fakeVolumes struct {
	infos    []dataset.Info
	err      error
	asked    [][]string
	restored []backup.DatasetImage
	sendErr  error
}

func (f *fakeVolumes) Preview(_ context.Context, _ *schema.Effective, ids []string) []dataset.Info {
	f.asked = append(f.asked, ids)
	return f.infos
}
func (f *fakeVolumes) Plan(_ context.Context, _ *schema.Effective, ids []string) ([]backup.DatasetImage, []dataset.Info, error) {
	f.asked = append(f.asked, ids)
	if f.err != nil {
		return nil, nil, f.err
	}
	var out []backup.DatasetImage
	for _, id := range ids {
		out = append(out, backup.DatasetImage{Mount: id, MountName: "data", ContainerName: "web"})
	}
	return out, f.infos, nil
}
func (f *fakeVolumes) Send(_ context.Context, img backup.DatasetImage, w io.Writer) error {
	if f.sendErr != nil {
		w.Write([]byte("half a stream"))
		return f.sendErr
	}
	_, err := w.Write([]byte("data-of-" + img.Mount))
	return err
}
func (f *fakeVolumes) Restore(_ context.Context, _ *schema.Effective, imgs []backup.DatasetImage, src backup.VolumeSource) (map[string]any, error) {
	f.restored = imgs
	return map[string]any{"restored": []string{"web/data"}}, src.Finish()
}

const mountA = "01J0000000000000000000MNT1"

// withVolumes is a rig whose backup settings name the volumes.
func withVolumes(t *testing.T, mounts ...string) (*rig, *fakeVolumes) {
	t.Helper()
	fv := &fakeVolumes{infos: []dataset.Info{{Volume: dataset.Volume{Container: "web", MountName: "data"}, Snapshot: "zroot/x@s", Bytes: 21}}}
	set := map[string]any{"backup-datasets": []any{}}
	for k, v := range goodPass {
		set[k] = v
	}
	for _, m := range mounts {
		set["backup-datasets"] = append(set["backup-datasets"].([]any), m)
	}
	r := newRig(t, set)
	r.s.o.Datasets = fv
	return r, fv
}

func TestARunHoldsTheChosenVolumesAndACommitBackupDoesNot(t *testing.T) {
	r, fv := withVolumes(t, mountA)
	var gotImgs [][]backup.DatasetImage
	mk := r.env.MakeBackup
	r.env.MakeBackup = func(w io.Writer, p string, sec bool, d []backup.DatasetImage, send func(int, io.Writer) error) (backup.Header, error) {
		gotImgs = append(gotImgs, d)
		return mk(w, p, sec, d, send)
	}
	res, err := r.run()
	if err != nil {
		t.Fatal(err)
	}
	if len(gotImgs) != 1 || len(gotImgs[0]) != 1 || gotImgs[0][0].Mount != mountA {
		t.Fatalf("a run holds the chosen volume: %+v", gotImgs)
	}
	// The file on the box is the streamed one, with the volume's stream in it.
	data, err := os.ReadFile(filepath.Join(r.s.o.Dir, res["file"].(string)))
	if err != nil {
		t.Fatal(err)
	}
	h, p, err := backup.Open(data, goodPass["passphrase"].(string))
	if err != nil || h.Version != backup.StreamVersion || len(p.Datasets) != 1 || string(p.Datasets[0].Stream) != "data-of-"+mountA {
		t.Fatalf("the file holds %+v %+v: %v", h, p.Datasets, err)
	}
	// The backup after a commit leaves them out (and never asks for them).
	r.advance(time.Minute)
	asked := len(fv.asked)
	if _, err := r.s.runAll(context.Background(), r.env, "", "a commit"); err != nil {
		t.Fatal(err)
	}
	if len(gotImgs) != 2 || gotImgs[1] != nil || len(fv.asked) != asked {
		t.Fatalf("a backup after a commit has volumes: %+v, asked %v", gotImgs[1], fv.asked)
	}
}

func TestABackupThatCannotHoldAChosenVolumeFailsAndSaysWhy(t *testing.T) {
	r, fv := withVolumes(t, mountA)
	fv.err = errors.New("volume web/data: it has no snapshot")
	if _, err := r.run(); err == nil || !strings.Contains(err.Error(), "no snapshot") {
		t.Fatalf("%v", err)
	}
	if len(r.local()) != 0 || r.made != 0 {
		t.Fatalf("a backup was made without the volume: %v", r.local())
	}
	if a := r.alerts()["backup-failed"]; !strings.Contains(a, "no snapshot") {
		t.Fatalf("alarm %q", a)
	}
	// Without a way to read volumes the same setting fails, not skips.
	r2, _ := withVolumes(t, mountA)
	r2.s.o.Datasets = nil
	if _, err := r2.run(); err == nil || !strings.Contains(err.Error(), "can't read them") {
		t.Fatalf("%v", err)
	}
	// Control: with none chosen, the same box backs up and never asks.
	r3 := newRig(t, goodPass)
	r3.s.o.Datasets = fv
	before := len(fv.asked)
	if _, err := r3.run(); err != nil || len(fv.asked) != before {
		t.Fatalf("%v %v", err, fv.asked)
	}
}

func TestStatusShowsTheSizesBeforeABackupIsMade(t *testing.T) {
	r, fv := withVolumes(t, mountA)
	r.s.Desired(r.env.Running())
	st := r.status(system.BackupPath, "")
	lines, _ := st["dataset-sizes"].([]string)
	if len(lines) != 1 || !strings.Contains(lines[0], "web/data") || !strings.Contains(lines[0], "21 bytes") || !strings.Contains(lines[0], "zroot/x@s") {
		t.Fatalf("%v", lines)
	}
	if r.made != 0 {
		t.Fatal("status made a backup")
	}
	fv.infos = []dataset.Info{{Volume: dataset.Volume{Container: "db", MountName: "d"}, Err: "it has no snapshot"}}
	lines, _ = r.status(system.BackupPath, "")["dataset-sizes"].([]string)
	if len(lines) != 1 || !strings.Contains(lines[0], "not usable: it has no snapshot") {
		t.Fatalf("%v", lines)
	}
	// Control: none chosen, none listed.
	r2 := newRig(t, goodPass)
	r2.s.o.Datasets = fv
	if l, _ := r2.status(system.BackupPath, "")["dataset-sizes"].([]string); len(l) != 0 {
		t.Fatalf("%v", l)
	}
}

// A-2712. A backup with volumes that would not fit the backup directory's free space, with the
// margin, is refused before anything is written, and says the sizes; status says it beforehand. The
// control is the same backup with room.
func TestABackupWithNoRoomIsNotStarted(t *testing.T) {
	r, fv := withVolumes(t, mountA)
	fv.infos[0].Bytes = 1 << 30
	free := int64(1<<30 + 300<<20) // short of 1 GiB + 64 MiB + 256 MiB
	r.s.o.FreeSpace = func(string) (int64, error) { return free, nil }
	r.s.Desired(r.env.Running())
	if l, _ := r.status(system.BackupPath, "")["dataset-sizes"].([]string); len(l) != 2 || !strings.Contains(l[1], "would be refused") {
		t.Fatalf("status before: %v", l)
	}
	_, err := r.run()
	if err == nil || !strings.Contains(err.Error(), "not started") {
		t.Fatalf("a backup with no room: %v", err)
	}
	if r.made != 0 || len(r.local()) != 0 || len(r.hidden()) != 0 {
		t.Fatalf("something was written: made %d, %v %v", r.made, r.local(), r.hidden())
	}
	free = 2 << 30
	if _, err := r.run(); err != nil {
		t.Fatalf("control, with room: %v", err)
	}
	if l, _ := r.status(system.BackupPath, "")["dataset-sizes"].([]string); len(l) != 2 || strings.Contains(l[1], "refused") {
		t.Fatalf("status with room: %v", l)
	}
}

// A volume whose send fails part way fails the backup, and leaves neither a backup nor the hidden
// file it was being written to. The control is the same run with the send working.
func TestAFailedSendLeavesNothing(t *testing.T) {
	r, fv := withVolumes(t, mountA)
	fv.sendErr = errors.New("zfs send: broken pipe")
	if _, err := r.run(); err == nil || !strings.Contains(err.Error(), "broken pipe") {
		t.Fatalf("%v", err)
	}
	if len(r.local()) != 0 || len(r.hidden()) != 0 {
		t.Fatalf("left on the box: %v %v", r.local(), r.hidden())
	}
	fv.sendErr = nil
	if _, err := r.run(); err != nil || len(r.local()) != 1 {
		t.Fatalf("control: %v %v", err, r.local())
	}
}

// A run for one target pushes the file there whole and keeps no copy on the box, hidden or not;
// a run for every target keeps one (the control).
func TestARunForOneTargetKeepsNoCopy(t *testing.T) {
	r := newRig(t, goodPass, sftpTarget("a", 3))
	res, err := r.s.runAll(context.Background(), r.env, "a", "run-now")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.local()) != 0 || len(r.hidden()) != 0 {
		t.Fatalf("a run for one target left %v %v on the box", r.local(), r.hidden())
	}
	data, err := remote.GetBytes(context.Background(), r.targets["a"], res["file"].(string), 1<<30)
	if err != nil || int64(len(data)) != res["size"].(int64) {
		t.Fatalf("at the target: %d bytes, %v; made %v", len(data), err, res["size"])
	}
	if _, _, err := backup.Open(data, goodPass["passphrase"].(string)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.run(); err != nil || len(r.local()) != 1 {
		t.Fatalf("control: %v %v", err, r.local())
	}
}

// hidden lists the hidden files in the backup directory: those being written, or left by a crash.
func (r *rig) hidden() []string {
	var out []string
	es, _ := os.ReadDir(r.s.o.Dir)
	for _, e := range es {
		if strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
	}
	return out
}

func mustDownload(t *testing.T, act func(string, map[string]any) (map[string]any, error), file string) map[string]any {
	t.Helper()
	out, err := act("download", map[string]any{"file": file})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A backup of 20 MiB goes down and up again under another name, which the old single body could not
// (it was refused over about 12 MiB). The download answers without reading the file into
// memory: the bytes the action allocates stay far under the file's size, and the control is that
// reading the file whole would not.
func TestBigBackupRoundTrip(t *testing.T) {
	r := newRig(t, goodPass, sftpTarget("a", 5))
	ctx := recon.WithActionEnv(context.Background(), r.env)
	act := func(name string, args map[string]any) (map[string]any, error) {
		return r.s.Action(ctx, system.BackupPath, name, nil, "", args)
	}
	out, err := act("create", nil)
	if err != nil {
		t.Fatal(err)
	}
	small := out["file"].(string)
	head := fileBytes(t, mustDownload(t, act, small))
	// A real header, then 20 MiB of body: the upload checks the header and the size, nothing else.
	big := append(append([]byte{}, head...), make([]byte, 20<<20)...)
	for i := len(head); i < len(big); i += 4096 {
		big[i] = byte(i >> 12)
	}
	name := strings.Replace(small, "-", "-big", 1)
	if _, err := upChunks(act, name, big, 4<<20); err != nil {
		t.Fatal(err)
	}
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	dl := mustDownload(t, act, name)
	runtime.ReadMemStats(&m1)
	if grew := m1.TotalAlloc - m0.TotalAlloc; grew > 4<<20 {
		t.Errorf("the download allocated %d bytes for a %d byte file: it was held in memory", grew, len(big))
	}
	runtime.ReadMemStats(&m0)
	if _, err := os.ReadFile(filepath.Join(r.s.o.Dir, name)); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&m1)
	if m1.TotalAlloc-m0.TotalAlloc < 20<<20 {
		t.Error("control: reading the file whole did not show in the allocation count")
	}
	got := fileBytes(t, dl)
	if !bytes.Equal(got, big) {
		t.Fatal("the downloaded file is not the one uploaded")
	}
	// Under another name, through the same actions, and the same bytes come back.
	other := strings.Replace(small, "-", "-copy", 1)
	if _, err := upChunks(act, other, got, 3<<20); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fileBytes(t, mustDownload(t, act, other)), big) {
		t.Fatal("the copy under another name differs")
	}
	// A chunk that does not start where the file ends is refused with the size held, and a bad hash deletes it.
	part := base64.StdEncoding.EncodeToString(head[:100])
	if _, err := act("upload", map[string]any{"file": "partial.fwbak", "offset": float64(0), "data": part}); err != nil {
		t.Fatal(err)
	}
	if _, err := act("upload", map[string]any{"file": "partial.fwbak", "offset": float64(7), "data": part}); err == nil || !strings.Contains(err.Error(), "100 bytes") {
		t.Errorf("a chunk at the wrong offset: %v", err)
	}
	if _, err := act("upload", map[string]any{"file": "partial.fwbak", "offset": float64(100), "data": base64.StdEncoding.EncodeToString(head[100:]), "done": true, "sha256": strings.Repeat("0", 64)}); err == nil {
		t.Error("a file whose hash is wrong was kept")
	}
	if _, err := os.Stat(filepath.Join(r.s.o.Dir, "partial.fwbak")); err == nil {
		t.Error("a file with a wrong hash is on the box")
	}
}

// A-4005: the dataset preview reads the config Desired kept, and only the running config's is
// kept. A candidate's Desired between two of the running config leaves it; the control is the candidate
// built as the running one.
func TestACandidatesDesiredLeavesTheDatasetPreview(t *testing.T) {
	r, _ := withVolumes(t, mountA)
	running := r.env.Running()
	if _, err := r.s.Desired(running); err != nil {
		t.Fatal(err)
	}
	kept := func() *schema.Config {
		r.s.mu.Lock()
		defer r.s.mu.Unlock()
		return r.s.eff.Config
	}
	cand := &schema.Effective{Registry: running.Registry, Config: schema.EmptyConfig()}
	if _, err := r.s.Desired(cand); err != nil {
		t.Fatal(err)
	}
	if kept() != running.Config {
		t.Error("a candidate's Desired replaced the running config the preview reads")
	}
	cand.Running = true
	if _, err := r.s.Desired(cand); err != nil || kept() != cand.Config {
		t.Errorf("the control: the same config built as the running one is not kept (%v)", err)
	}
}

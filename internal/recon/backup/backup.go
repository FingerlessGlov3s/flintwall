// Package backup runs /system/backup: it makes a backup on a schedule and after commits, keeps the
// newest on the box, pushes each to the targets and prunes them, and says what happened, in status
// and as an alarm that clears with the next success (A-313, A-503).
package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/backup"
	"flintwall.org/flintwall/internal/backup/dataset"
	"flintwall.org/flintwall/internal/backup/remote"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/upload"
)

const statusFile = "status.json"

// Secrets is the secret store, as far as backups read it.
type Secrets interface {
	Get(ref string) ([]byte, error)
}

// Datasets is the container volumes' side of backups (BACKUP-CT-1): *dataset.Host.
type Datasets interface {
	Preview(ctx context.Context, cfg *schema.Effective, ids []string) []dataset.Info
	Plan(ctx context.Context, cfg *schema.Effective, ids []string) ([]backup.DatasetImage, []dataset.Info, error)
	Send(ctx context.Context, img backup.DatasetImage, w io.Writer) error
	Restore(ctx context.Context, cfg *schema.Effective, imgs []backup.DatasetImage, src backup.VolumeSource) (map[string]any, error)
}

// Options say where things are.
type Options struct {
	// Datasets reads and writes container volumes. Nil on a box with none: a backup that names volumes
	// then fails, rather than leave them out.
	Datasets Datasets
	Dir      string // where backups are kept on the box
	Secrets  Secrets
	Log      *slog.Logger
	// Now is the clock, for tests.
	Now func() time.Time
	// Debounce is how long after a commit a backup waits for more of them: 5s if zero.
	Debounce time.Duration
	// Retry is how long after a failed run the next try is: 10m if zero.
	Retry time.Duration
	// Open makes a target from its row. Nil means the SFTP and S3 clients, from the row's
	// settings and the secrets they refer to.
	Open func(ctx context.Context, row schema.EffRow) (remote.Target, error)
	// FreeSpace is how many bytes a directory's filesystem has free for this process. Nil skips the
	// check a backup with volumes makes before it starts (A-2712).
	FreeSpace func(dir string) (int64, error)
}

// Subsystem is the backup reconciler. It applies nothing: there is nothing in the kernel to
// configure, and its work happens on its own timer and when asked.
type Subsystem struct {
	o     Options
	local *store.Dir
	// up takes an uploaded backup in chunks into the backups directory (A-2714).
	up *upload.Dir

	runMu sync.Mutex // one run at a time

	mu      sync.Mutex
	st      persisted
	loaded  bool
	retryAt time.Time
	// partSweepAt is when the part files of unfinished uploads were last swept.
	partSweepAt time.Time
	lastSeen    string            // the last config's schedule, so a change of it re-reads the clock
	eff         *schema.Effective // the config last reconciled, for status to find volumes in
}

// New returns the subsystem.
func New(o Options) *Subsystem {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Debounce <= 0 {
		o.Debounce = 5 * time.Second
	}
	if o.Retry <= 0 {
		o.Retry = 10 * time.Minute
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	s := &Subsystem{o: o, up: &upload.Dir{Path: o.Dir, Code: "E-BACKUP-1", NoReplace: true,
		Kinds: []upload.Kind{{Ext: backup.Suffix, Max: backup.MaxSize, Head: backup.CheckHead, HeadMax: backup.HeadMax}}}}
	// An uploaded backup is held to the name rule the box's own actions (delete, download, restore) use,
	// and to the room a backup the box makes needs, so it can't be stored and then never named, or fill
	// the disk the box runs on.
	s.up.NameCheck = func(name string) error {
		if err := checkFile(name); err != nil {
			return fmt.Errorf("E-BACKUP-1: %s", strings.TrimPrefix(err.Error(), "E-BACKUP-1: "))
		}
		return nil
	}
	s.up.Room = func(more int64) error {
		if s.o.FreeSpace == nil {
			return nil
		}
		free, err := s.o.FreeSpace(s.o.Dir)
		if err != nil {
			return fmt.Errorf("the backup directory's free space can't be read: %w", err)
		}
		if need := roomNeeded(more); free < need {
			return fmt.Errorf("E-BACKUP-4: the backup directory has %d bytes free and an upload of this chunk needs %d, as a backup does", free, need)
		}
		return nil
	}
	return s
}

// partSweepAfter is how long an unfinished upload's part file is kept: a day without a chunk is a
// tab that was closed.
const partSweepAfter = 24 * time.Hour

// sweepParts removes the part files of uploads that have been still for a day, at most once an hour.
func (s *Subsystem) sweepParts(now time.Time) {
	s.mu.Lock()
	if now.Sub(s.partSweepAt) < time.Hour {
		s.mu.Unlock()
		return
	}
	s.partSweepAt = now
	s.mu.Unlock()
	if n := s.up.SweepParts(now.Add(-partSweepAfter)); n > 0 {
		s.o.Log.Info("removed unfinished backup uploads", "count", n)
	}
}

type targetState struct {
	LastRun     time.Time `json:"last-run,omitzero"`
	LastSuccess time.Time `json:"last-success,omitzero"`
	LastError   string    `json:"last-error,omitempty"`
	LastFile    string    `json:"last-file,omitempty"`
	LastSize    int64     `json:"last-size,omitempty"`
	Files       int       `json:"files,omitempty"`
	Pruned      int       `json:"pruned,omitempty"`
	Ran         bool      `json:"ran,omitempty"`
	PruneHeld   string    `json:"prune-held,omitempty"` // why the last run deleted nothing
	// OwnFile says LastFile was made for this target alone and kept on the box only because its push
	// failed: a retry sends it again rather than making a whole backup each time, and it goes once
	// its push works (A-3181).
	OwnFile bool `json:"own-file,omitempty"`
}

type persisted struct {
	LastRun   time.Time               `json:"last-run,omitzero"`
	LastSched time.Time               `json:"last-scheduled,omitzero"`
	LocalErr  string                  `json:"local-error,omitempty"`
	PruneHeld string                  `json:"prune-held,omitempty"` // why the last run deleted nothing on the box
	Targets   map[string]*targetState `json:"targets,omitempty"`
}

func (s *Subsystem) dir() (*store.Dir, error) {
	if s.local != nil {
		return s.local, nil
	}
	if err := os.MkdirAll(s.o.Dir, 0o700); err != nil {
		return nil, err
	}
	d, err := store.OpenDir(s.o.Dir)
	if err != nil {
		return nil, err
	}
	s.local = d
	return d, nil
}

// load reads the saved status once. A file that can't be read is an empty status and a log line:
// it holds nothing a run can't make again.
func (s *Subsystem) load() {
	if s.loaded {
		return
	}
	s.loaded = true
	d, err := s.dir()
	if err != nil {
		s.o.Log.Error("backup directory", "error", err)
		return
	}
	var p persisted
	if _, err := d.Load(statusFile, &p); err != nil {
		s.o.Log.Error("backup status file", "error", err)
		return
	}
	s.st = p
	// A push that failed before the core stopped is still owed: the alarm is up, and the retry that
	// would clear it is not to be lost with the process (A-3015).
	if p.LocalErr != "" {
		s.retryAt = s.o.Now().Add(s.o.Retry)
	}
	for _, t := range p.Targets {
		if t != nil && t.LastError != "" {
			s.retryAt = s.o.Now().Add(s.o.Retry)
		}
	}
}

func (s *Subsystem) save() {
	d, err := s.dir()
	if err == nil {
		err = d.Save(statusFile, s.st)
	}
	if err != nil {
		s.o.Log.Error("saving backup status", "error", err)
	}
}

func (s *Subsystem) target(name string) *targetState {
	if s.st.Targets == nil {
		s.st.Targets = map[string]*targetState{}
	}
	if s.st.Targets[name] == nil {
		s.st.Targets[name] = &targetState{}
	}
	return s.st.Targets[name]
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "backup" }

// DependsOn implements recon.Subsystem.
func (s *Subsystem) DependsOn() []string { return nil }

// State is the names of the enabled targets, which is what an alarm is about.
type State struct{ Targets string }

// Desired implements recon.Subsystem.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	if e.Running {
		// The dataset preview reads the running config alone (A-4005).
		s.mu.Lock()
		s.eff = e
		s.mu.Unlock()
	}
	var names []string
	for _, r := range e.Rows(system.BackupTargetPath) {
		if r.Get("push").Bool() {
			names = append(names, r.Get("name").Str())
		}
	}
	slices.Sort(names)
	return State{Targets: strings.Join(names, "\n")}, nil
}

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(context.Context) (recon.State, error) { return State{}, nil }

// Plan implements recon.Subsystem: nothing is applied.
func (s *Subsystem) Plan(_, _ recon.State) []recon.Op { return nil }

// Check implements recon.Subsystem.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem.
func (s *Subsystem) Apply(context.Context, []recon.Op) error { return nil }

// Verify implements recon.Subsystem.
func (s *Subsystem) Verify(context.Context, recon.State) []recon.Drift { return nil }

// Alerts implements recon.Alerter. A failure is an alarm until the next run that works, and the
// alarm's text is the error, so it changes only when the reason does.
func (s *Subsystem) Alerts(_ context.Context, desired recon.State) []recon.Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	var out []recon.Alert
	if s.st.LocalErr != "" {
		out = append(out, recon.Alert{Kind: "backup-failed", Detail: s.st.LocalErr})
	}
	// Retention that deleted nothing because the files' revisions and times disagree: the
	// backups are made, and kept, but they pile up until someone removes the wrong ones.
	if s.st.PruneHeld != "" {
		out = append(out, recon.Alert{Kind: "backup-prune-held", Detail: s.st.PruneHeld})
	}
	d, _ := desired.(State)
	for _, n := range strings.Split(d.Targets, "\n") {
		if t := s.st.Targets[n]; n != "" && t != nil && t.LastError != "" {
			out = append(out, recon.Alert{Kind: "backup-target-failed:" + n, Detail: t.LastError})
		}
		if t := s.st.Targets[n]; n != "" && t != nil && t.PruneHeld != "" {
			out = append(out, recon.Alert{Kind: "backup-prune-held:" + n, Detail: t.PruneHeld})
		}
	}
	return out
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string {
	return []string{system.BackupPath, system.BackupTargetPath}
}

func rfc(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

// Status implements recon.StatusSource.
func (s *Subsystem) Status(ctx context.Context, row schema.EffRow) (map[string]any, error) {
	sizes := []string{}
	if row.Path() == system.BackupPath {
		// Read before the lock is taken: it runs zfs.
		sizes = s.datasetSizes(ctx, row)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	if row.Path() == system.BackupTargetPath {
		name := row.Get("name").Str()
		t := s.st.Targets[name]
		state := "never-run"
		switch {
		case !row.Get("push").Bool():
			state = "off"
		case t != nil && t.LastError != "":
			state = "failed"
		case t != nil && t.Ran:
			state = "ok"
		}
		out := map[string]any{"state": state}
		if t != nil {
			out["last-run"], out["last-success"], out["last-error"] = rfc(t.LastRun), rfc(t.LastSuccess), t.LastError
			out["last-file"], out["last-size"], out["files"], out["pruned"] = t.LastFile, t.LastSize, t.Files, t.Pruned
		}
		return out, nil
	}
	out := map[string]any{"last-run": rfc(s.st.LastRun), "dataset-sizes": sizes}
	switch {
	case s.st.LastRun.IsZero():
		out["last-result"] = ""
	case s.st.LocalErr != "":
		out["last-result"] = "failed: " + s.st.LocalErr
	default:
		failed := []string{}
		for n, t := range s.st.Targets {
			if t.LastError != "" {
				failed = append(failed, n)
			}
		}
		sort.Strings(failed)
		if len(failed) > 0 {
			out["last-result"] = "failed: " + strings.Join(failed, ", ")
		} else {
			out["last-result"] = "ok"
		}
	}
	if row.Get("schedule").Bool() {
		next := NextRun(s.st.LastSched, row.Get("schedule-interval").Str(), row.Get("schedule-time").Str())
		out["next-run"] = rfc(next)
	} else {
		out["next-run"] = ""
	}
	files := s.localFiles()
	var total int64
	var lines []string
	for _, f := range files {
		total += f.size
		lines = append(lines, f.line())
	}
	out["local-count"], out["local-bytes"], out["backups"] = len(files), total, lines
	return out, nil
}

// datasetSizes says what the next backup would take of each volume in backup-datasets, from the config
// the row is in.
func (s *Subsystem) datasetSizes(ctx context.Context, row schema.EffRow) []string {
	var ids []string
	for _, it := range row.Get("backup-datasets").Items() {
		ids = append(ids, it.Str())
	}
	out := []string{}
	if len(ids) == 0 {
		return out
	}
	if s.o.Datasets == nil {
		return []string{"this box can't read container volumes"}
	}
	s.mu.Lock()
	cfg := s.eff
	s.mu.Unlock()
	if cfg == nil {
		return out
	}
	infos := s.o.Datasets.Preview(ctx, cfg, ids)
	var total int64
	for _, in := range infos {
		out = append(out, in.Line())
		total += in.Bytes
	}
	if line := s.roomLine(total); line != "" {
		out = append(out, line)
	}
	return out
}

type localFile struct {
	name string
	size int64
	hdr  backup.Header
	ok   bool
	mod  time.Time
}

func (f localFile) line() string {
	if !f.ok {
		return fmt.Sprintf("%s %d unreadable", f.name, f.size)
	}
	return fmt.Sprintf("%s %d %s rev %d secrets=%t", f.name, f.size, rfc(f.hdr.Time), f.hdr.Revision, f.hdr.HasSecrets)
}

// localFiles lists the backups on the box, newest first. A file whose header can't be read is
// listed as unreadable rather than left out.
func (s *Subsystem) localFiles() []localFile {
	entries, err := os.ReadDir(s.o.Dir)
	if err != nil {
		return nil
	}
	var out []localFile
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), backup.Suffix) || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		f := localFile{name: e.Name(), size: info.Size(), mod: info.ModTime()}
		if head, err := readHead(filepath.Join(s.o.Dir, e.Name())); err == nil {
			f.hdr, err = backup.ReadHeader(head)
			f.ok = err == nil
		}
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b localFile) int {
		ta, tb := a.hdr.Time, b.hdr.Time
		if !a.ok {
			ta = a.mod
		}
		if !b.ok {
			tb = b.mod
		}
		switch {
		case ta.After(tb):
			return -1
		case ta.Before(tb):
			return 1
		}
		return strings.Compare(b.name, a.name)
	})
	return out
}

// readHead reads enough of a file to hold its header.
func readHead(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, 70000)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return buf[:n], nil
}

// NextRun is when a schedule next falls after `after`: schedule-time on a day and every interval
// from it, in the time zone of `after`. A day's slots are worked out afresh for that day, so a
// change of clock across daylight saving moves a daily backup no further than the day it happens.
func NextRun(after time.Time, interval, hhmm string) time.Time {
	if after.IsZero() {
		return time.Time{}
	}
	iv, err := schema.ParseDuration(interval)
	if err != nil || iv <= 0 {
		iv = 24 * time.Hour
	}
	var h, m int
	if _, err := fmt.Sscanf(hhmm, "%d:%d", &h, &m); err != nil {
		h, m = 3, 0
	}
	anchor := time.Date(after.Year(), after.Month(), after.Day(), h, m, 0, 0, after.Location())
	d := after.Sub(anchor)
	k := int64(d / iv)
	if d < 0 && d%iv != 0 {
		k--
	}
	return anchor.Add(time.Duration(k+1) * iv)
}

func settings(e *schema.Effective) (schema.EffRow, bool) {
	rows := e.Rows(system.BackupPath)
	if len(rows) == 0 {
		return schema.EffRow{}, false
	}
	return rows[0], true
}

// volumePlan lists the volumes a backup is to hold, those of backup-datasets, unless this backup is
// not to have them, with zfs's estimate of their streams. A box that can't read volumes fails a backup
// that names some.
func (s *Subsystem) volumePlan(ctx context.Context, e *schema.Effective, row schema.EffRow, want bool) ([]backup.DatasetImage, int64, error) {
	var ids []string
	for _, it := range row.Get("backup-datasets").Items() {
		ids = append(ids, it.Str())
	}
	if !want || len(ids) == 0 {
		return nil, 0, nil
	}
	if s.o.Datasets == nil {
		return nil, 0, recon.Unavailable("E-BACKUP-9", "backup-datasets names container volumes and this box can't read them")
	}
	imgs, infos, err := s.o.Datasets.Plan(ctx, e, ids)
	if err != nil {
		return nil, 0, err
	}
	var est int64
	for _, in := range infos {
		est += in.Bytes
	}
	return imgs, est, nil
}

// roomNeeded is the free space a backup of est bytes of stream needs in the backup directory: the
// streams, a sixteenth more for zfs's estimate being low and the framing, and 256 MiB kept free, so a
// backup never fills the disk the box runs on (A-2712).
func roomNeeded(est int64) int64 { return est + est/16 + 256<<20 }

// roomLine says, for status, whether the volumes fit, or "" when that can't be known.
func (s *Subsystem) roomLine(est int64) string {
	if s.o.FreeSpace == nil {
		return ""
	}
	free, err := s.o.FreeSpace(s.o.Dir)
	if err != nil {
		return "the backup directory's free space can't be read: " + err.Error()
	}
	if need := roomNeeded(est); free < need {
		return fmt.Sprintf("together about %d bytes, and the backup directory has %d free of the %d a backup needs: a backup would be refused", est, free, need)
	}
	return fmt.Sprintf("together about %d bytes; the backup directory has %d free", est, free)
}

// checkRoom refuses a backup of est bytes of stream that the backup directory has no room for.
func (s *Subsystem) checkRoom(est int64) error {
	if s.o.FreeSpace == nil || est == 0 {
		return nil
	}
	free, err := s.o.FreeSpace(s.o.Dir)
	if err != nil {
		return fmt.Errorf("the backup directory's free space can't be read: %w", err)
	}
	if need := roomNeeded(est); free < need {
		return recon.Refused("E-BACKUP-4", "the volumes are about %d bytes of stream and the backup directory has %d bytes free: a backup needs %d, so it was not started", est, free, need)
	}
	return nil
}

// made is a backup file made on the box.
type made struct {
	name string // the backup's name
	path string // where it is: its name in the backup directory, or a hidden file when not kept
	size int64
	hdr  backup.Header
	temp bool // path is to be removed once pushed
}

func (m *made) remove() {
	if m != nil && m.temp {
		os.Remove(m.path)
	}
}

// make writes a backup into the backup directory, streamed: to a hidden file, synced, then, when
// kept, linked to its name, which it never replaces. Only one frame of it is in memory at a time.
// A failure removes what was written.
func (s *Subsystem) make(ctx context.Context, env *recon.ActionEnv, e *schema.Effective, row schema.EffRow, pass string, withSecrets, withData, keep bool) (*made, error) {
	imgs, est, err := s.volumePlan(ctx, e, row, withData)
	if err != nil {
		return nil, err
	}
	if err := s.checkRoom(est); err != nil {
		return nil, err
	}
	if _, err := s.dir(); err != nil {
		return nil, fmt.Errorf("the backup directory: %w", err)
	}
	// One backup is made at a time (runMu), so a hidden file left by another is one a crash left.
	if old, _ := filepath.Glob(filepath.Join(s.o.Dir, ".making-*"+backup.Suffix)); len(old) > 0 {
		for _, o := range old {
			os.Remove(o)
		}
	}
	f, err := os.CreateTemp(s.o.Dir, ".making-*"+backup.Suffix)
	if err != nil {
		return nil, fmt.Errorf("writing the backup on the box: %w", err)
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	var send func(int, io.Writer) error
	if len(imgs) > 0 {
		send = func(i int, w io.Writer) error {
			recon.Report(ctx, int64(i), int64(len(imgs)), "volumes", fmt.Sprintf("sending volume %d of %d", i+1, len(imgs)))
			return s.o.Datasets.Send(ctx, imgs[i], w)
		}
	}
	hdr, err := env.MakeBackup(f, pass, withSecrets, imgs, send)
	if err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, fmt.Errorf("writing the backup on the box: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("writing the backup on the box: %w", err)
	}
	m := &made{name: backup.Name(hdr.Box, hdr.Revision, hdr.Time), path: tmp, size: st.Size(), hdr: hdr, temp: true}
	if keep {
		final := filepath.Join(s.o.Dir, m.name)
		if err := placeNew(tmp, final); err != nil {
			return nil, fmt.Errorf("writing the backup on the box: %w", err)
		}
		m.path, m.temp = final, false
	}
	ok = true
	return m, nil
}

// placeNew gives the file at tmp the name final, which must be free: a link refuses a name that is
// taken, so a backup never replaces a file. tmp is removed once the name is given.
func placeNew(tmp, final string) error {
	if err := os.Link(tmp, final); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s is there already, and is not replaced: %w", filepath.Base(final), fs.ErrExist)
		}
		return err
	}
	os.Remove(tmp)
	syncDir(filepath.Dir(final))
	return nil
}

// syncDir makes a new name in a directory last across a power cut.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

// passphrase reads the configured passphrase from the secret store.
func (s *Subsystem) passphrase(row schema.EffRow) (string, error) {
	ref := row.Get("passphrase").Str()
	if ref == "" {
		return "", recon.Refused("E-BACKUP-2", "no passphrase is set in /system/backup")
	}
	if isNil(s.o.Secrets) {
		return "", errors.New("no secret store")
	}
	p, err := s.o.Secrets.Get(ref)
	if err != nil {
		return "", fmt.Errorf("the passphrase can't be read: %w", err)
	}
	return string(p), nil
}

var fileRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.fwbak$`)

func checkFile(name string) error {
	if !fileRe.MatchString(name) {
		return recon.BadArg("file", "E-BACKUP-1", "file %q: must be a backup file's name, letters, digits, dots, - and _, ending in %s", name, backup.Suffix)
	}
	return nil
}

// Run makes the scheduled backups, and the ones after commits, until ctx ends. commits delivers one
// value per commit.
func (s *Subsystem) Run(ctx context.Context, env *recon.ActionEnv, commits <-chan struct{}) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var debounce <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-commits:
			debounce = time.After(s.o.Debounce)
		case <-debounce:
			debounce = nil
			if e := env.Running(); e != nil {
				if row, ok := settings(e); ok && row.Get("on-change").Bool() {
					s.runAll(ctx, env, "", "a commit")
				}
			}
		case <-tick.C:
			s.schedule(ctx, env)
		}
	}
}

// schedule starts a run when one is due. The first sighting of an enabled schedule starts its
// clock, with no run: turning it on doesn't make one at once. A slot missed while the box was off is
// made up once.
func (s *Subsystem) schedule(ctx context.Context, env *recon.ActionEnv) {
	e := env.Running()
	if e == nil {
		return
	}
	row, ok := settings(e)
	now := s.o.Now()
	s.sweepParts(now)
	s.mu.Lock()
	s.load()
	// A kept file whose target was turned off or removed goes at the next look, not only in a retry that
	// a run in between may have cleared.
	s.sweepOwnFilesLocked(e)
	if !s.retryAt.IsZero() && !now.Before(s.retryAt) {
		s.retryAt = now.Add(s.o.Retry)
		s.mu.Unlock()
		s.retry(ctx, env)
		return
	}
	if !ok || !row.Get("schedule").Bool() {
		s.mu.Unlock()
		return
	}
	if s.st.LastSched.IsZero() {
		s.st.LastSched = now
		s.save()
		s.mu.Unlock()
		return
	}
	due := NextRun(s.st.LastSched, row.Get("schedule-interval").Str(), row.Get("schedule-time").Str())
	s.mu.Unlock()
	if now.Before(due) {
		return
	}
	s.runAll(ctx, env, "", "the schedule")
}

// runAll makes a backup and keeps it, and pushes it to every enabled target, or to `only`.
func (s *Subsystem) runAll(ctx context.Context, env *recon.ActionEnv, only, cause string) (map[string]any, error) {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	now := s.o.Now()
	e := env.Running()
	row, ok := settings(e)
	if !ok {
		return nil, errors.New("no backup settings")
	}
	if only != "" {
		found, enabled := false, false
		for _, t := range e.Rows(system.BackupTargetPath) {
			if t.Get("name").Str() == only {
				found, enabled = true, t.Get("push").Bool()
			}
		}
		if !found {
			return nil, recon.Refused("E-BACKUP-5", "there is no backup target %s", only)
		}
		if !enabled {
			return nil, recon.Refused("E-BACKUP-6", "backup target %s is turned off: turn it on to push a backup there", only)
		}
	}
	before := s.alertKey()
	res := map[string]any{"cause": cause}

	scheduled := (cause == "the schedule" || cause == "a retry") && only == ""
	fail := func(err error) (map[string]any, error) {
		s.mu.Lock()
		s.load()
		s.st.LastRun, s.st.LocalErr = now, err.Error()
		if scheduled {
			s.st.LastSched = now
		}
		s.retryAt = now.Add(s.o.Retry)
		s.save()
		s.mu.Unlock()
		s.o.Log.Warn("backup failed", "cause", cause, "error", err)
		s.refresh(ctx, env, before)
		return res, err
	}
	pass, err := s.passphrase(row)
	if err != nil {
		return fail(err)
	}
	// The ones after a commit leave the volumes out: a commit would copy the data again. A run for
	// one target keeps no copy on the box: its file is removed once pushed.
	m, err := s.make(ctx, env, e, row, pass, row.Get("include-secrets").Bool(), cause != "a commit", only == "")
	if err != nil {
		return fail(fmt.Errorf("making the backup: %w", err))
	}
	defer m.remove()
	name := m.name
	held := ""
	if only == "" {
		if held, err = s.prune(name, m.hdr.Box, int(row.Get("local-keep").Int())); err != nil {
			return fail(err)
		}
	}
	res["file"], res["size"] = name, m.size

	s.mu.Lock()
	s.load()
	s.st.LastRun, s.st.LocalErr = now, ""
	if only == "" {
		s.st.PruneHeld = held
	}
	s.mu.Unlock()

	var failed []string
	pushed := map[string]any{}
	toPush, pushedN := 0, 0
	for _, t := range e.Rows(system.BackupTargetPath) {
		if (only == "" || t.Get("name").Str() == only) && t.Get("push").Bool() {
			toPush++
		}
	}
	recon.Report(ctx, 0, int64(toPush), "targets", "the backup is made: "+name)
	for _, t := range e.Rows(system.BackupTargetPath) {
		tn := t.Get("name").Str()
		if (only != "" && tn != only) || !t.Get("push").Bool() {
			continue
		}
		recon.Report(ctx, int64(pushedN), int64(toPush), "targets", "pushing to "+tn)
		pushedN++
		err := s.push(ctx, t, m.hdr.Box, name, m.path, m.size, false)
		if err != nil {
			failed = append(failed, tn)
			pushed[tn] = "failed: " + err.Error()
		} else {
			pushed[tn] = "ok"
		}
	}
	res["targets"] = pushed
	// A run for one target keeps no copy on the box, unless its push failed: then the file stays, under
	// its name, for the retries to send again (A-3181). A full run's file is the box's own copy.
	own := false
	if only != "" && len(failed) > 0 && m.temp {
		final := filepath.Join(s.o.Dir, name)
		if err := placeNew(m.path, final); err != nil {
			s.o.Log.Warn("a failed push's backup can't be kept for its retry, so the retry makes another", "target", only, "error", err)
		} else {
			m.path, m.temp, own = final, false, true
		}
	}
	s.mu.Lock()
	for tn := range pushed {
		if only == "" || tn == only {
			s.target(tn).OwnFile = own
		}
	}
	if len(failed) > 0 {
		s.retryAt = now.Add(s.o.Retry)
	} else {
		s.settleRetryLocked(e, now)
	}
	if scheduled {
		s.st.LastSched = now
	}
	s.save()
	s.mu.Unlock()
	s.refresh(ctx, env, before)
	if len(failed) > 0 {
		return res, fmt.Errorf("the backup was made, but pushing it failed for: %s", strings.Join(failed, ", "))
	}
	return res, nil
}

// owedLocked is the enabled targets whose last push failed, in the config's order.
func (s *Subsystem) owedLocked(e *schema.Effective) []string {
	var out []string
	for _, t := range e.Rows(system.BackupTargetPath) {
		tn := t.Get("name").Str()
		if st := s.st.Targets[tn]; t.Get("push").Bool() && st != nil && st.LastError != "" {
			out = append(out, tn)
		}
	}
	return out
}

// settleRetryLocked clears the retry when nothing is owed any more, and starts one when something
// is and none is set. A run for one target says nothing of the others (A-3015).
func (s *Subsystem) settleRetryLocked(e *schema.Effective, now time.Time) {
	if s.st.LocalErr == "" && len(s.owedLocked(e)) == 0 {
		s.retryAt = time.Time{}
	} else if s.retryAt.IsZero() {
		s.retryAt = now.Add(s.o.Retry)
	}
}

// retry is the run that falls due after a failure. It sends what failed again and makes nothing
// else: a retry that made a new backup for every target, kept it and pruned, would push the older
// backups out of the box and every working target while one target stayed down (A-3015). A target
// that failed is sent the file its failed push was of, if the box still has it; otherwise a backup is
// made for that target alone.
func (s *Subsystem) retry(ctx context.Context, env *recon.ActionEnv) {
	e := env.Running()
	if e == nil {
		return
	}
	s.mu.Lock()
	s.load()
	s.sweepOwnFilesLocked(e)
	local := s.st.LocalErr != ""
	owed := s.owedLocked(e)
	if !local && len(owed) == 0 {
		s.retryAt = time.Time{}
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	if local {
		// The box could not make or keep a backup: nothing exists to send, so this is a whole run.
		s.runAll(ctx, env, "", "a retry")
		return
	}
	for _, tn := range owed {
		if !s.resend(ctx, env, tn) {
			s.runAll(ctx, env, tn, "a retry")
		}
	}
}

// dropOwnFileLocked removes the file kept for one target's retry and clears the flag.
func (s *Subsystem) dropOwnFileLocked(tn string, t *targetState) {
	t.OwnFile = false
	if checkFile(t.LastFile) != nil {
		return
	}
	if err := os.Remove(filepath.Join(s.o.Dir, t.LastFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.o.Log.Warn("removing a backup kept for one target", "target", tn, "error", err)
	}
}

// sweepOwnFilesLocked removes the kept file of a target that is turned off or gone: nothing will send it.
func (s *Subsystem) sweepOwnFilesLocked(e *schema.Effective) {
	enabled := map[string]bool{}
	for _, t := range e.Rows(system.BackupTargetPath) {
		if t.Get("push").Bool() {
			enabled[t.Get("name").Str()] = true
		}
	}
	dropped := false
	for tn, t := range s.st.Targets {
		if t != nil && t.OwnFile && !enabled[tn] {
			s.dropOwnFileLocked(tn, t)
			dropped = true
		}
	}
	if dropped {
		s.save()
	}
}

// resend pushes the file a target's failed push was of, from the box. It reports false when the box
// no longer has that file.
func (s *Subsystem) resend(ctx context.Context, env *recon.ActionEnv, tn string) bool {
	s.mu.Lock()
	file := ""
	if t := s.st.Targets[tn]; t != nil {
		file = t.LastFile
	}
	s.mu.Unlock()
	p, ok := backup.ParseName(file)
	if !ok || checkFile(file) != nil {
		return false
	}
	path := filepath.Join(s.o.Dir, file)
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	s.runMu.Lock()
	defer s.runMu.Unlock()
	now := s.o.Now()
	e := env.Running()
	var row schema.EffRow
	found := false
	for _, t := range e.Rows(system.BackupTargetPath) {
		if t.Get("name").Str() == tn && t.Get("push").Bool() {
			row, found = t, true
		}
	}
	if !found {
		return true // turned off or removed meanwhile: nothing is owed
	}
	before := s.alertKey()
	err = s.push(ctx, row, p.Box, file, path, fi.Size(), true)
	s.mu.Lock()
	if err != nil {
		s.retryAt = now.Add(s.o.Retry)
	} else {
		s.settleRetryLocked(e, now)
		// A file made for this target alone has done its work (A-3181).
		if t := s.st.Targets[tn]; t != nil && t.OwnFile {
			t.OwnFile = false
			if rerr := os.Remove(path); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
				s.o.Log.Warn("removing a pushed backup made for one target", "target", tn, "error", rerr)
			}
		}
	}
	s.save()
	s.mu.Unlock()
	s.refresh(ctx, env, before)
	return true
}

func (s *Subsystem) alertKey() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	var parts []string
	parts = append(parts, s.st.LocalErr)
	for n, t := range s.st.Targets {
		parts = append(parts, n+"="+t.LastError)
	}
	sort.Strings(parts)
	return strings.Join(parts, "\n")
}

// refresh updates the alarms when what they say changed.
func (s *Subsystem) refresh(ctx context.Context, env *recon.ActionEnv, before string) {
	if s.alertKey() == before || env.Reconcile == nil {
		return
	}
	if err := env.Reconcile(ctx, "a backup finished"); err != nil {
		s.o.Log.Warn("reconciling after a backup", "error", err)
	}
}

// prune removes this box's older backups past local-keep. The file just made is never removed. held
// is why nothing was removed, when the files' times can't be trusted (backup.Prune).
func (s *Subsystem) prune(name, box string, keep int) (held string, err error) {
	var names []string
	for _, f := range s.localFiles() {
		names = append(names, f.name)
	}
	del, held := backup.Prune(names, box, keep, name)
	if held != "" {
		s.o.Log.Warn("backup retention on the box held", "reason", held)
	}
	for _, n := range del {
		if err := os.Remove(filepath.Join(s.o.Dir, n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return held, fmt.Errorf("removing an old backup from the box: %w", err)
		}
	}
	return held, nil
}

// push puts the file at one target, checks it is there whole, and removes this box's older files
// past the target's keep. Its result is the target's status.
// The file is read from path as it goes: the data has no limit on the whole, and the clients end a
// transfer that stops moving for the target's timeout (A-2713).
//
// again is a retry of a file that may be there already, as a push that failed after the target took
// the file; the size check below then decides whether it is whole.
func (s *Subsystem) push(ctx context.Context, row schema.EffRow, box, name, path string, size int64, again bool) (err error) {
	tn := row.Get("name").Str()
	var files, pruned int
	held := ""
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.load()
		t := s.target(tn)
		// A file kept for this target alone is let go when its last file moves on: the box keeps one a
		// target, not one a run.
		if t.OwnFile && t.LastFile != name {
			s.dropOwnFileLocked(tn, t)
		}
		t.Ran, t.LastRun, t.LastFile, t.LastSize = true, s.o.Now(), name, size
		t.PruneHeld = held
		if err != nil {
			t.LastError = err.Error()
			s.o.Log.Warn("backup push failed", "target", tn, "error", err)
			return
		}
		t.LastError, t.LastSuccess, t.Files, t.Pruned = "", s.o.Now(), files, pruned
	}()
	open := s.o.Open
	if open == nil {
		open = s.openTarget
	}
	t, err := open(ctx, row)
	if err != nil {
		return err
	}
	defer t.Close()
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("pushing: %w", err)
	}
	err = t.Put(ctx, name, f, size)
	f.Close()
	if err != nil && !(again && errors.Is(err, fs.ErrExist)) {
		return fmt.Errorf("pushing: %w", err)
	}
	list, err := t.List(ctx)
	if err != nil {
		return fmt.Errorf("listing after the push: %w", err)
	}
	found := false
	var names []string
	for _, o := range list {
		names = append(names, o.Name)
		if o.Name == name {
			found = true
			if o.Size != size {
				return fmt.Errorf("the file at the target is %d bytes, not the %d sent", o.Size, size)
			}
		}
	}
	if !found {
		return errors.New("the file is not at the target after the push")
	}
	del, held := backup.Prune(names, box, int(row.Get("keep").Int()), name)
	if held != "" {
		s.o.Log.Warn("backup retention held", "target", tn, "reason", held)
	}
	for _, n := range del {
		if err := t.Delete(ctx, n); err != nil {
			return fmt.Errorf("removing an old backup %s: %w", n, err)
		}
		pruned++
	}
	files = countOwn(names, box) - pruned
	return nil
}

func countOwn(names []string, box string) int {
	own := backup.BoxName(box)
	n := 0
	for _, x := range names {
		if p, ok := backup.ParseName(x); ok && p.Box == own {
			n++
		}
	}
	return n
}

// localAddr is the source address for a connection to host, from src-address: an address, or an
// interface's name, whose address of the host's family it follows.
func localAddr(ctx context.Context, src, host string) (netip.Addr, error) {
	if src == "" {
		return netip.Addr{}, nil
	}
	if a, err := netip.ParseAddr(src); err == nil {
		return a, nil
	}
	var want netip.Addr
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		want = a
	} else {
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(addrs) == 0 {
			return netip.Addr{}, fmt.Errorf("src-address %s: can't look up %s", src, host)
		}
		want = addrs[0]
	}
	ifi, err := net.InterfaceByName(src)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("src-address %s: %w", src, err)
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err == nil && p.Addr().Is4() == want.Unmap().Is4() && !p.Addr().IsLinkLocalUnicast() {
			return p.Addr(), nil
		}
	}
	return netip.Addr{}, fmt.Errorf("src-address %s has no address of the family of %s", src, host)
}

// openTarget builds a client from a target's settings, reading its secrets from the store.
func (s *Subsystem) openTarget(ctx context.Context, row schema.EffRow) (remote.Target, error) {
	secret := func(field string) ([]byte, error) {
		ref := row.Get(field).Str()
		if ref == "" {
			return nil, nil
		}
		p, err := s.o.Secrets.Get(ref)
		if err != nil {
			return nil, fmt.Errorf("%s can't be read: %w", field, err)
		}
		return p, nil
	}
	timeout := time.Minute
	if d, e := schema.ParseDuration(row.Get("timeout").Str()); e == nil && d > 0 {
		timeout = d
	}
	switch row.Get("type").Str() {
	case "sftp":
		host := row.Get("sftp-host").Str()
		la, err := localAddr(ctx, row.Get("src-address").Str(), host)
		if err != nil {
			return nil, err
		}
		key, err := secret("sftp-key")
		if err != nil {
			return nil, err
		}
		pw, err := secret("sftp-password")
		if err != nil {
			return nil, err
		}
		return remote.DialSFTP(ctx, remote.SFTPConfig{
			Address: net.JoinHostPort(host, fmt.Sprint(row.Get("sftp-port").Int())), User: row.Get("sftp-user").Str(),
			Key: key, Password: string(pw), HostKey: row.Get("sftp-host-key").Str(), Path: row.Get("sftp-path").Str(),
			LocalAddr: la, Timeout: timeout})
	case "s3":
		ep := row.Get("s3-endpoint").Str()
		host := strings.TrimPrefix(strings.TrimPrefix(ep, "https://"), "http://")
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		la, err := localAddr(ctx, row.Get("src-address").Str(), host)
		if err != nil {
			return nil, err
		}
		sk, err := secret("s3-secret-key")
		if err != nil {
			return nil, err
		}
		var pool *x509.CertPool
		if pem := row.Get("s3-ca-certificate").Str(); pem != "" {
			pool = x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(pem)) {
				return nil, errors.New("s3-ca-certificate holds no certificate")
			}
		}
		return remote.NewS3(remote.S3Config{Endpoint: ep, Region: row.Get("s3-region").Str(), Bucket: row.Get("s3-bucket").Str(),
			Prefix: row.Get("s3-prefix").Str(), AccessKey: row.Get("s3-access-key").Str(), SecretKey: string(sk),
			VirtualHost: !row.Get("s3-path-style").Bool(), RootCAs: pool, LocalAddr: la, Timeout: timeout})
	}
	return nil, errors.New("unknown target type")
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string {
	return []string{system.BackupPath, system.BackupTargetPath}
}

// Action implements recon.ActionSource. The engine has checked the permission each needs that is
// about the path; what depends on the file is checked where the engine reads it.
func (s *Subsystem) Action(ctx context.Context, path, name string, row *schema.EffRow, selector string, args map[string]any) (map[string]any, error) {
	env := recon.ActionEnvFrom(ctx)
	if env == nil {
		return nil, errors.New("no way back to the engine")
	}
	str := func(k string) string { v, _ := args[k].(string); return v }
	if path == system.BackupTargetPath {
		if row == nil {
			return nil, errors.New("this action is on a target: name one")
		}
		return s.targetAction(ctx, env, *row, name)
	}
	e := env.Running()
	cfg, _ := settings(e)
	switch name {
	case "run-now":
		res, err := s.runAll(ctx, env, "", "run-now")
		return res, err
	case "create":
		pass := str("passphrase")
		if pass == "" {
			var err error
			if pass, err = s.passphrase(cfg); err != nil {
				return nil, err
			}
		}
		withSecrets := cfg.Get("include-secrets").Bool()
		if v, ok := args["include-secrets"].(bool); ok {
			withSecrets = v
		}
		withData := true
		if v, ok := args["include-datasets"].(bool); ok {
			withData = v
		}
		s.runMu.Lock()
		m, err := s.make(ctx, env, e, cfg, pass, withSecrets, withData, true)
		if err != nil {
			s.runMu.Unlock()
			return nil, err
		}
		fname, hdr := m.name, m.hdr
		held, err := s.prune(fname, hdr.Box, int(cfg.Get("local-keep").Int()))
		if err == nil {
			s.mu.Lock()
			s.load()
			s.st.PruneHeld = held
			s.save()
			s.mu.Unlock()
		}
		s.runMu.Unlock()
		if err != nil {
			return nil, err
		}
		out := map[string]any{"file": fname, "size": m.size, "has-secrets": hdr.HasSecrets, "datasets": hdr.Datasets}
		if held != "" {
			out["retention-held"] = held
		}
		return out, nil
	case "list":
		var out []string
		for _, f := range s.localFiles() {
			out = append(out, f.line())
		}
		if out == nil {
			out = []string{}
		}
		return map[string]any{"backups": out}, nil
	case "download":
		f := str("file")
		if err := checkFile(f); err != nil {
			return nil, err
		}
		return s.download(f)
	case "upload":
		if _, err := s.dir(); err != nil {
			return nil, err
		}
		c, err := s.up.ChunkFrom(args, "file")
		if err != nil {
			return nil, s.up.Refuse("data", err)
		}
		res, err := s.up.Receive(c, nil)
		if err != nil {
			return nil, s.up.Refuse("file", err)
		}
		if up, _ := res["uploaded"].(bool); up {
			res["file"] = c.Name
			if hdr, err := s.headerOf(c.Name); err == nil {
				res["box"], res["revision"], res["has-secrets"] = hdr.Box, hdr.Revision, hdr.HasSecrets
			}
		}
		return res, nil
	case "delete":
		f := str("file")
		if err := checkFile(f); err != nil {
			return nil, err
		}
		if err := os.Remove(filepath.Join(s.o.Dir, f)); err != nil {
			return nil, noFile(f, err)
		}
		return map[string]any{"deleted": f}, nil
	case "restore-preview", "restore-personal", "restore-datasets":
		if name == "restore-datasets" && s.o.Datasets == nil {
			return nil, recon.Unavailable("E-BACKUP-9", "this box can't write container volumes")
		}
		// The file is read as it comes, from the box or the target (A-2711).
		rc, err := s.fetch(ctx, e, str("target"), str("file"))
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		if name == "restore-datasets" {
			return env.RestoreDatasets(rc, str("passphrase"), func(imgs []backup.DatasetImage, src backup.VolumeSource) (map[string]any, error) {
				return s.o.Datasets.Restore(ctx, e, imgs, src)
			})
		}
		if name == "restore-personal" {
			return env.RestorePersonal(rc, str("passphrase"))
		}
		keep, _ := args["keep-node-specific"].(bool)
		return env.RestoreBackup(str("candidate"), rc, str("passphrase"), keep)
	}
	return nil, fmt.Errorf("no action %s", name)
}

func (s *Subsystem) read(f string) ([]byte, error) {
	if err := checkFile(f); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(s.o.Dir, f))
	if err != nil {
		return nil, err
	}
	return data, nil
}

// fetch opens a backup on the box, or at a target, to read as it comes.
func (s *Subsystem) fetch(ctx context.Context, e *schema.Effective, target, file string) (io.ReadCloser, error) {
	if err := checkFile(file); err != nil {
		return nil, err
	}
	if target == "" {
		f, err := os.Open(filepath.Join(s.o.Dir, file))
		if err != nil {
			return nil, noFile(file, err)
		}
		return f, nil
	}
	for _, r := range e.Rows(system.BackupTargetPath) {
		if r.Get("name").Str() == target {
			open := s.o.Open
			if open == nil {
				open = s.openTarget
			}
			t, err := open(ctx, r)
			if err != nil {
				return nil, err
			}
			rc, err := t.Get(ctx, file)
			if err != nil {
				t.Close()
				return nil, err
			}
			return &targetFile{ReadCloser: rc, t: t}, nil
		}
	}
	return nil, recon.BadArg("target", "E-BACKUP-8", "no target %s", target)
}

// targetFile is a file being read from a target, which is closed with it.
type targetFile struct {
	io.ReadCloser
	t remote.Target
}

func (f *targetFile) Close() error {
	err := f.ReadCloser.Close()
	if terr := f.t.Close(); err == nil {
		err = terr
	}
	return err
}

func (s *Subsystem) targetAction(ctx context.Context, env *recon.ActionEnv, row schema.EffRow, name string) (map[string]any, error) {
	tn := row.Get("name").Str()
	open := s.o.Open
	if open == nil {
		open = s.openTarget
	}
	switch name {
	case "run-now":
		return s.runAll(ctx, env, tn, "run-now")
	case "list", "test":
		t, err := open(ctx, row)
		if err != nil {
			return nil, err
		}
		defer t.Close()
		list, err := t.List(ctx)
		if err != nil {
			return nil, fmt.Errorf("listing: %w", err)
		}
		if name == "list" {
			out := []string{}
			for _, o := range list {
				out = append(out, fmt.Sprintf("%s %d %s", o.Name, o.Size, rfc(o.Modified)))
			}
			return map[string]any{"files": out}, nil
		}
		// A name of its own each time, as Put never replaces: one left by a test that couldn't
		// remove it doesn't stop the next.
		probe := "flintwall-test-" + backup.Tag() + ".tmp"
		body := []byte("flintwall backup target test\n")
		if err := remote.PutBytes(ctx, t, probe, body); err != nil {
			return nil, fmt.Errorf("writing: %w", err)
		}
		got, err := remote.GetBytes(ctx, t, probe, int64(len(body))+1)
		if err != nil {
			return nil, fmt.Errorf("reading back: %w", err)
		}
		if !bytes.Equal(got, body) {
			return nil, errors.New("what was read back is not what was written")
		}
		if err := t.Delete(ctx, probe); err != nil {
			return nil, fmt.Errorf("removing the test file: %w", err)
		}
		return map[string]any{"ok": true, "files": len(list)}, nil
	}
	return nil, fmt.Errorf("no action %s", name)
}

// noFile says a file the caller named is not on the box; any other failure of err is the box's.
func noFile(f string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return recon.BadArg("file", "E-BACKUP-7", "%s is not a backup file here", f)
	}
	return err
}

func isNil(s Secrets) bool {
	if s == nil {
		return true
	}
	p, ok := s.(*store.Secrets)
	return ok && p == nil
}

// download answers a backup on the box as a file to fetch: its length and hash are read once, here, as a
// stream, and the file is read again as the download is written, so the core never holds it (A-2714).
func (s *Subsystem) download(f string) (map[string]any, error) {
	path := filepath.Join(s.o.Dir, f)
	fh, err := os.Open(path)
	if err != nil {
		return nil, noFile(f, err)
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, recon.BadArg("file", "E-BACKUP-7", "%s is not a backup file here", f)
	}
	h := sha256.New()
	if _, err := io.Copy(h, fh); err != nil {
		return nil, err
	}
	return map[string]any{"file": &recon.File{Name: f, Size: st.Size(), SHA256: hex.EncodeToString(h.Sum(nil)), Secret: true,
		Open: func() (io.ReadCloser, error) { return os.Open(path) }}}, nil
}

// headerOf reads the header of a backup on the box.
func (s *Subsystem) headerOf(f string) (backup.Header, error) {
	fh, err := os.Open(filepath.Join(s.o.Dir, f))
	if err != nil {
		return backup.Header{}, err
	}
	defer fh.Close()
	b := make([]byte, backup.HeadMax)
	n, _ := io.ReadFull(fh, b)
	return backup.ReadHeader(b[:n])
}

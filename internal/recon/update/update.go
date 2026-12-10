// Package update runs /system/update in the core: the settings, the scheduled check of the release
// index, the alarms, and the actions that check, verify and trust. The box's work is fw-update, in
// the image, which this runs as root and reads the state of (A-601). Step 1 of the update flow
// (docs/design/update-flow-design.md); the install state machine, the download and the offline
// routes come in later steps and are listed in internal/schema/catalog/gaps.go.
package update

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/safefs"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/update/box"
)

// Secrets is the secret store, as far as the update settings read it.
type Secrets interface {
	Get(ref string) ([]byte, error)
}

// ExecFunc runs a program to its end and returns what it wrote. A program that exits non-zero
// returns its output and an error, because fw-update prints a failed check's result before it
// fails.
type ExecFunc func(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)

// Options say where things are.
type Options struct {
	// FWUpdate is the image's fw-update. Empty, as in a test daemon, the subsystem is inert: no check
	// runs, no alarm is raised, and an action says there is no fw-update.
	FWUpdate string
	// Dir is where the core keeps flow.json: the state dataset's update directory, beside the files
	// fw-update keeps there.
	Dir string
	// SourcesFile is the image's own list of release sources, one URL a line.
	SourcesFile string
	// Staging is where release files are staged, for verify.
	Staging string
	Secrets Secrets
	Log     *slog.Logger
	// Now is the wall clock, Mono a monotonic one from any start, Rand a random number in [0, n),
	// and Exec runs programs. Tests replace each.
	Now  func() time.Time
	Mono func() time.Duration
	Rand func(n int64) int64
	Exec ExecFunc
	// ClockState says how the clock is kept, for the alarm about an expired index: chrony's state,
	// or empty when not known.
	ClockState func() string
	// Notify shows a message to every open session until the time given, and returns what ends it.
	// Nil, as in a test daemon, shows nothing.
	Notify func(text string, until time.Time) (end func())
	// ExecUpdater runs a program as the updater's own user (uid 994, no capabilities, group 994): the
	// download and the network half of a check. Nil, as in a test daemon, runs the whole check as
	// Exec does and refuses a download: nothing of the network is then ever run as root unasked.
	ExecUpdater ExecFunc
	// Net runs ip and nft for download-via, and NetStdin runs nft with a script. Nil, as in a test
	// daemon, manages no rules: download-via is then refused at a download rather than ignored.
	Net      ExecFunc
	NetStdin func(ctx context.Context, stdin, name string, args ...string) (stdout, stderr []byte, err error)
	// PairEnv gives an environment that may act for the pair's update on this box, as the system: the
	// peer's install and revert are asked for over the pair's channel, with no user.
	PairEnv func() *recon.ActionEnv
	// PairRole is this box's HA role: a revert asked for by the pair's other box gives an active role up first.
	PairRole func() string
	// Pair says whether this box is one of an HA pair, and whether its peer answers. Nil, as in a test
	// daemon, is no pair. An install on a box whose peer is reachable needs ack=pair (W-UPDATE-PAIR),
	// which update-pair itself gives.
	Pair func() (inPair, peerReachable bool)
	// Resolve names a source's addresses, for the route the download would take. Nil is the system's.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// Sleep waits between tries and while waiting for a route. Nil is a timer; tests replace it.
	Sleep func(ctx context.Context, d time.Duration) error
	// Head is the running config's revision, for the commits-since column. Nil, as in a test daemon, is 0.
	Head func() int
	// StagingQuota is the most the staging area may hold, in bytes; 0 is a gigabyte, the dataset's quota.
	StagingQuota int64
	// SecretDir is a directory on a tmpfs, root's with the updater's group allowed to read, where the
	// proxy's password is put for the length of one run, so it is never written to the pool.
	// Empty, as in a test daemon, keeps it with the other input files of the run.
	SecretDir string
	// DownloadDir is where a download is kept before it is staged: Staging/download, owned by the
	// updater's user. Empty takes that.
	DownloadDir string
	// Tick is how often Run looks at the schedule: 1s if zero. AlertEvery is how often it re-reads
	// fw-update's status and the alarms: 1m if zero.
	Tick, AlertEvery time.Duration
}

// Subsystem is the update reconciler. It applies nothing: there is nothing in the kernel to
// configure, and its work happens on its own timer and when asked.
type Subsystem struct {
	o Options
	// ownerFor lets a test that runs without the right to chown choose the owner of the download directory;
	// nil keeps the one the updater needs. Set only by tests.
	ownerFor func(uid int) int

	checkMu sync.Mutex // one check at a time

	// verifyFile and verifyRoot are the one slot each of a verify of a staged file and of the running
	// version: a reader may ask for either, and each copies, mounts or hashes as root.
	verifyFile, verifyRoot atomic.Bool

	mu       sync.Mutex
	flow     flowState
	loaded   bool
	snap     snapshot
	checking bool
	catchup  time.Time
	started  bool
	lastKey  string
	lastMono time.Duration
	haveMono bool
	dir      *store.Dir

	// The install in progress (flow.go): the job doing its work, the context jobs run under, whether
	// the commit hold is on ahead of the arm, and what ends the reboot countdown's notice.
	job       *job
	base      context.Context
	arming    bool
	// recoverDeferred is a start that could not read fw-update's status: the flow is kept as it was and
	// reconciled at the first good read.
	recoverDeferred bool
	upMu      sync.Mutex // one upload call at a time
	endNotice func()

	// The updater's last route answers, for status (download.go).
	route   []Answer
	routeAt time.Time

	// groupErr is why the last updater run, or the sweep at the start, could not have a control
	// group of its own: the update-run-group alarm while it is set (A-2068).
	groupErr string
}

// flowState is what the core keeps in flow.json (update-flow-design.md). Later steps add the
// install state machine's fields to it.
type flowState struct {
	// First is when the core first ran with the update flow, which the stale alarm counts from on a
	// box that has never checked.
	First time.Time `json:"first,omitzero"`
	// Offset and Interval are the box's slot, in seconds: the offset was picked for that interval.
	Offset   int64 `json:"offset"`
	Interval int64 `json:"interval"`
	// LastAttempt is the wall time the last check started, LastOK the last that worked.
	LastAttempt time.Time `json:"last-attempt,omitzero"`
	LastOK      time.Time `json:"last-ok,omitzero"`
	Failures    int       `json:"failures,omitempty"`
	RetryAt     time.Time `json:"retry-at,omitzero"`

	// Install is the install in progress, or the last that failed (flow.go). History is the attempts
	// that ended before they were armed. Report is the last preflight. Missed says an install
	// scheduled for a time the core was not running was not started.
	Install *installState `json:"install,omitempty"`
	History []histItem    `json:"history,omitempty"`
	Report  *reportDoc    `json:"report,omitempty"`
	Missed  string        `json:"missed,omitempty"`
	// DownloadFailures counts downloads that failed in a row, and DownloadError says how the last did.
	DownloadFailures int    `json:"download-failures,omitempty"`
	DownloadError    string `json:"download-error,omitempty"`
}

type snapshot struct {
	St  *box.Status
	At  time.Time
	Err string
}

// New returns the subsystem.
func New(o Options) *Subsystem {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Mono == nil {
		start := time.Now()
		o.Mono = func() time.Duration { return time.Since(start) }
	}
	if o.Rand == nil {
		o.Rand = func(n int64) int64 {
			v, err := rand.Int(rand.Reader, big.NewInt(n))
			if err != nil {
				return time.Now().UnixNano() % n
			}
			return v.Int64()
		}
	}
	if o.Exec == nil {
		o.Exec = func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
			var out, errb bytes.Buffer
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Stdout, cmd.Stderr = &out, &errb
			killWithChildren(cmd)
			err := cmd.Run()
			return out.Bytes(), errb.Bytes(), err
		}
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Staging == "" {
		o.Staging = box.Defaults.Staging
	}
	if o.Tick <= 0 {
		o.Tick = time.Second
	}
	if o.AlertEvery <= 0 {
		o.AlertEvery = time.Minute
	}
	s := &Subsystem{o: o}
	if run := o.ExecUpdater; run != nil {
		// Every run says whether it had its control group, for the alarm (A-2068).
		s.o.ExecUpdater = func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
			out, errb, err := run(ctx, name, args...)
			s.noteGroup(err)
			return out, errb, err
		}
	}
	return s
}

// noteGroup keeps whether an updater run failed for want of its control group. Any run that got
// one, whatever its own outcome, clears it.
func (s *Subsystem) noteGroup(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if errors.Is(err, ErrUpdaterCgroup) {
		s.groupErr = err.Error()
	} else {
		s.groupErr = ""
	}
}

// sweepRuns ends the updater runs a core that stopped during one left behind (A-2068).
var sweepRuns = SweepUpdaterRuns

// sweep is sweepRuns at the start, said in the log and, when it fails, by the alarm.
func (s *Subsystem) sweep() {
	n, err := sweepRuns()
	if n > 0 {
		s.o.Log.Warn("update: ended what updater runs left by an earlier start of the core still had running", "runs", n)
	}
	if err != nil {
		s.o.Log.Error("update: the updater runs left by an earlier start of the core could not all be ended", "error", err)
		s.mu.Lock()
		s.groupErr = err.Error()
		s.mu.Unlock()
	}
}

var (
	_ recon.Subsystem    = (*Subsystem)(nil)
	_ recon.StatusSource = (*Subsystem)(nil)
	_ recon.ViewSource   = (*Subsystem)(nil)
	_ recon.ActionSource = (*Subsystem)(nil)
	_ recon.Alerter      = (*Subsystem)(nil)
)

// Settings are /system/update's settings the core itself uses.
type Settings struct {
	Channel     string
	Sources     []string
	CAPEM       string // the source-ca certificate's PEM, or empty
	CAMissing   string // source-ca names a certificate that has no PEM yet
	Proxy       string
	PasswordRef string
	Interval    time.Duration
	Stale       time.Duration
	Overdue     time.Duration
	Skip        string
	HoldBelow   string

	// The install's: reboot-delay, backup-before and the trial's settings, which fw-update takes as
	// flags.
	RebootDelay    time.Duration
	BackupBefore   []string
	Strictness     string
	Confirm        string
	ConfirmTimeout time.Duration
	Grace, Timeout time.Duration
	Watchdog       time.Duration
	Keep           int
	HealthChecks   []string
	IncludeAddons  bool

	// The download's: download-rate in bits a second (0 is unlimited) and download-via, as written
	// and resolved. ViaLines is what the kernel must hold for it (Actual reads the same form back).
	Rate     int64
	ViaItems []string
	Via      Via
	ViaLines []string
}

func settingsFromRow(row schema.EffRow) Settings {
	dur := func(name string) time.Duration {
		d, _ := schema.ParseDuration(row.Get(name).Str())
		return d
	}
	word := func(name string) string {
		if v := row.Get(name).Str(); v != "none" {
			return v
		}
		return ""
	}
	st := Settings{Channel: row.Get("channel").Str(), Proxy: row.Get("proxy").Str(), PasswordRef: row.Get("proxy-password").Str(),
		Interval: dur("check-interval"), Stale: dur("check-stale"), Overdue: dur("security-overdue"),
		Skip: word("skip"), HoldBelow: word("hold-below")}
	for _, v := range row.Get("source").Items() {
		st.Sources = append(st.Sources, v.Str())
	}
	st.RebootDelay, st.ConfirmTimeout, st.Grace, st.Timeout, st.Watchdog = dur("reboot-delay"), dur("manual-confirm-timeout"), dur("health-grace"), dur("health-timeout"), dur("trial-watchdog")
	st.Strictness, st.Confirm, st.Keep = row.Get("health-strictness").Str(), row.Get("confirm").Str(), int(row.Get("keep-versions").Int())
	st.IncludeAddons = row.Get("health-include-addons").Bool()
	if v := row.Get("download-rate"); !v.IsZero() && !v.IsWord("unlimited") {
		st.Rate = v.Int()
	}
	for _, v := range row.Get("download-via").Items() {
		st.ViaItems = append(st.ViaItems, v.Str())
	}
	st.Via = ParseVia(st.ViaItems, row.Effective())
	st.ViaLines = st.Via.Lines()
	for _, v := range row.Get("backup-before").Items() {
		st.BackupBefore = append(st.BackupBefore, v.Str())
	}
	for _, v := range row.Get("health-checks").Items() {
		st.HealthChecks = append(st.HealthChecks, v.Str())
	}
	if id := row.Get("source-ca").Str(); id != "" {
		if c, ok := row.Effective().Row("/system/certificate", id); ok {
			st.CAPEM = system.TrustedPEM(c)
		}
		if st.CAPEM == "" {
			st.CAMissing = id
		}
	}
	return st
}

func settingsOf(e *schema.Effective) (Settings, bool) {
	if e == nil {
		return Settings{}, false
	}
	rows := e.Rows(system.UpdatePath)
	if len(rows) == 0 {
		return Settings{}, false
	}
	return settingsFromRow(rows[0]), true
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "update" }

// DependsOn implements recon.Subsystem.
func (s *Subsystem) DependsOn() []string { return nil }

// Desired implements recon.Subsystem: the settings the alarms are judged by.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	st, _ := settingsOf(e)
	if st.Channel == "" {
		st.Channel = "testing"
	}
	return st, nil
}

// Actual implements recon.Subsystem: the updater's rules, read from the kernel. The one thing this
// subsystem puts in the kernel is download-via's (A-1394).
func (s *Subsystem) Actual(ctx context.Context) (recon.State, error) {
	if s.inert() || s.o.Net == nil {
		return Settings{}, nil
	}
	lines, err := s.readVia(ctx)
	if err != nil {
		return nil, err
	}
	return Settings{ViaLines: lines}, nil
}

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	if s.inert() || s.o.Net == nil {
		return nil
	}
	d, _ := desired.(Settings)
	var got []string
	if a, ok := actual.(Settings); ok {
		got = a.ViaLines
	}
	return viaPlan(d.ViaLines, got, d.Via)
}

// Check implements recon.Subsystem.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem.
func (s *Subsystem) Apply(ctx context.Context, ops []recon.Op) error {
	for _, op := range ops {
		if v, ok := op.Data.(Via); ok {
			if err := s.applyVia(ctx, v); err != nil {
				return fmt.Errorf("download-via: %w", err)
			}
		}
	}
	return nil
}

// Verify implements recon.Subsystem: the rules the kernel holds are the ones wanted.
func (s *Subsystem) Verify(ctx context.Context, want recon.State) []recon.Drift {
	if s.inert() || s.o.Net == nil {
		return nil
	}
	d, _ := want.(Settings)
	got, err := s.readVia(ctx)
	if err != nil {
		return []recon.Drift{{Object: "download-via", Want: strings.Join(d.ViaLines, "; "), Got: "unreadable: " + err.Error()}}
	}
	if slices.Equal(got, d.ViaLines) {
		return nil
	}
	return []recon.Drift{{Object: "download-via", Want: strings.Join(d.ViaLines, "; "), Got: strings.Join(got, "; ")}}
}

func (s *Subsystem) inert() bool { return s.o.FWUpdate == "" }

// loadFlow reads flow.json once. A file that can't be read is a fresh state and a log line: it
// holds a slot and times, which are made again, and nothing a check depends on for safety (the
// rollback protection is fw-update's).
func (s *Subsystem) loadFlow() {
	if s.loaded {
		return
	}
	s.loaded = true
	if s.o.Dir == "" {
		return
	}
	if err := os.MkdirAll(s.o.Dir, 0o700); err != nil {
		s.o.Log.Error("update state directory", "error", err)
		return
	}
	d, err := store.OpenDir(s.o.Dir)
	if err != nil {
		s.o.Log.Error("update state directory", "error", err)
		return
	}
	s.dir = d
	var f flowState
	if _, err := d.Load("flow.json", &f); err != nil {
		s.o.Log.Error("update flow.json can't be read, so the check's slot is picked again", "error", err)
		return
	}
	s.flow = f
}

func (s *Subsystem) saveFlow() {
	if s.dir == nil {
		return
	}
	if err := s.dir.Save("flow.json", s.flow); err != nil {
		s.o.Log.Error("saving update flow.json", "error", err)
	}
}

// sources are the release sources in effect: the configured ones, or else the image's own list. A
// list that can't be used says why, and the caller raises update-no-source with it.
func (s *Subsystem) sources(st Settings) ([]string, string) {
	if len(st.Sources) > 0 {
		return st.Sources, ""
	}
	if s.o.SourcesFile == "" {
		return nil, "no source is configured, and this daemon has no list of the image's"
	}
	b, err := os.ReadFile(s.o.SourcesFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "no source is configured, and the image has no list of sources (" + s.o.SourcesFile + ")"
	}
	if err != nil {
		return nil, "the image's list of sources can't be read: " + err.Error()
	}
	list, why := ParseSources(string(b))
	if why != "" {
		return nil, "the image's list of sources is wrong: " + why
	}
	if len(list) == 0 {
		return nil, "no source is configured, and the image's list is empty until public releases"
	}
	return list, ""
}

// ParseSources reads the image's list of sources: one base URL a line, with blank lines and #
// comments. A line that is not an https or http URL with a host refuses the whole file, because a
// source dropped without a word is a mirror that was never asked.
func ParseSources(text string) ([]string, string) {
	var out []string
	for i, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		// Read as a configured source is, so a URL has one spelling whichever list it came from.
		v, err := system.UpdateSourceType.Normalize(l)
		if err != nil {
			return nil, fmt.Sprintf("line %d: %v", i+1, err)
		}
		l = v.Str()
		if slices.Contains(out, l) {
			return nil, fmt.Sprintf("line %d: %s is listed twice", i+1, l)
		}
		out = append(out, l)
	}
	if len(out) > 8 {
		return nil, fmt.Sprintf("%d sources, and the most is 8", len(out))
	}
	return out, ""
}

// jsonMap turns a value into the generic form an action returns.
func jsonMap(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(b, &out)
}

// rootUID is 0 when the core runs as root, which can give a file a group; -1, leave it, otherwise.
func rootUID() int {
	if os.Geteuid() == 0 {
		return 0
	}
	return -1
}

func rfc(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

// tempFile writes a file the check passes to fw-update, readable by root alone, and returns its
// path and the function that removes it.
func (s *Subsystem) tempFile(data []byte) (string, func(), error) { return s.tempFileFor(data, true) }

// secretFile writes a secret for the length of one run. Where the updater is run as its own user and
// there is a SecretDir it goes there, a directory on a tmpfs made as the other input files are
// (A-1965): root's, the updater's group may read it, nobody else can change a name in it. Otherwise
// it is tempFile.
func (s *Subsystem) secretFile(data []byte) (string, func(), error) {
	if s.o.SecretDir == "" || s.o.ExecUpdater == nil {
		return s.tempFile(data)
	}
	return s.inputFile(data, true, s.o.SecretDir)
}

// tempFileFor is tempFile for a file the updater's user reads (forUpdater), or one only root does.
func (s *Subsystem) tempFileFor(data []byte, forUpdater bool) (string, func(), error) {
	return s.inputFile(data, forUpdater, "")
}

// inputFile is tempFileFor with the directory of the updater's input files given: inputDir() when
// empty.
func (s *Subsystem) inputFile(data []byte, forUpdater bool, inDir string) (string, func(), error) {
	dir := s.o.Dir
	updater := forUpdater && s.o.ExecUpdater != nil
	mode := os.FileMode(0o600)
	if updater {
		// The updater's user reads these. They are root's, readable by its group, in a directory only
		// root can change: in the updater's own, it could swap a new name for a link before an owner
		// was set (A-1965).
		dir, mode = inDir, 0o640
		if dir == "" {
			dir = s.inputDir()
		}
		gid := UpdaterUID
		if rootUID() != 0 {
			gid = -1
		}
		if err := safefs.MkdirOwned(dir, 0o750, rootUID(), gid); err != nil {
			return "", nil, err
		}
	}
	if dir == "" {
		dir = os.TempDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", nil, err
	}
	f, err := os.CreateTemp(dir, ".fwu-check-")
	if err != nil {
		return "", nil, err
	}
	name := f.Name()
	rm := func() { os.Remove(name) }
	if updater && rootUID() == 0 {
		if err := f.Chown(0, UpdaterUID); err != nil {
			f.Close()
			rm()
			return "", nil, err
		}
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		rm()
		return "", nil, err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		rm()
		return "", nil, err
	}
	if err := f.Close(); err != nil {
		rm()
		return "", nil, err
	}
	return filepath.Clean(name), rm, nil
}

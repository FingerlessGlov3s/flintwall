package disk

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/platform"
	"flintwall.org/flintwall/internal/tz"
)

// Options say where things are.
type Options struct {
	Dir      string // baselines, on the state dataset
	Smartctl string
	Zpool    string
	Log      *slog.Logger
	// Exec runs a program. Tests replace it.
	Exec func(ctx context.Context, name string, args ...string) ([]byte, error)
	Now  func() time.Time
	// ZpoolTimeout and SmartTimeout cut a call to zpool (10 s when zero) or smartctl (60 s) that
	// hangs, as a suspended pool can make zpool do (A-1417).
	ZpoolTimeout, SmartTimeout time.Duration
	// ZedPidfile is the ZFS event daemon's pid file. With it set, the daemon not running is an alarm:
	// it is started once at boot and nothing starts it again, and it is killed at its memory limit when
	// a pool's events flood it. Empty checks nothing, as on a machine with no such daemon.
	ZedPidfile string
	// ProcDir is where process directories are (/proc when empty); tests replace it.
	ProcDir string
	// SysDir is /sys, which says what namespaces an NVMe controller carries; tests replace it.
	SysDir string
}

// Override is one disk's own settings.
type Override struct {
	Temp, Wear  int // Temp 0 is auto
	Short, Long string
	ERC         string
}

// Settings are what the loops run with.
type Settings struct {
	SMART       bool
	Interval    time.Duration
	Short, Long string
	AvoidScrub  bool
	Wear, Temp  int
	Disks       map[string]Override // by serial, without serial:
}

// Baseline is what an error count was when last acknowledged.
type Baseline struct {
	ErrorLog int64 `json:"error-log"`
	CRC      int64 `json:"udma-crc"`
}

// Event is one ZFS event.
type Event struct {
	Time, Class, Pool, Device string
}

// Subsystem is disk health.
type Subsystem struct {
	o Options

	mu       sync.Mutex
	settings Settings
	applied  bool
	readings map[string]Reading
	readErrs []string
	scanErr  string              // why the last smartctl scan failed, or empty
	lost     map[string]lostDisk // disks that were read before and are not in the last reading
	busy     map[string]string   // programs whose last call hit its time limit
	scanned  int
	lastRead time.Time
	// longStarted is when the core started a long self-test on each drive (by serial), for a drive whose
	// reading does not say which test is on. Dropped once a reading after it shows no test.
	longStarted map[string]time.Time
	baselines   map[string]Baseline
	erc         map[string]string
	events      int
	lastEvent   Event
	// followDown is why the follower of zfs events is not running, and since when (A-4056).
	followDown  string
	followSince time.Time
	// startEvents starts `zpool events -f`: the stream, and a wait for it to end. A field so a test can fail it.
	startEvents func(ctx context.Context) (io.Reader, func(), error)
	lastCheck   time.Time
	wake        chan struct{}
}

// New returns the subsystem.
func New(o Options) *Subsystem {
	if o.Smartctl == "" {
		o.Smartctl = "/usr/sbin/smartctl"
	}
	if o.Zpool == "" {
		o.Zpool = "/usr/sbin/zpool"
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Exec == nil {
		o.Exec = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).Output()
		}
	}
	if o.ZpoolTimeout <= 0 {
		o.ZpoolTimeout = 10 * time.Second
	}
	if o.SmartTimeout <= 0 {
		o.SmartTimeout = 60 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	s := &Subsystem{o: o, readings: map[string]Reading{}, lost: map[string]lostDisk{}, busy: map[string]string{}, baselines: map[string]Baseline{}, erc: map[string]string{}, wake: make(chan struct{}, 1)}
	if data, err := os.ReadFile(filepath.Join(o.Dir, "baselines.json")); err == nil {
		json.Unmarshal(data, &s.baselines)
	}
	s.loadLost()
	return s
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "disk" }

// DependsOn implements recon.Subsystem.
func (s *Subsystem) DependsOn() []string { return nil }

func intOr(v schema.Value) int {
	if v.IsWord("auto") {
		return 0
	}
	return int(v.Int())
}

// Desired implements recon.Subsystem.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	rows := e.Rows(platform.HealthPath)
	if len(rows) == 0 {
		return Settings{}, nil
	}
	r := rows[0]
	d, _ := schema.ParseDuration(r.Get("smart-interval").Str())
	st := Settings{SMART: r.Get("smart").Bool(), Interval: d, Short: r.Get("smart-short-test").Str(), Long: r.Get("smart-long-test").Str(),
		AvoidScrub: r.Get("smart-avoid-scrub").Bool(), Wear: int(r.Get("wear-warn").Int()), Temp: intOr(r.Get("temperature-warn")), Disks: map[string]Override{}}
	for _, o := range e.Rows(platform.SmartPath) {
		if !o.Enabled() {
			continue
		}
		// A threshold the row leaves unset is the box-wide one, not a default of the row's own.
		ov := Override{Temp: st.Temp, Wear: st.Wear, Short: o.Get("smart-short-test").Str(),
			Long: o.Get("smart-long-test").Str(), ERC: o.Get("error-recovery-time").Str()}
		if v := o.Get("temperature-warn"); !v.IsZero() {
			ov.Temp = intOr(v)
		}
		if v := o.Get("wear-warn"); !v.IsZero() {
			ov.Wear = int(v.Int())
		}
		st.Disks[strings.TrimPrefix(o.Get("disk").Str(), "serial:")] = ov
	}
	return st, nil
}

// Actual implements recon.Subsystem: what the loops run with now.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.applied {
		return Settings{Disks: map[string]Override{}}, nil
	}
	return s.settings, nil
}

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	if actual != nil && reflect.DeepEqual(desired, actual) {
		return nil
	}
	return []recon.Op{{Kind: "update", Object: "disk health", Detail: "SMART and the thresholds", Impact: schema.Live, Data: desired}}
}

// Check implements recon.Subsystem.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem: the loops take the settings, and each disk with its own
// error-recovery-time has it written.
func (s *Subsystem) Apply(ctx context.Context, ops []recon.Op) error {
	for _, op := range ops {
		s.mu.Lock()
		s.settings, s.applied = op.Data.(Settings), true
		s.mu.Unlock()
		s.applyERC(ctx)
		s.Wake()
	}
	return nil
}

// applyERC writes error-recovery-time to each present ATA disk with a setting, and reads it back.
func (s *Subsystem) applyERC(ctx context.Context) {
	s.mu.Lock()
	type job struct{ dev, typ, serial, want string }
	var jobs []job
	for ser, o := range s.settings.Disks {
		r, ok := s.readings[ser]
		if !ok || o.ERC == "" || o.ERC == "leave" {
			continue
		}
		jobs = append(jobs, job{r.Device, r.Type, ser, o.ERC})
	}
	s.mu.Unlock()
	for _, j := range jobs {
		out, err := s.smart(ctx, "-d", j.typ, "-l", "scterc,"+j.want, j.dev)
		got := ercOf(string(out))
		if err != nil && got == "" {
			got = "refused: " + lastLine(out, err)
		}
		s.mu.Lock()
		s.erc[j.serial] = got
		s.mu.Unlock()
	}
}

// ercOf reads smartctl -l scterc's "Read: 70 (7.0 seconds)" and "Write: ..." lines.
func ercOf(out string) string {
	var r, w string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "Read:" {
			r = f[1]
		}
		if len(f) >= 2 && f[0] == "Write:" {
			w = f[1]
		}
		if strings.Contains(l, "not supported") {
			return "not supported"
		}
	}
	if r == "" {
		return ""
	}
	return r + "," + w
}

// lastLine is a failed program's reason: the last line of its standard error, which exec's Output keeps in the
// *exec.ExitError and which is where zpool and fw-platform say why, else the last line it printed, else the error
// itself (A-3150).
func lastLine(out []byte, err error) string {
	var ee *exec.ExitError
	if errors.As(err, &ee) && strings.TrimSpace(string(ee.Stderr)) != "" {
		out = ee.Stderr
	}
	l := strings.TrimSpace(string(out))
	if i := strings.LastIndexByte(l, '\n'); i >= 0 {
		l = l[i+1:]
	}
	if l == "" && err != nil {
		return err.Error()
	}
	return l
}

// Verify implements recon.Subsystem: the settings are what the loops have.
func (s *Subsystem) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	a, _ := s.Actual(ctx)
	if !reflect.DeepEqual(desired, a) {
		return []recon.Drift{{Object: "disk health", Field: "settings", Want: "as committed", Got: "different"}}
	}
	return nil
}

// key is how a disk is known: its serial, or its device for one with none, such as a virtual disk.
func key(r Reading) string {
	if r.Serial != "" {
		return r.Serial
	}
	return r.Device
}

// qualified is the key of a reading whose serial another disk reports as well.
func qualified(r Reading) string { return r.Serial + "@" + r.Device }

// put stores r in readings. Two disks reporting one serial (some USB bridges and virtual disks do) can't
// both be known by it, or one would hide the other: each is then known by its serial and its device,
// and an action that names the serial is refused as ambiguous. Which is stored first does
// not matter: a second disk with the serial renames the first.
func put(readings map[string]Reading, r Reading) {
	k := key(r)
	if r.Serial == "" {
		readings[k] = r
		return
	}
	if prev, ok := readings[k]; ok && prev.Device != r.Device {
		delete(readings, k)
		readings[qualified(prev)] = prev
		readings[qualified(r)] = r
		return
	}
	for other := range readings {
		if strings.HasPrefix(other, r.Serial+"@") {
			readings[qualified(r)] = r
			return
		}
	}
	readings[k] = r
}

// lookup finds the reading of the disk r was just read from among earlier ones, by its key or its
// qualified key.
func lookup(readings map[string]Reading, r Reading) (Reading, bool) {
	if old, ok := readings[key(r)]; ok && (r.Serial == "" || old.Device == r.Device) {
		return old, true
	}
	old, ok := readings[qualified(r)]
	return old, ok
}

// byDevice finds the earlier reading of the drive that answered on a device name. Two readings on one
// device (a drive swapped in the same slot while the earlier one is kept) are ambiguous: none is taken.
func byDevice(readings map[string]Reading, device string) (Reading, bool) {
	if device == "" {
		return Reading{}, false
	}
	var found Reading
	n := 0
	for _, r := range readings {
		if r.Device == device {
			found, n = r, n+1
		}
	}
	return found, n == 1
}

// withSerial are the readings of every disk that reports the serial.
func (s *Subsystem) withSerial(ser string) []Reading {
	var out []Reading
	for _, r := range s.readings {
		if r.Serial == ser {
			out = append(out, r)
		}
	}
	return out
}

// Wake asks for a reading now.
func (s *Subsystem) Wake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run is the loops: readings at the interval, self-tests at their times, and ZFS events as they
// come, each event asking trigger for a pass at once.
func (s *Subsystem) Run(ctx context.Context, trigger func(cause string)) {
	// A scrub can bring dozens of events at once: one pass a second is enough.
	passes := make(chan string, 1)
	go func() {
		for c := range passes {
			if trigger != nil {
				trigger(c)
			}
			time.Sleep(time.Second)
		}
	}()
	go s.follow(ctx, func(c string) {
		select {
		case passes <- c:
		default:
		}
	})
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	next := time.Time{}
	for {
		s.mu.Lock()
		set, applied := s.settings, s.applied
		s.mu.Unlock()
		now := s.o.Now()
		// The drives are read whatever smart says: their serials and models name them for the pool
		// actions. smart=no turns off only the alarms and the self-tests (A-3720).
		if applied && !now.Before(next) {
			s.read(ctx)
			next = now.Add(s.readGap(set.Interval))
		}
		if applied && set.SMART {
			s.schedule(ctx, now)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-s.wake:
			next = time.Time{}
		}
	}
}

// readGap is the time to the next reading: the interval, or a minute while a self-test is running on any
// drive, so the reading says the test is over soon after it is, not up to an interval later (A-3880).
func (s *Subsystem) readGap(interval time.Duration) time.Duration {
	if interval <= time.Minute {
		return interval
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.readings {
		if r.TestInProgress != "" {
			return time.Minute
		}
	}
	return interval
}

// ReadNow reads every disk at once, for tests and the read-now action.
func (s *Subsystem) ReadNow(ctx context.Context) { s.read(ctx) }

func (s *Subsystem) read(ctx context.Context) {
	out, scanErr := s.smart(ctx, "--scan-open", "-j")
	var scan struct {
		Devices []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"devices"`
	}
	// smartctl's exit status carries bits for what it found, so a status with an answer is an answer.
	// No answer at all, or one that isn't the scan, means nothing was read: the readings stay as
	// they were and the alarm for it is raised, not the disks' alarms cleared (A-1417).
	if jerr := json.Unmarshal(out, &scan); jerr != nil || (scanErr != nil && len(scan.Devices) == 0) {
		why := "smartctl --scan-open gave no answer"
		if scanErr != nil {
			why = "smartctl --scan-open failed: " + scanErr.Error()
		} else if jerr != nil {
			why = "smartctl --scan-open gave an answer that isn't a device list: " + jerr.Error()
		}
		s.mu.Lock()
		s.scanErr, s.readErrs = why, nil
		s.mu.Unlock()
		return
	}
	readings := map[string]Reading{}
	var errs []string
	for _, d := range scan.Devices {
		data, _ := s.smart(ctx, "-j", "-a", "-n", "standby", "-d", d.Type, d.Name)
		r, err := Parse(data)
		if err != nil {
			errs = append(errs, d.Name+": "+err.Error())
			continue
		}
		if r.Asleep {
			// A sleeping drive's answer has the device and no serial, so its earlier reading, stored by
			// serial, is found by its device (A-4055): else it left the list for the pass.
			s.mu.Lock()
			if old, ok := lookup(s.readings, r); ok {
				put(readings, old)
			} else if old, ok := byDevice(s.readings, r.Device); ok {
				put(readings, old)
			}
			s.mu.Unlock()
			continue
		}
		r.Namespaces = s.nvmeNamespaces(r.Device)
		put(readings, r)
	}
	// A caller that left part way (a request whose client went) leaves every drive it had not reached with nothing
	// read: that is not a drive that is gone, so the readings stay as they were.
	if ctx.Err() != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	appeared, changedLost := false, false
	for ser := range readings {
		if _, ok := s.readings[ser]; !ok {
			appeared = true
		}
		if _, ok := s.baselines[ser]; !ok {
			s.baselines[ser] = Baseline{ErrorLog: readings[ser].ErrorLog, CRC: readings[ser].CRC}
			s.saveBaselines()
		}
		if _, was := s.lost[ser]; was {
			delete(s.lost, ser)
			changedLost = true
		}
	}
	// A disk that was read before and isn't now: kept, with when it was last read.
	for ser, old := range s.readings {
		if _, ok := readings[ser]; ok {
			continue
		}
		if _, already := s.lost[ser]; already {
			continue
		}
		s.lost[ser] = lostDisk{r: old, since: s.lastRead}
		changedLost = true
	}
	if changedLost {
		s.saveLost()
	}
	s.readings, s.readErrs, s.scanErr, s.scanned, s.lastRead = readings, errs, "", len(scan.Devices), s.o.Now()
	if appeared {
		// A disk that's appeared, or the first reading, gets its error-recovery-time.
		go s.applyERC(context.Background())
	}
}

var nvmeControllerRe = regexp.MustCompile(`^/dev/(nvme[0-9]+)$`)
var nvmeNamespaceRe = regexp.MustCompile(`^nvme[0-9]+n[0-9]+$`)

// nvmeNamespaces are the whole disks of an NVMe controller named by its character device, from the kernel:
// the namespaces under the controller in /sys/class/nvme, and the block devices whose device link leads to it.
func (s *Subsystem) nvmeNamespaces(dev string) []string {
	m := nvmeControllerRe.FindStringSubmatch(dev)
	if m == nil {
		return nil
	}
	sys := s.o.SysDir
	if sys == "" {
		sys = "/sys"
	}
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		if nvmeNamespaceRe.MatchString(name) && !seen[name] {
			seen[name] = true
			out = append(out, "/dev/"+name)
		}
	}
	if ents, err := os.ReadDir(filepath.Join(sys, "class", "nvme", m[1])); err == nil {
		for _, e := range ents {
			add(e.Name())
		}
	}
	if blocks, err := filepath.Glob(filepath.Join(sys, "block", "nvme*n*")); err == nil {
		for _, b := range blocks {
			if link, err := os.Readlink(filepath.Join(b, "device")); err == nil && filepath.Base(link) == m[1] {
				add(filepath.Base(b))
			}
		}
	}
	sort.Strings(out)
	return out
}

// lostDisk is a disk that was read before and is not in the latest reading: it left the bus, or its
// reading failed. Its last reading is what its alarms were raised from.
type lostDisk struct {
	r     Reading
	since time.Time
}

// dropLost takes drives off the list of lost ones, and from the file that keeps them: a drive whose member has
// been replaced or detached is nothing the pool waits for.
func (s *Subsystem) dropLost(sers []string) {
	if len(sers) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for k, l := range s.lost {
		if _, there := s.readings[l.r.Serial]; there {
			continue
		}
		for _, ser := range sers {
			if l.r.Serial == ser {
				delete(s.lost, k)
				changed = true
			}
		}
	}
	if changed {
		s.saveLost()
	}
}

// forget drops a lost drive: its held reading, and with it the alarms raised from that reading and the
// "not there" alarm (SYSALARM-2). A drive that is there, or that nothing is held for, is refused.
func (s *Subsystem) forget(ser string) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, there := s.readings[ser]; there {
		return nil, refused("E-DISK-12", "%s %s is there now, on %s: forget is for a drive that was taken out", r.Model, ser, r.Device)
	}
	l, held := s.lost[ser]
	if !held {
		return nil, badArg("disk", "E-DISK-6", "nothing is held for a drive with serial %s: it is not missing, or it was forgotten", ser)
	}
	delete(s.lost, ser)
	s.saveLost()
	return map[string]any{"forgotten": ser, "was": fmt.Sprintf("%s on %s, last read %s", l.r.Model, l.r.Device, l.since.UTC().Format(time.RFC3339))}, nil
}

// lostFile is where the drives that left the bus with alarms standing are kept, with when they were last
// read, so a restart of the core with the drive still gone raises its alarms again (SYSALARM-1).
const lostFile = "lost.json"

type lostRecord struct {
	Reading Reading   `json:"reading"`
	Since   time.Time `json:"since"`
}

// maxLostKept bounds what is kept: the most recently lost drives, so a box that has had many drives
// through it does not carry them all for ever.
const maxLostKept = 64

// saveLost writes the lost drives, with or without an alarm standing: a drive that died with nothing wrong at
// its last reading is the usual sudden failure, and its serial must still name the dead member after the
// core restarts. Only a drive with alarms raises one; the caller holds s.mu.
func (s *Subsystem) saveLost() {
	sers := make([]string, 0, len(s.lost))
	for ser := range s.lost {
		sers = append(sers, ser)
	}
	sort.Slice(sers, func(i, j int) bool {
		a, b := s.lost[sers[i]].since, s.lost[sers[j]].since
		if !a.Equal(b) {
			return a.After(b)
		}
		return sers[i] < sers[j]
	})
	if len(sers) > maxLostKept {
		sers = sers[:maxLostKept]
	}
	out := map[string]lostRecord{}
	for _, ser := range sers {
		l := s.lost[ser]
		out[ser] = lostRecord{Reading: l.r, Since: l.since}
	}
	if len(out) == 0 {
		os.Remove(filepath.Join(s.o.Dir, lostFile))
		return
	}
	data, err := json.Marshal(out)
	if err != nil {
		return
	}
	if err := os.MkdirAll(s.o.Dir, 0o700); err != nil {
		s.o.Log.Error("disk: the lost drives could not be kept", "error", err)
		return
	}
	if err := os.WriteFile(filepath.Join(s.o.Dir, lostFile), data, 0o600); err != nil {
		s.o.Log.Error("disk: the lost drives could not be kept", "error", err)
	}
}

func (s *Subsystem) loadLost() {
	data, err := os.ReadFile(filepath.Join(s.o.Dir, lostFile))
	if err != nil {
		return
	}
	var in map[string]lostRecord
	if err := json.Unmarshal(data, &in); err != nil {
		s.o.Log.Error("disk: the kept lost drives are unreadable, and are left out", "error", err)
		return
	}
	for ser, l := range in {
		s.lost[ser] = lostDisk{r: l.Reading, since: l.Since}
	}
}

func (s *Subsystem) saveBaselines() {
	data, _ := json.Marshal(s.baselines)
	if err := os.MkdirAll(s.o.Dir, 0o700); err == nil {
		os.WriteFile(filepath.Join(s.o.Dir, "baselines.json"), data, 0o600)
	}
}

// schedules for a disk: its own, or the box's.
func (s *Subsystem) schedules(set Settings, serial string) (string, string) {
	short, long := set.Short, set.Long
	if o, ok := set.Disks[serial]; ok {
		if o.Short != "" {
			short = o.Short
		}
		if o.Long != "" {
			long = o.Long
		}
	}
	return short, long
}

// schedule starts each test whose time has come since the last look. A long test waits while a
// scrub runs, if smart-avoid-scrub says so.
func (s *Subsystem) schedule(ctx context.Context, now time.Time) {
	s.mu.Lock()
	since := s.lastCheck
	if since.IsZero() {
		since = now
	}
	set := s.settings
	readings := s.readings
	s.mu.Unlock()
	scrubbing := false
	if set.AvoidScrub {
		ps, err := s.pools(ctx)
		// Pools that can't be read might be scrubbing: the long test waits, as it would for a scrub.
		scrubbing = err != nil
		for _, p := range ps {
			scrubbing = scrubbing || p.Scrubbing
		}
	}
	for ser, r := range readings {
		if !r.SMART {
			continue
		}
		short, long := s.schedules(set, ser)
		due := func(sched string) bool {
			n := platform.Next(sched, since.In(tz.Local()))
			return !n.IsZero() && !n.After(now)
		}
		switch {
		case due(long) && scrubbing:
			s.o.Log.Info("a long self-test waits while a scrub runs", "topic", "disk", "disk", ser)
			continue // since stays, so it's due again next minute
		case due(long):
			s.test(ctx, r, "long")
		case due(short):
			s.test(ctx, r, "short")
		}
	}
	s.mu.Lock()
	if !scrubbing || !set.AvoidScrub {
		s.lastCheck = now
	}
	s.mu.Unlock()
}

func (s *Subsystem) test(ctx context.Context, r Reading, kind string) (string, error) {
	arg, known := map[string]string{"short": "short", "long": "long", "abort": "-X"}[kind]
	if !known {
		return "", badArg("type", "E-DISK-9", "the self-test type %q isn't short, long or abort", kind)
	}
	args := []string{"-d", r.Type, "-t", arg, r.Device}
	if kind == "abort" {
		args = []string{"-d", r.Type, "-X", r.Device}
	}
	out, err := s.smart(ctx, args...)
	if !smartCommandFailed(err) {
		s.mu.Lock()
		if kind == "long" {
			if s.longStarted == nil {
				s.longStarted = map[string]time.Time{}
			}
			s.longStarted[r.Serial] = s.o.Now()
		} else {
			delete(s.longStarted, r.Serial)
		}
		s.mu.Unlock()
	}
	s.o.Log.Info("self-test", "topic", "disk", "disk", r.Serial, "type", kind, "result", lastLine(out, err))
	return strings.TrimSpace(string(out)), err
}

// smartCommandFailed says whether smartctl's answer means the command itself did not work: its exit status
// has bit 0 (the command line did not parse), bit 1 (the device could not be opened) or bit 2 (a SMART or
// ATA command failed or a checksum was wrong) set, or it could not be run at all, or ran out of time. The
// higher bits say what the drive reports (a failing health check, an error log), not that the command failed,
// so a self-test that started on a drive with a bad log is still started (A-4058).
func smartCommandFailed(err error) bool {
	if err == nil {
		return false
	}
	var ee interface{ ExitCode() int }
	if errors.As(err, &ee) {
		code := ee.ExitCode()
		return code < 0 || code&7 != 0
	}
	return true
}

// run calls a program with a time limit. A call that hits the limit is noted as busy until the next
// call to the same program returns, and says so in its error (A-1417).
func (s *Subsystem) run(ctx context.Context, prog string, limit time.Duration, name string, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	out, err := s.o.Exec(cctx, name, args...)
	s.mu.Lock()
	defer s.mu.Unlock()
	if cctx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
		why := fmt.Sprintf("%s didn't finish within %s", prog, limit)
		s.busy[prog] = why
		return out, errors.New(why)
	}
	delete(s.busy, prog)
	return out, err
}

func (s *Subsystem) smart(ctx context.Context, args ...string) ([]byte, error) {
	return s.run(ctx, "smartctl", s.o.SmartTimeout, s.o.Smartctl, args...)
}

func (s *Subsystem) zpool(ctx context.Context, args ...string) ([]byte, error) {
	return s.run(ctx, "zpool", s.o.ZpoolTimeout, s.o.Zpool, args...)
}

// Pool is one pool's health, from zpool status -j.
type Pool struct {
	Name, State string
	Scrubbing   bool
	Errors      []string // each device with errors: name, read, write, checksum
	// Down is each device that is not online and the state it is in (sdb2 OFFLINE), so a degraded pool's
	// alarm names the disk to look at. The pool's own line and its mirror's say the same of the whole.
	Down []string
}

func num(v any) int64 {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i
		}
		f, _ := n.Float64()
		return int64(f)
	case float64:
		return int64(n)
	case string:
		i, _ := strconv.ParseInt(n, 10, 64)
		return i
	}
	return 0
}

// decodeNumbers reads zpool's JSON with its numbers kept as written. With --json-int a vdev's guid is a bare
// integer of up to 20 digits, which a float64 cannot hold: it came out as 1.7356800428071318e+19, and nothing
// that takes the member by its number could match it.
func decodeNumbers(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(v)
}

// pools reads the pools. An error means the pool tool gave no answer that can be read: the caller
// must not read that as "no trouble" (A-1417).
func (s *Subsystem) pools(ctx context.Context) ([]Pool, error) {
	out, err := s.zpool(ctx, "status", "-j", "--json-int")
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("zpool status failed: %w", err)
	}
	return parsePools(out)
}

// ParsePools reads zpool status -j, and nothing for an answer it can't read.
func ParsePools(data []byte) []Pool {
	p, _ := parsePools(data)
	return p
}

// parsePools reads zpool status -j.
func parsePools(data []byte) ([]Pool, error) {
	var doc struct {
		Pools map[string]map[string]any `json:"pools"`
	}
	if err := decodeNumbers(data, &doc); err != nil {
		return nil, fmt.Errorf("zpool status gave an answer that isn't pool data: %w", err)
	}
	if doc.Pools == nil {
		return nil, errors.New("zpool status gave an answer with no pools key")
	}
	var out []Pool
	for name, p := range doc.Pools {
		pl := Pool{Name: name, State: fmt.Sprint(p["state"])}
		if scan, ok := p["scan_stats"].(map[string]any); ok {
			pl.Scrubbing = fmt.Sprint(scan["function"]) == "SCRUB" && fmt.Sprint(scan["state"]) == "SCANNING"
		}
		var walk func(v map[string]any)
		walk = func(v map[string]any) {
			for _, child := range v {
				c, ok := child.(map[string]any)
				if !ok {
					continue
				}
				if st, ok := c["state"].(string); ok && st != "ONLINE" {
					if _, leaf := c["vdevs"]; !leaf {
						pl.Down = append(pl.Down, fmt.Sprintf("%v is %s", c["name"], st))
					}
				}
				r, w, ck := num(c["read_errors"]), num(c["write_errors"]), num(c["checksum_errors"])
				if r+w+ck > 0 {
					pl.Errors = append(pl.Errors, fmt.Sprintf("%v: read %d, write %d, checksum %d", c["name"], r, w, ck))
				}
				if sub, ok := c["vdevs"].(map[string]any); ok {
					walk(sub)
				}
			}
		}
		if v, ok := p["vdevs"].(map[string]any); ok {
			walk(v)
		}
		sort.Strings(pl.Errors)
		sort.Strings(pl.Down)
		out = append(out, pl)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// followRetry is how long the follower of zfs events waits before it starts the command again.
var followRetry = 5 * time.Second

// followAlarmAfter is how long the follower stays down before disk-events-down is raised, so one failed
// start that the next one mends says nothing.
const followAlarmAfter = time.Minute

func (s *Subsystem) realStartEvents(ctx context.Context) (io.Reader, func(), error) {
	if _, err := os.Stat(s.o.Zpool); err != nil {
		return nil, nil, fmt.Errorf("the pool tool is not there: %w", err)
	}
	cmd := exec.CommandContext(ctx, s.o.Zpool, "events", "-f", "-v", "-H")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	return out, func() { cmd.Wait() }, nil
}

// setFollowDown records why the follower is down (empty: it is running), keeping when it went down.
func (s *Subsystem) setFollowDown(why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if why == "" {
		s.followDown, s.followSince = "", time.Time{}
		return
	}
	if s.followDown == "" {
		s.followSince = s.o.Now()
	}
	s.followDown = why
}

// follow reads zpool events -f as they come, logging each and asking for a pass at once. A start that
// fails (a pipe or a fork that fails once, a tool that is not there yet) is logged and tried again after
// the wait the loop has, and disk-events-down is raised when it stays down (A-4056): it used to
// end for good with nothing said, and zfs-events in the status stayed at its last count.
func (s *Subsystem) follow(ctx context.Context, trigger func(string)) {
	f := &EventFilter{Start: s.o.Now()}
	lim := &FloodLimiter{}
	go func() {
		t := time.NewTicker(FloodWindow)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				for _, fl := range lim.Flush(s.o.Now()) {
					s.o.Log.Warn("zfs events repeated", "topic", "disk", "class", fl.Class, "pool", fl.Pool, "count", fl.Count)
				}
			}
		}
	}()
	start := s.startEvents
	if start == nil {
		start = s.realStartEvents
	}
	for ctx.Err() == nil {
		out, wait, err := start(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			first := s.followDownWas() == ""
			s.setFollowDown(err.Error())
			if first {
				s.o.Log.Warn("the follower of zfs events could not start, and is tried again", "topic", "disk", "error", err)
			}
			select {
			case <-ctx.Done():
			case <-time.After(followRetry):
			}
			continue
		}
		s.setFollowDown("")
		f.NewRun()
		ParseEvents(out, func(e Event) {
			level, replayed, ok := f.Admit(e)
			if !ok {
				return
			}
			if !replayed {
				s.mu.Lock()
				s.events++
				s.lastEvent = e
				s.mu.Unlock()
			}
			if strings.HasPrefix(e.Class, "ereport.") {
				first, before := lim.Note(e.Class, e.Pool, s.o.Now())
				if !first {
					return
				}
				if before > 0 {
					s.o.Log.Warn("zfs events repeated", "topic", "disk", "class", e.Class, "pool", e.Pool, "count", before)
				}
			}
			s.o.Log.Log(ctx, level, "zfs event", "topic", "disk", "class", e.Class, "pool", e.Pool, "device", e.Device, "time", e.Time, "replayed", replayed)
			if trigger != nil && level >= slog.LevelWarn {
				trigger("zfs event " + e.Class)
			}
		})
		wait()
		select {
		case <-ctx.Done():
		case <-time.After(followRetry):
		}
	}
}

// eventsStatusLocked is the zfs-events status: the count and the last event, and when the follower is down,
// since when and why. The caller holds s.mu.
func (s *Subsystem) eventsStatusLocked() string {
	out := strconv.Itoa(s.events)
	if s.events > 0 {
		out = fmt.Sprintf("%d, the last %s on %s %s at %s", s.events, s.lastEvent.Class, s.lastEvent.Pool, s.lastEvent.Device, s.lastEvent.Time)
	}
	if s.followDown != "" {
		out += "; not followed since " + s.followSince.UTC().Format(time.RFC3339) + ": " + s.followDown
	}
	return out
}

func (s *Subsystem) followDownWas() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.followDown
}

// EventFilter decides how each zfs event is logged. `zpool events -f` first replays the kernel's
// whole event buffer, everything since the module loaded, and then follows. Logged as it came,
// every core start, and every rerun of the command, logged the same old events again: 69 WARN lines
// on each start on the lab VM, all of them the pool's creation and the history of the core's own
// zfs commands. So:
//
//   - A fault (ereport.*) is a warning, replayed or not: one from before the core started may be one
//     nobody has seen yet.
//   - Anything else (sysevent.*: a pool made or imported, a dataset made or set, a config sync) is
//     the pool's own bookkeeping, at info as it happens, and at debug when replayed.
//   - A rerun of the command skips what an earlier run already passed on, by the event's time.
type EventFilter struct {
	Start time.Time // the core's start: older events are replayed
	last  time.Time // the newest event passed on
	floor time.Time // this run's: events no newer were passed on by an earlier run
}

// eventTime is how zpool events prints a time once ParseEvents has joined its fields.
const eventTime = "Jan 2 2006 15:04:05.999999999"

// NewRun is a new `zpool events -f`, which starts again from the oldest event the kernel holds.
func (f *EventFilter) NewRun() { f.floor = f.last }

// Admit says whether to log e, at which level, and whether it's from before the core started.
func (f *EventFilter) Admit(e Event) (level slog.Level, replayed, ok bool) {
	t, err := time.ParseInLocation(eventTime, e.Time, tz.Local())
	if err == nil {
		if !f.floor.IsZero() && !t.After(f.floor) {
			return 0, false, false
		}
		if t.After(f.last) {
			f.last = t
		}
		replayed = t.Before(f.Start)
	}
	switch {
	case strings.HasPrefix(e.Class, "ereport."):
		return slog.LevelWarn, replayed, true
	case replayed:
		return slog.LevelDebug, true, true
	default:
		return slog.LevelInfo, false, true
	}
}

// ParseEvents reads zpool events -v -H: a line with the time and class, then indented name = value
// lines, then a blank line.
func ParseEvents(r interface{ Read([]byte) (int, error) }, each func(Event)) {
	sc := bufio.NewScanner(r)
	var cur *Event
	flush := func() {
		if cur != nil && cur.Class != "" {
			each(*cur)
		}
		cur = nil
	}
	for sc.Scan() {
		l := sc.Text()
		switch {
		case strings.TrimSpace(l) == "":
			flush()
		case l[0] != ' ' && l[0] != '\t':
			flush()
			f := strings.Fields(l)
			if len(f) >= 2 {
				cur = &Event{Time: strings.Join(f[:len(f)-1], " "), Class: f[len(f)-1]}
			}
		case cur != nil && !strings.HasPrefix(l, "         ") && !strings.HasPrefix(l, "\t\t"):
			// Top-level names only: an embedded nvlist, such as the detector, has its own pool.
			k, v, ok := strings.Cut(strings.TrimSpace(l), " = ")
			if !ok {
				continue
			}
			v = strings.Trim(v, `"`)
			switch k {
			case "pool":
				cur.Pool = v
			case "vdev_path":
				cur.Device = v
			}
		}
	}
	flush()
}

// smartKinds are the kinds raised from a drive's reading, each followed by ":" and the drive's key.
var smartKinds = []string{"disk-smart-failed", "disk-nvme-warning", "disk-spare-low", "disk-temperature", "disk-wear",
	"disk-sectors", "disk-errors-rising", "disk-cable", "disk-test-failed"}

// faultAgentsAlert says when the ZFS event daemon, the only thing that faults a disk that keeps
// returning errors, is not running. It is not started again by anything, so the alarm stands until the
// next boot starts it, which is the way out it names.
func (s *Subsystem) faultAgentsAlert() (recon.Alert, bool) {
	if s.o.ZedPidfile == "" {
		return recon.Alert{}, false
	}
	proc := s.o.ProcDir
	if proc == "" {
		proc = "/proc"
	}
	b, err := os.ReadFile(s.o.ZedPidfile)
	pid, perr := strconv.Atoi(strings.TrimSpace(string(b)))
	if err == nil && perr == nil && pid > 0 {
		comm, cerr := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "comm"))
		if cerr == nil && strings.TrimSpace(string(comm)) == "zed" {
			return recon.Alert{}, false
		}
	}
	return recon.Alert{Kind: "disk-fault-agents", Severity: "warning",
		Detail: "the ZFS fault agents are not running, so a disk that keeps returning errors will not be faulted and a spare will not take over. They are killed when a pool floods them with events, or were never started; a reboot starts them again"}, true
}

// Alerts implements recon.Alerter: every sign of trouble in the last reading, and the pools. What it
// could not read is an alert of its own that holds the alarms raised from it before, never an absence
// (A-1417): a failing zpool, a failing smartctl scan and a disk that is gone from the bus all leave
// what was raised standing.
func (s *Subsystem) Alerts(ctx context.Context, desired recon.State) []recon.Alert {
	set, _ := desired.(Settings)
	var out []recon.Alert
	ps, perr := s.pools(ctx)
	if perr != nil {
		out = append(out, recon.Alert{Kind: "disk-zpool-unreadable", Severity: "error", Hold: []string{"disk-pool:"},
			Detail: "the pool tool gave no answer, so the pools' health is not known: " + perr.Error()})
	}
	for _, p := range ps {
		if p.State != "ONLINE" || len(p.Errors) > 0 {
			sev := "error"
			if p.State == "FAULTED" || p.State == "SUSPENDED" {
				sev = "critical"
			}
			out = append(out, recon.Alert{Kind: "disk-pool:" + p.Name, Severity: sev, Detail: strings.TrimSpace(fmt.Sprintf("%s is %s. %s", p.Name, p.State, strings.Join(append(append([]string(nil), p.Down...), p.Errors...), "; ")))})
		}
	}
	if a, bad := s.faultAgentsAlert(); bad {
		out = append(out, a)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.followDown != "" && s.o.Now().Sub(s.followSince) >= followAlarmAfter {
		out = append(out, recon.Alert{Kind: "disk-events-down", Severity: "warning",
			Detail: "the follower of the pool's events is not running since " + s.followSince.UTC().Format(time.RFC3339) + ", so a fault shows only at the next ordinary pass: " + s.followDown})
	}
	if len(s.busy) > 0 {
		var why []string
		for _, w := range s.busy {
			why = append(why, w)
		}
		sort.Strings(why)
		out = append(out, recon.Alert{Kind: "disk-busy", Severity: "warning", Detail: strings.Join(why, "; ")})
	}
	if !set.SMART {
		return out
	}
	if s.scanErr != "" {
		// Nothing was read: every drive alarm raised before stands, and the new readings are unknown.
		var hold []string
		for _, k := range smartKinds {
			hold = append(hold, k+":")
		}
		return append(out, recon.Alert{Kind: "disk-smart-unreadable", Severity: "warning", Hold: hold,
			Detail: "no drive's health could be read: " + s.scanErr})
	}
	if len(s.readErrs) > 0 {
		out = append(out, recon.Alert{Kind: "disk-smart-unreadable", Severity: "warning",
			Detail: "a drive's health could not be read: " + strings.Join(s.readErrs, "; ")})
	}
	sers := make([]string, 0, len(s.readings))
	for ser := range s.readings {
		sers = append(sers, ser)
	}
	sort.Strings(sers)
	for _, ser := range sers {
		out = append(out, s.diskAlerts(ser, s.readings[ser], set)...)
	}
	// A drive gone from the bus keeps the alarms its last reading raised.
	lost := make([]string, 0, len(s.lost))
	for ser := range s.lost {
		lost = append(lost, ser)
	}
	sort.Strings(lost)
	for _, ser := range lost {
		l := s.lost[ser]
		var hold []string
		for _, a := range s.diskAlerts(ser, l.r, set) {
			hold = append(hold, a.Kind)
		}
		if len(hold) == 0 {
			continue
		}
		out = append(out, recon.Alert{Kind: "disk-missing:" + ser, Severity: "warning", Hold: hold,
			Detail: fmt.Sprintf("%s %s on %s was read at %s and is not there now, so its alarms are kept as they were", l.r.Model, l.r.Serial, l.r.Device, l.since.UTC().Format(time.RFC3339))})
	}
	return out
}

// diskAlerts is what one drive's reading raises. The caller holds s.mu.
func (s *Subsystem) diskAlerts(ser string, r Reading, set Settings) []recon.Alert {
	if !r.SMART {
		return nil
	}
	var out []recon.Alert
	name := fmt.Sprintf("%s %s on %s", r.Model, r.Serial, r.Device)
	add := func(kind, detail string) {
		out = append(out, recon.Alert{Kind: kind + ":" + ser, Detail: name + ": " + detail})
	}
	ov, has := set.Disks[ser]
	wear, temp := set.Wear, set.Temp
	if has {
		wear, temp = ov.Wear, ov.Temp
	}
	if r.Health == "failed" {
		add("disk-smart-failed", "the drive's own health check says failed")
	}
	if r.CriticalWarning > 0 {
		add("disk-nvme-warning", "critical warning: "+strings.Join(CriticalNames(r.CriticalWarning), ", "))
	}
	if r.Spare >= 0 && r.SpareThreshold > 0 && r.Spare < r.SpareThreshold {
		add("disk-spare-low", fmt.Sprintf("available spare %d%%, below its threshold of %d%%", r.Spare, r.SpareThreshold))
	}
	if w := r.TempWarn(temp); r.Temperature > 0 && r.Temperature >= w {
		add("disk-temperature", fmt.Sprintf("%d C, at or above %d C", r.Temperature, w))
	}
	if r.Wear >= 0 && r.Wear >= wear {
		add("disk-wear", fmt.Sprintf("%d%% of its rated life used, at or above %d%%", r.Wear, wear))
	}
	if r.Reallocated+r.Pending+r.Uncorrectable+r.MediaErrors > 0 {
		add("disk-sectors", fmt.Sprintf("reallocated %d, pending %d, uncorrectable %d, media errors %d", r.Reallocated, r.Pending, r.Uncorrectable, r.MediaErrors))
	}
	b := s.baselines[ser]
	if r.ErrorLog > b.ErrorLog {
		add("disk-errors-rising", fmt.Sprintf("the error log has %d entries, %d more than when acknowledged", r.ErrorLog, r.ErrorLog-b.ErrorLog))
	}
	if r.CRC > b.CRC {
		add("disk-cable", fmt.Sprintf("UDMA CRC errors rose to %d from %d: check the cable", r.CRC, b.CRC))
	}
	if r.SelfTestFailed {
		add("disk-test-failed", "the last self-test: "+r.SelfTest)
	}
	return out
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string { return []string{platform.HealthPath, platform.SmartPath} }

// Status implements recon.StatusSource.
func (s *Subsystem) Status(ctx context.Context, row schema.EffRow) (map[string]any, error) {
	if row.Path() == platform.SmartPath {
		ser := strings.TrimPrefix(row.Get("disk").Str(), "serial:")
		s.mu.Lock()
		defer s.mu.Unlock()
		rd, present := s.readings[ser]
		actual := s.erc[ser]
		// What W-DISK-1 warns about is also said here, where the setting's own result would be empty.
		if erc := row.Get("error-recovery-time").Str(); erc != "" && erc != "leave" && actual == "" && !s.lastRead.IsZero() {
			switch {
			case !present:
				actual = "disk not there"
			case notATA(rd.Type):
				actual = "not supported: " + rd.Type + " drive"
			}
		}
		return map[string]any{"present": present, "error-recovery-time-actual": actual}, nil
	}
	pools := []string{}
	ps, perr := s.pools(ctx)
	if perr != nil {
		pools = append(pools, "unreadable: "+perr.Error())
	}
	for _, p := range ps {
		e := "no errors"
		if len(p.Errors) > 0 {
			e = strings.Join(p.Errors, "; ")
		}
		pools = append(pools, fmt.Sprintf("%s %s, %s", p.Name, p.State, e))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	withSMART := 0
	for _, r := range s.readings {
		if r.SMART {
			withSMART++
		}
	}
	out := map[string]any{"disks": fmt.Sprintf("%d, %d with SMART", s.scanned, withSMART), "last-reading": "", "pools": pools,
		"zfs-events": strconv.Itoa(s.events), "next-short-test": "", "next-long-test": ""}
	if !s.lastRead.IsZero() {
		out["last-reading"] = s.lastRead.UTC().Format(time.RFC3339)
	}
	out["zfs-events"] = s.eventsStatusLocked()
	now := s.o.Now().In(tz.Local())
	if n := platform.Next(row.Get("smart-short-test").Str(), now); !n.IsZero() {
		out["next-short-test"] = n.Format(time.RFC3339)
	}
	if n := platform.Next(row.Get("smart-long-test").Str(), now); !n.IsZero() {
		out["next-long-test"] = n.Format(time.RFC3339)
	}
	return out, nil
}

// ViewPaths implements recon.ViewSource.
func (s *Subsystem) ViewPaths() []string { return []string{platform.DevicePath} }

// View implements recon.ViewSource: each disk's last reading.
func (s *Subsystem) View(_ context.Context, _ string, query map[string]string) ([]map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	sers := make([]string, 0, len(s.readings))
	for ser := range s.readings {
		sers = append(sers, ser)
	}
	sort.Strings(sers)
	for _, ser := range sers {
		r := s.readings[ser]
		if q := query["disk"]; q != "" && q != "serial:"+ser {
			continue
		}
		temp := s.settings.Temp
		if o, ok := s.settings.Disks[ser]; ok {
			temp = o.Temp
		}
		support := "not supported"
		if r.SMART {
			support = "supported"
		}
		lifetime := ""
		if r.LifeMax > 0 {
			lifetime = fmt.Sprintf("%d to %d C", r.LifeMin, r.LifeMax)
		}
		opt := func(v int64, ok bool) any {
			if !ok {
				return ""
			}
			return v
		}
		cw := ""
		if r.CriticalWarning >= 0 {
			cw = strings.Join(append([]string{fmt.Sprintf("0x%02x", r.CriticalWarning)}, CriticalNames(r.CriticalWarning)...), " ")
		}
		attrs := r.Attributes
		if attrs == nil {
			attrs = []Attribute{}
		}
		id := "serial:" + ser
		if r.Serial == "" {
			id = r.Device
		}
		row := map[string]any{
			"id": id, "disk": id, "device": r.Device, "type": r.Type, "model": r.Model, "serial": r.Serial,
			"firmware": r.Firmware, "size": r.Size, "rotation": opt(int64(r.Rotation), r.Rotation >= 0), "smart-support": support,
			"health": r.Health, "temperature": r.Temperature, "temperature-warn": r.TempWarn(temp), "lifetime-temperature": lifetime,
			"wear": opt(int64(r.Wear), r.Wear >= 0), "power-on-hours": r.PowerOnHours, "power-cycles": r.PowerCycles,
			"unsafe-shutdowns": r.UnsafeShutdowns, "written": opt(r.Written, r.Written >= 0), "critical-warning": cw,
			"available-spare": opt(int64(r.Spare), r.Spare >= 0), "available-spare-threshold": opt(int64(r.SpareThreshold), r.SpareThreshold >= 0),
			"reallocated": r.Reallocated, "pending": r.Pending, "uncorrectable": r.Uncorrectable, "media-errors": r.MediaErrors,
			"udma-crc-errors": r.CRC, "error-log-count": r.ErrorLog, "self-test": r.SelfTest, "test-in-progress": r.TestInProgress,
			"attributes": attrs, "reading-time": s.lastRead.UTC().Format(time.RFC3339),
		}
		// A disk with no SMART says nothing of what SMART counts: the fields are left out, not 0.
		if !r.SMART {
			for _, f := range []string{"temperature", "temperature-warn", "power-on-hours", "power-cycles", "unsafe-shutdowns", "reallocated", "pending",
				"uncorrectable", "media-errors", "udma-crc-errors", "error-log-count"} {
				delete(row, f)
			}
		}
		out = append(out, row)
	}
	return out, nil
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string { return []string{platform.HealthPath, platform.DevicePath} }

// Action implements recon.ActionSource.
func (s *Subsystem) Action(ctx context.Context, path, name string, _ *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	if path == platform.HealthPath {
		if name != "read-now" {
			return nil, recon.ErrNoAction
		}
		s.read(ctx)
		s.mu.Lock()
		defer s.mu.Unlock()
		return map[string]any{"disks": len(s.readings), "errors": s.readErrs}, nil
	}
	ser := strings.TrimPrefix(fmt.Sprint(args["disk"]), "serial:")
	if name == "forget" {
		return s.forget(ser)
	}
	s.mu.Lock()
	r, ok := s.readings[ser]
	same := s.withSerial(ser)
	s.mu.Unlock()
	if len(same) > 1 {
		return nil, badArg("disk", "E-DISK-6", "%d disks report the serial %s, so it can't tell them apart: take one out", len(same), ser)
	}
	if !ok {
		return nil, badArg("disk", "E-DISK-6", "no disk with serial %s was there at the last reading", ser)
	}
	switch name {
	case "smart-test":
		kind, _ := args["type"].(string)
		if kind == "" {
			kind = "short"
		}
		out, err := s.test(ctx, r, kind)
		if err != nil {
			// A drive that refuses the test, or a command the drive aborts, said so on smartctl's output with
			// an exit status: it is an error with the tool's last line, as the pool actions answer, not
			// "result: <text>" a caller takes for a test that started (A-4058).
			if smartCommandFailed(err) || out == "" {
				return nil, fmt.Errorf("smartctl could not %s: %s", map[string]string{"short": "start the short self-test", "long": "start the long self-test", "abort": "abort the self-test"}[kind], lastLine([]byte(out), err))
			}
		}
		return map[string]any{"result": out}, nil
	case "smart-report":
		out, err := s.smart(ctx, "-a", "-d", r.Type, r.Device)
		if len(out) == 0 && err != nil {
			return nil, err
		}
		return map[string]any{"report": string(out)}, nil
	case "acknowledge-errors":
		s.mu.Lock()
		s.baselines[ser] = Baseline{ErrorLog: r.ErrorLog, CRC: r.CRC}
		s.saveBaselines()
		s.mu.Unlock()
		return map[string]any{"error-log": r.ErrorLog, "udma-crc": r.CRC}, nil
	}
	return nil, errors.New("no such action")
}

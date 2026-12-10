// Package clock is /system/clock: the box's time zone as a link the core keeps, the clock as the kernel
// and the hardware clock see it, setting the time by hand, and the alarms that say the clock cannot be
// trusted (A-1421, A-1422).
package clock

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/clockguard"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/services"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/tz"
)

// Adj is what the kernel says about its clock, from adjtimex(2).
type Adj struct {
	Unsynced bool          // STA_UNSYNC
	MaxError time.Duration // maxerror
	EstError time.Duration // esterror
	TAI      int
}

// Sys is the kernel's side. The real one is in sys_linux.go; tests replace it.
type Sys interface {
	Adjtimex() (Adj, error)
	// SetTime sets the system clock directly.
	SetTime(time.Time) error
	// RTCSet writes the hardware clock.
	RTCSet(time.Time) error
}

// Options say where things are.
type Options struct {
	// Link is the link the core keeps, /var/lib/flintwall/localtime. The image's /etc/localtime points
	// at it. Empty keeps no link (a test daemon): the zone is then not changed.
	Link    string
	ZoneDir string // /usr/share/zoneinfo
	// Dir is the state directory: the boot record the floor wrote and the hourly stamp.
	Dir string
	// Record is fw-clock's record of where the clock came from (rtc, floor or none).
	Record string
	Stamp  string
	// Trusted is a marker the core makes in /run once this boot's clock has been checked (the time client
	// synchronised, or an operator set it), which fw-clock's shutdown stamp looks for: a clock nothing has
	// checked is never written to the stamp.
	Trusted string
	Chronyc string
	// ChronySock is the control socket of the chronyd the core runs, which listens on no network port: chronyc
	// reaches it only with -h and this path. Empty runs chronyc with its own default (a test's stand-in).
	ChronySock string
	// ChronyLog is chronyd's log, for steps after the first sync.
	ChronyLog string
	// RTCDir is /sys/class/rtc/rtc0, ProcRTC /proc/driver/rtc, RTCDev /dev/rtc0.
	RTCDir, ProcRTC, RTCDev string
	ClockSourceFile         string
	LeapList                string
	Manifest                string
	Sys                     Sys
	Exec                    func(ctx context.Context, name string, args ...string) ([]byte, error)
	Now                     func() time.Time
	Log                     *slog.Logger
	// StampEvery is how often the stamp is written once the clock has been checked (an hour when zero), and
	// StampSoon how often the core looks until it has been (a minute). Tests set both short.
	StampEvery, StampSoon time.Duration
	// Uptime is how long the box has been up, which bounds how far synchronised time may move the stamp forward
	// on one unauthenticated source. Nil reads /proc/uptime; where that cannot be read the bound is not
	// applied.
	Uptime func() (time.Duration, bool)
	// UnsyncedAfter is how long sources may go unanswered before clock-unsynced (15 minutes).
	UnsyncedAfter time.Duration
	// Guard is the guard every age cut asks, which release-retention lifts. Nil is the process's own.
	Guard *clockguard.Guard
}

// Settings are what is committed.
type Settings struct {
	Zone string
	// What the alarms need from the NTP client's config.
	NTPOn      bool
	Sources    int
	RTCSync    bool
	StepThresh time.Duration
	// Parties is how many parties give the time client its sources: each configured row once (a pool is one
	// row, a name on both families is one), and each owner of rows published for the client (a lease's servers)
	// once. Several sources from one party are not several that agree.
	Parties int
}

// Subsystem is /system/clock.
type Subsystem struct {
	o Options

	mu            sync.Mutex
	applied       Settings
	haveApplied   bool
	firstRunAt    time.Time
	unsyncedFrom  time.Time
	everSynced    bool
	stepBase      int
	stepBaseSet   bool
	stepAt        time.Time
	stepText      string
	handSet       bool // an operator set the clock this boot, so it is a clock someone has checked
	trusted       bool // this boot's clock has been found checked, and the marker is made
	noLowerSaid   bool
	noForwardSaid bool
	heldForward   bool // the clock is far ahead of the stamp and only one plain source says so
}

// New returns the subsystem.
func New(o Options) *Subsystem {
	if o.ZoneDir == "" {
		o.ZoneDir = tz.ZoneDir
	}
	if o.Chronyc == "" {
		o.Chronyc = "/usr/bin/chronyc"
	}
	if o.RTCDir == "" {
		o.RTCDir = "/sys/class/rtc/rtc0"
	}
	if o.ProcRTC == "" {
		o.ProcRTC = "/proc/driver/rtc"
	}
	if o.RTCDev == "" {
		o.RTCDev = "/dev/rtc0"
	}
	if o.ClockSourceFile == "" {
		o.ClockSourceFile = "/sys/devices/system/clocksource/clocksource0/current_clocksource"
	}
	if o.Manifest == "" {
		o.Manifest = "/usr/share/flintwall/manifest"
	}
	if o.Record == "" {
		o.Record = "/run/flintwall/clock-source"
	}
	if o.Trusted == "" {
		o.Trusted = "/run/flintwall/clock-trusted"
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.UnsyncedAfter <= 0 {
		o.UnsyncedAfter = 15 * time.Minute
	}
	if o.Exec == nil {
		o.Exec = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).Output()
		}
	}
	if o.Sys == nil {
		o.Sys = realSys{o.RTCDev}
	}
	return &Subsystem{o: o}
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "clock" }

// DependsOn implements recon.Subsystem. The zone is read by the schedules of the others; nothing it
// needs is made by them.
func (s *Subsystem) DependsOn() []string { return nil }

// Desired implements recon.Subsystem.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	st := Settings{Zone: "UTC"}
	if rows := e.Rows(system.ClockPath); len(rows) > 0 {
		st.Zone = rows[0].Get("time-zone-name").Str()
	}
	if rows := e.Rows(services.NTPClientPath); len(rows) > 0 {
		c := rows[0]
		st.NTPOn = !c.Get("disabled").Bool()
		st.RTCSync = c.Get("rtcsync").Bool()
		st.StepThresh, _ = schema.ParseDuration(c.Get("makestep-threshold").Str())
	}
	owners := map[string]bool{}
	for _, r := range e.Rows(services.NTPSourcePath) {
		if r.Enabled() {
			st.Sources++
			if r.Owner == "" {
				st.Parties++
			} else if !owners[r.Owner] {
				owners[r.Owner] = true
				st.Parties++
			}
		}
	}
	return st, nil
}

// zoneNow is the zone the link names, "UTC" when there is no link or it dangles.
func (s *Subsystem) zoneNow() string {
	if s.o.Link == "" {
		return "UTC"
	}
	t, err := os.Readlink(s.o.Link)
	if err != nil {
		return "UTC"
	}
	root := filepath.ToSlash(s.o.ZoneDir) + "/"
	t = filepath.ToSlash(t)
	if !strings.HasPrefix(t, root) {
		return "UTC"
	}
	name := strings.TrimPrefix(t, root)
	if tz.Validate(s.o.ZoneDir, name) != nil {
		return "UTC"
	}
	return name
}

// Actual implements recon.Subsystem: the zone the link has now, and the rest as it was applied.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.applied
	a.Zone = s.zoneNow()
	return a, nil
}

type zoneOp struct{ Want Settings }

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(Settings)
	var a Settings
	if actual != nil {
		a = actual.(Settings)
	}
	if actual != nil && d == a {
		return nil
	}
	detail := "the alarms' inputs"
	if actual == nil || a.Zone != d.Zone {
		detail = "time zone " + d.Zone
	}
	return []recon.Op{{Kind: "update", Object: "clock", Detail: detail, Impact: schema.Live, Data: zoneOp{d}}}
}

// ErrZone is E-CLOCK-1.
func errZone(name string, why error) error {
	return &schema.Problem{Severity: schema.SevError, Code: "E-CLOCK-1", Path: system.ClockPath, ID: schema.SingletonID, Field: "time-zone-name", Rule: "unknown-zone",
		Message: fmt.Sprintf("time-zone-name %q is %s", name, why)}
}

// Check implements recon.Subsystem: E-CLOCK-1.
func (s *Subsystem) Check(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		z := op.Data.(zoneOp).Want.Zone
		if s.o.Link == "" && z == "UTC" {
			continue
		}
		if err := tz.Validate(s.o.ZoneDir, z); err != nil {
			return errZone(z, err)
		}
	}
	return nil
}

// Apply implements recon.Subsystem: the link is replaced atomically, by a new link renamed over the
// old, so nothing reading it sees it missing. Daemons are not touched (A-1421).
func (s *Subsystem) Apply(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		w := op.Data.(zoneOp).Want
		if s.o.Link != "" && s.zoneNow() != w.Zone {
			if err := s.setLink(w.Zone); err != nil {
				return err
			}
		}
		s.mu.Lock()
		s.applied, s.haveApplied = w, true
		s.mu.Unlock()
	}
	return nil
}

func (s *Subsystem) setLink(zone string) error {
	if err := tz.Validate(s.o.ZoneDir, zone); err != nil {
		return errZone(zone, err)
	}
	tmp := s.o.Link + ".new"
	os.Remove(tmp)
	if err := os.Symlink(filepath.Join(s.o.ZoneDir, filepath.FromSlash(zone)), tmp); err != nil {
		return fmt.Errorf("clock: making the zone link: %w", err)
	}
	if err := os.Rename(tmp, s.o.Link); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("clock: replacing the zone link: %w", err)
	}
	return nil
}

// Verify implements recon.Subsystem: the link names the zone.
func (s *Subsystem) Verify(_ context.Context, desired recon.State) []recon.Drift {
	d := desired.(Settings)
	if s.o.Link == "" {
		return nil
	}
	if got := s.zoneNow(); got != d.Zone {
		return []recon.Drift{{Object: "clock", Field: "time-zone-name", Want: d.Zone, Got: got, MustHold: false}}
	}
	return nil
}

// Zone is the zone as the link has it, read now, for the status and for tests.
func (s *Subsystem) location() *time.Location {
	r := &tz.Reader{Path: s.o.Link}
	return r.Location()
}

// --- status ---

func read(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// RTC is the hardware clock as read.
type RTC struct {
	Present bool
	Time    time.Time
	Battery string
}

var battRE = regexp.MustCompile(`(?m)^batt_status\s*:\s*(\S+)`)

// ReadRTC reads the hardware clock: its time from sysfs, its battery from /proc/driver/rtc where the
// driver reports it.
func (s *Subsystem) ReadRTC() RTC {
	r := RTC{}
	if _, err := os.Stat(s.o.RTCDir); err != nil {
		return r
	}
	r.Present = true
	if v, ok := read(filepath.Join(s.o.RTCDir, "since_epoch")); ok {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			r.Time = time.Unix(n, 0).UTC()
		}
	}
	if b, err := os.ReadFile(s.o.ProcRTC); err == nil {
		if m := battRE.FindStringSubmatch(string(b)); m != nil {
			r.Battery = m[1]
		}
	}
	return r
}

// chrony is chrony's view: whether it runs and whether it says synchronised.
// chronycArgs puts the control socket in front of a chronyc command's arguments.
func (s *Subsystem) chronycArgs(args ...string) []string {
	if s.o.ChronySock == "" {
		return args
	}
	return append([]string{"-h", s.o.ChronySock}, args...)
}

func (s *Subsystem) chrony(ctx context.Context) (running, synced bool) {
	running, synced, _ = s.tracking(ctx)
	return running, synced
}

// localRefID is the reference id chronyd reports when it has no source and the NTP server's local-clock
// directive makes it synchronise to its own clock: that is a clock no source has checked.
const localRefID = "7F7F0101"

// tracking is chrony's view, and whether the clock it is synchronised to is its own (the local reference).
func (s *Subsystem) tracking(ctx context.Context) (running, synced, local bool) {
	running, synced, local, _ = s.trackingRead(ctx)
	return running, synced, local
}

// trackingRead is tracking, and whether chronyc answered. When it did not, synced is not "no": it is not known.
func (s *Subsystem) trackingRead(ctx context.Context) (running, synced, local, read bool) {
	out, err := s.o.Exec(ctx, s.o.Chronyc, s.chronycArgs("-c", "tracking")...)
	if err != nil {
		return false, false, false, false
	}
	f := strings.Split(strings.TrimSpace(string(out)), ",")
	if len(f) < 14 {
		return true, false, false, true
	}
	return true, f[13] != "Not synchronised", strings.EqualFold(strings.TrimSpace(f[0]), localRefID), true
}

// mayLowerStamp says whether synchronised time may lower the stamp: when the source the clock follows is
// authenticated (NTS or a key), or several sources agree (A-3030). One unauthenticated source that steps the
// clock back would otherwise set the next boot's floor back with it. The reason it may not is returned.
func (s *Subsystem) mayLowerStamp(ctx context.Context) (bool, string) {
	out, err := s.o.Exec(ctx, s.o.Chronyc, s.chronycArgs("-n", "-c", "sources")...)
	if err != nil {
		return false, "the time client's sources could not be read"
	}
	var agreeing int
	selected := ""
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Split(strings.TrimSpace(line), ",")
		if len(f) < 3 || f[0] == "#" {
			continue
		}
		switch f[1] {
		case "*":
			agreeing++
			selected = f[2]
		case "+":
			agreeing++
		}
	}
	s.mu.Lock()
	parties := s.applied.Parties
	s.mu.Unlock()
	if min(agreeing, parties) >= 2 {
		return true, ""
	}
	if selected == "" {
		return false, "no source is selected yet"
	}
	auth, err := s.o.Exec(ctx, s.o.Chronyc, s.chronycArgs("-n", "-c", "authdata")...)
	if err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(auth)), "\n") {
			f := strings.Split(strings.TrimSpace(line), ",")
			if len(f) >= 2 && f[0] == selected && (f[1] == "NTS" || f[1] == "SK") {
				return true, ""
			}
		}
	}
	if agreeing >= 2 {
		return false, "the sources that answer come from one party, and none is authenticated"
	}
	return false, "one source answers and it is not authenticated"
}

// Status implements recon.StatusSource.
func (s *Subsystem) Status(ctx context.Context, _ schema.EffRow) (map[string]any, error) {
	now := s.o.Now()
	loc := s.location()
	l := now.In(loc)
	_, off := l.Zone()
	_, stdOff := time.Date(l.Year(), time.January, 1, 0, 0, 0, 0, loc).Zone()
	_, julOff := time.Date(l.Year(), time.July, 1, 0, 0, 0, 0, loc).Zone()
	if julOff < stdOff {
		stdOff = julOff
	}
	dst := off != stdOff
	next := ""
	if at, o, ok := tz.Next(loc, now); ok {
		next = fmt.Sprintf("%s to %s", at.UTC().Format(time.RFC3339), offString(o))
	}
	_, csynced, _, cread := s.trackingRead(ctx)
	out := map[string]any{
		"time": l.Format("15:04:05"), "date": l.Format("2006-01-02"), "gmt-offset": offString(off), "dst-active": dst,
		"next-transition": next, "max-error": "", "est-error": "",
	}
	// What could not be read is left out, never false or 0.
	if cread {
		out["synced"] = csynced
	}
	if a, err := s.o.Sys.Adjtimex(); err == nil {
		out["kernel-sync"] = !a.Unsynced
		out["max-error"], out["est-error"], out["tai-offset"] = a.MaxError.String(), a.EstError.String(), a.TAI
	}
	rtc := s.ReadRTC()
	out["rtc-present"] = rtc.Present
	out["rtc-time"], out["rtc-offset"], out["rtc-battery"] = "", "", "not reported"
	if rtc.Present {
		if !rtc.Time.IsZero() {
			out["rtc-time"] = rtc.Time.Format(time.RFC3339)
			out["rtc-offset"] = rtc.Time.Sub(now.Truncate(time.Second)).String()
		}
		if rtc.Battery != "" {
			out["rtc-battery"] = rtc.Battery
		}
	}
	out["clock-source"], _ = read(s.o.ClockSourceFile)
	rec, _ := read(s.o.Record)
	if rec != "rtc" && rec != "floor" && rec != "none" {
		rec = "unknown"
	}
	out["time-source-at-boot"] = rec
	out["tzdata"] = manifestValue(s.o.Manifest, "tzdata")
	if exp, ok := LeapExpiry(s.o.LeapList); ok {
		out["leap-list-expires"] = exp.UTC().Format(time.RFC3339)
	} else {
		out["leap-list-expires"] = ""
	}
	return out, nil
}

func offString(sec int) string {
	sign := '+'
	if sec < 0 {
		sign, sec = '-', -sec
	}
	return fmt.Sprintf("%c%02d:%02d", sign, sec/3600, sec%3600/60)
}

func manifestValue(path, key string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, key+"="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// LeapExpiry reads the "#@" line of leap-seconds.list: NTP seconds when the list expires.
func LeapExpiry(path string) (time.Time, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "#@"); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return time.Time{}, false
			}
			// NTP's epoch is 1900-01-01.
			return time.Unix(n-2208988800, 0), true
		}
	}
	return time.Time{}, false
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string { return []string{system.ClockPath} }

// --- actions ---

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string { return []string{system.ClockPath} }

// Method is how a set is carried out.
type Method string

// The ways to set the time.
const (
	ViaChrony Method = "chronyc settime"
	Direct    Method = "clock_settime"
)

// DecideSet is the rule for setting the time by hand (A-1501): chrony running and synchronised refuses
// unless forced (E-CLOCK-2); chrony running otherwise takes the time as a reference; with chronyd
// stopped the clock is set directly. W-CLOCK-1 when NTP is on, W-CLOCK-2 for a step backwards.
func DecideSet(running, synced, force, ntpOn bool, now, want time.Time) (Method, []string, error) {
	var warns []string
	if running && synced && !force {
		return "", nil, &schema.Problem{Severity: schema.SevError, Code: "E-CLOCK-2", Path: system.ClockPath, ID: schema.SingletonID, Rule: "synchronised",
			Message: "the time client is synchronised and would pull the clock back: set force=yes to set it anyway, or turn the client off first"}
	}
	m := Direct
	if running {
		m = ViaChrony
	}
	if ntpOn {
		warns = append(warns, "W-CLOCK-1: the time client is on and will overwrite this once it has a source. A large jump also affects DNSSEC, NTS and certificate checks.")
	}
	if want.Before(now) {
		warns = append(warns, "W-CLOCK-2: the clock moves backwards: WireGuard peers refuse a handshake older than the last they saw from this box until the clock passes it, and leases and logs see the jump.")
	}
	return m, warns, nil
}

var timeForms = []string{"2006-01-02T15:04:05Z07:00", "2006-01-02 15:04:05Z07:00", "2006-01-02T15:04Z07:00", "2006-01-02 15:04Z07:00"}
var localForms = []string{"2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02T15:04", "2006-01-02 15:04"}

// ParseTime reads a time: with an offset or Z as given, otherwise in loc.
func ParseTime(v string, loc *time.Location) (time.Time, error) {
	for _, f := range timeForms {
		if t, err := time.Parse(f, v); err == nil {
			return t, nil
		}
	}
	for _, f := range localForms {
		if t, err := time.ParseInLocation(f, v, loc); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("%q is not a time such as 2026-01-02T15:04:05Z", v)
}

// Action implements recon.ActionSource: set, sync-rtc and release-retention.
func (s *Subsystem) Action(ctx context.Context, _, name string, _ *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	switch name {
	case "set":
		return s.set(ctx, args)
	case "sync-rtc":
		return s.syncRTC(ctx)
	case "release-retention":
		return s.releaseRetention()
	}
	return nil, recon.ErrNoAction
}

// releaseRetention lifts, once, the age cuts the one-pass cap refuses (a place whose clock was wrong when its
// contents were written, and is right now): each cuts at its next pass. A cut a forward step of the clock holds
// is not lifted, as the clock is what is wrong there. The core's alarm then says the cut was let through.
func (s *Subsystem) releaseRetention() (map[string]any, error) {
	g := s.o.Guard
	if g == nil {
		g = clockguard.Shared
	}
	lifted := g.LiftOnce()
	if lifted == nil {
		lifted = []string{}
	}
	msg := "no age cut is refused by the cap now, so nothing was lifted"
	if len(lifted) > 0 {
		msg = fmt.Sprintf("%d place(s) will make their refused age cut at their next pass: %s", len(lifted), strings.Join(lifted, ", "))
	}
	s.o.Log.Warn("an operator lifted the age cuts the one-pass cap refuses", "topic", "clock", "places", strings.Join(lifted, ", "))
	return map[string]any{"lifted": lifted, "message": msg, "audit": "retention cuts lifted once: " + strings.Join(lifted, ", ")}, nil
}

func (s *Subsystem) set(ctx context.Context, args map[string]any) (map[string]any, error) {
	ts, _ := args["time"].(string)
	want, err := ParseTime(ts, s.location())
	if err != nil {
		return nil, recon.BadArg("time", "E-CLOCK-3", "%v", err)
	}
	force, _ := args["force"].(bool)
	running, synced := s.chrony(ctx)
	s.mu.Lock()
	ntpOn := s.applied.NTPOn
	s.mu.Unlock()
	now := s.o.Now()
	method, warns, err := DecideSet(running, synced, force, ntpOn, now, want)
	if err != nil {
		return nil, err
	}
	switch method {
	case ViaChrony:
		out, err := s.o.Exec(ctx, s.o.Chronyc, s.chronycArgs("settime", want.UTC().Format("2006-01-02 15:04:05"))...)
		if err != nil {
			return nil, fmt.Errorf("chronyc settime: %s", firstLine(out, err))
		}
	default:
		if err := s.o.Sys.SetTime(want); err != nil {
			return nil, fmt.Errorf("setting the clock: %w", err)
		}
	}
	// What an operator sets is the time they checked, and the stamp is moved to it, down as well as up: a
	// stamp that was ahead is put right by the set that corrects the clock.
	s.mu.Lock()
	s.handSet = true
	s.mu.Unlock()
	if err := s.putStamp(want.Unix()); err != nil {
		s.o.Log.Warn("the clock stamp could not be written", "topic", "clock", "error", err)
	}
	s.markTrusted()
	s.o.Log.Warn("the clock was set by hand", "topic", "clock", "from", now.UTC().Format(time.RFC3339), "to", want.UTC().Format(time.RFC3339), "via", string(method))
	return map[string]any{"via": string(method), "from": now.UTC().Format(time.RFC3339), "to": want.UTC().Format(time.RFC3339), "warnings": warns,
		"audit": fmt.Sprintf("clock set from %s to %s by %s", now.UTC().Format(time.RFC3339), want.UTC().Format(time.RFC3339), method)}, nil
}

// ErrNoRTC is the refusal of sync-rtc on a box without a hardware clock.
var ErrNoRTC = recon.Refused("E-CLOCK-4", "this box has no hardware clock")

func (s *Subsystem) syncRTC(ctx context.Context) (map[string]any, error) {
	if !s.ReadRTC().Present {
		return nil, ErrNoRTC
	}
	var warns []string
	if _, synced := s.chrony(ctx); !synced {
		warns = append(warns, "the clock is not synchronised, so the hardware clock now holds a time nothing has checked")
	}
	now := s.o.Now().UTC()
	if err := s.o.Sys.RTCSet(now); err != nil {
		return nil, fmt.Errorf("writing the hardware clock: %w", err)
	}
	return map[string]any{"rtc-time": now.Format(time.RFC3339), "warnings": warns}, nil
}

func firstLine(out []byte, err error) string {
	l := strings.TrimSpace(string(out))
	if i := strings.IndexByte(l, '\n'); i >= 0 {
		l = l[:i]
	}
	if l == "" && err != nil {
		return err.Error()
	}
	return l
}

// WriteStamp records the time for the next boot's floor, from a clock something has checked: the time
// client synchronised, or an operator set it this boot. A clock nothing has checked is not recorded, so one
// that came up wrong (a hardware clock with a dead battery, a typed year) cannot be put back ahead at every
// boot. Synchronised time that is behind the stamp shows the stamp was wrong, and lowers it; a
// clock only set by hand, with no source to check it, only moves the stamp forward.
func (s *Subsystem) WriteStamp(ctx context.Context) error {
	if s.o.Stamp == "" {
		return nil
	}
	_, synced, local := s.tracking(ctx)
	// Synchronised to its own clock is not checked by anything.
	checked := synced && !local
	s.mu.Lock()
	hand := s.handSet
	s.mu.Unlock()
	s.mu.Lock()
	wasTrusted := s.trusted
	s.mu.Unlock()
	// A clock that was found checked earlier this boot and now follows its own reference still moves the
	// stamp forward, so a power cut after days without sources leaves a recent stamp.
	if !checked && !hand && !wasTrusted {
		return nil
	}
	now := s.o.Now().Unix()
	if v, ok := read(s.o.Stamp); ok {
		old, err := strconv.ParseInt(v, 10, 64)
		if err == nil && old == now {
			s.markTrusted()
			return nil
		}
		if err == nil && old > now {
			lower := false
			if checked {
				var why string
				if lower, why = s.mayLowerStamp(ctx); !lower {
					s.saidNoLower(why, old, now)
				}
			}
			if !lower {
				// The clock was checked, so the shutdown stamp may be written, and it only goes forward.
				s.markTrusted()
				return nil
			}
		}
		// A move forward by more than the box has been up, and a margin, is what one source that stepped the
		// clock ahead would make: it is held to the rule that lowering has. The shutdown stamp
		// waits too, as the marker is not made.
		if err == nil && old < now && checked && !hand {
			if up, ok := s.uptime(); ok && time.Duration(now-old)*time.Second > up+forwardMargin {
				if ok2, why := s.mayLowerStamp(ctx); !ok2 {
					s.saidNoForward(why, old, now)
					// The marker the shutdown stamp and the clock guard read says this boot's clock has been
					// checked: it was made by an earlier good pass of this boot, and a clock that one plain source has
					// since carried far ahead is not that clock. It is taken away, or the shutdown writes the far time
					// as the next boot's floor and the guard trusts the clock (A-4081).
					s.mu.Lock()
					s.heldForward = true
					s.mu.Unlock()
					s.unmarkTrusted()
					return nil
				}
			}
		}
	}
	s.mu.Lock()
	s.heldForward = false
	s.mu.Unlock()
	s.markTrusted()
	return s.putStamp(now)
}

// forwardMargin is how much further than its uptime the clock may be ahead of the stamp on one plain source:
// the box was off for a while, and a hardware clock or a floor restored it to the stamp.
const forwardMargin = time.Hour

// uptime is how long the box has been up.
func (s *Subsystem) uptime() (time.Duration, bool) {
	if s.o.Uptime != nil {
		return s.o.Uptime()
	}
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, false
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0, false
	}
	return time.Duration(v * float64(time.Second)), true
}

// saidNoForward says once a boot that time far ahead of the stamp did not move it, and why.
func (s *Subsystem) saidNoForward(why string, stamp, now int64) {
	s.mu.Lock()
	said := s.noForwardSaid
	s.noForwardSaid = true
	s.mu.Unlock()
	if !said {
		s.o.Log.Warn("the clock is far ahead of the stamp of the last time it was known, and the stamp was kept: time from an unauthenticated source alone does not move it that far", "topic", "clock",
			"why", why, "stamp", time.Unix(stamp, 0).UTC().Format(time.RFC3339), "clock", time.Unix(now, 0).UTC().Format(time.RFC3339))
	}
}

// saidNoLower says once a boot that time behind the stamp was not allowed to lower it, and why.
func (s *Subsystem) saidNoLower(why string, stamp, now int64) {
	s.mu.Lock()
	said := s.noLowerSaid
	s.noLowerSaid = true
	s.mu.Unlock()
	if !said {
		s.o.Log.Warn("the clock is behind the stamp of the last time it was known, and the stamp was kept: time from an unauthenticated source alone does not lower it", "topic", "clock",
			"why", why, "stamp", time.Unix(stamp, 0).UTC().Format(time.RFC3339), "clock", time.Unix(now, 0).UTC().Format(time.RFC3339))
	}
}

// putStamp writes the stamp whatever it held.
func (s *Subsystem) putStamp(at int64) error {
	if s.o.Stamp == "" {
		return nil
	}
	tmp := s.o.Stamp + ".new"
	if err := os.WriteFile(tmp, []byte(strconv.FormatInt(at, 10)+"\n"), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.o.Stamp)
}

// markTrusted makes the marker fw-clock's shutdown stamp looks for.
func (s *Subsystem) markTrusted() {
	s.mu.Lock()
	s.trusted = true
	s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.o.Trusted), 0o755); err == nil {
		_ = os.WriteFile(s.o.Trusted, []byte("1\n"), 0o644)
	}
}

// unmarkTrusted takes the marker away, and the subsystem's note that it was made.
func (s *Subsystem) unmarkTrusted() {
	s.mu.Lock()
	s.trusted = false
	s.mu.Unlock()
	if err := os.Remove(s.o.Trusted); err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.o.Log.Warn("the marker that this boot's clock was checked could not be taken away", "topic", "clock", "error", err)
	}
}

// Run writes the stamp every hour, until ctx ends. Until this boot's clock has been found checked it looks
// again every minute: the time client has rarely synchronised at the core's first look, and a box shut down within the
// hour would otherwise write no stamp at all.
func (s *Subsystem) Run(ctx context.Context) {
	every, soon := s.o.StampEvery, s.o.StampSoon
	if every <= 0 {
		every = time.Hour
	}
	if soon <= 0 {
		soon = time.Minute
	}
	for {
		if err := s.WriteStamp(ctx); err != nil {
			s.o.Log.Warn("the clock stamp could not be written", "topic", "clock", "error", err)
		}
		wait := every
		s.mu.Lock()
		if !s.trusted && !s.heldForward {
			wait = soon
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

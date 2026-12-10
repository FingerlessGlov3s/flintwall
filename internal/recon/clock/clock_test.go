package clock

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/clockguard"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

type fakeSys struct {
	adj    Adj
	set    []time.Time
	rtcSet []time.Time
	setErr error
}

func (f *fakeSys) Adjtimex() (Adj, error)    { return f.adj, nil }
func (f *fakeSys) SetTime(t time.Time) error { f.set = append(f.set, t); return f.setErr }
func (f *fakeSys) RTCSet(t time.Time) error  { f.rtcSet = append(f.rtcSet, t); return nil }

// chrony answers chronyc -c tracking with a leap status, or fails (chronyd stopped).
type chrony struct {
	leap  string // "" is not running
	calls [][]string
	// refid is the reference id tracking reports (C0A80001 when empty); sources and authdata are chronyc -c sources
	// and authdata. Two sources that agree when sources is empty, unless noSources says there are none.
	refid, sources, authdata string
	noSources                bool
}

// twoSources is what chronyc -c sources prints with two sources that agree.
const twoSources = "^,*,192.0.2.1,2,6,377,12,0.000001,0.000002,0.000100\n^,+,192.0.2.2,2,6,377,12,0.000001,0.000002,0.000100\n"

// oneSource is one source, selected.
const oneSource = "^,*,192.0.2.1,2,6,377,12,0.000001,0.000002,0.000100\n"

func (c *chrony) exec(_ context.Context, name string, args ...string) ([]byte, error) {
	c.calls = append(c.calls, args)
	if c.leap == "" {
		return nil, errors.New("506 Cannot talk to daemon")
	}
	if slices.Contains(args, "tracking") {
		ref := c.refid
		if ref == "" {
			ref = "C0A80001"
		}
		return []byte(ref + ",192.0.2.1,2,1.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,64.0," + c.leap + "\n"), nil
	}
	if slices.Contains(args, "sources") {
		if c.sources == "" && !c.noSources {
			return []byte(twoSources), nil
		}
		return []byte(c.sources), nil
	}
	if slices.Contains(args, "authdata") {
		return []byte(c.authdata), nil
	}
	return []byte("200 OK\n"), nil
}

func (c *chrony) settimes() int {
	n := 0
	for _, a := range c.calls {
		if len(a) > 0 && a[0] == "settime" {
			n++
		}
	}
	return n
}

var t0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func newSub(t *testing.T, ch *chrony, sys *fakeSys) (*Subsystem, string) {
	dir := t.TempDir()
	s := New(Options{Link: filepath.Join(dir, "localtime"), ZoneDir: filepath.Join(dir, "zoneinfo"), Dir: dir,
		Record: filepath.Join(dir, "record"), Stamp: filepath.Join(dir, "stamp"), Trusted: filepath.Join(dir, "trusted"), Chronyc: "chronyc", RTCDir: filepath.Join(dir, "rtc0"),
		ProcRTC: filepath.Join(dir, "procrtc"), RTCDev: filepath.Join(dir, "devrtc"), ClockSourceFile: filepath.Join(dir, "clocksource"),
		LeapList: filepath.Join(dir, "leap"), Manifest: filepath.Join(dir, "manifest"), ChronyLog: filepath.Join(dir, "chronyd.log"),
		Sys: sys, Exec: ch.exec, Now: func() time.Time { return t0 },
		Uptime: func() (time.Duration, bool) { return 10 * time.Minute, true }})
	s.applied = Settings{Sources: 2, Parties: 2}
	return s, dir
}

func addZone(t *testing.T, dir, name string) {
	p := filepath.Join(dir, "zoneinfo", filepath.FromSlash(name))
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte("TZif2 not a real zone, enough for the name check"), 0o644)
}

func TestDecideSet(t *testing.T) {
	fwd, back := t0.Add(time.Hour), t0.Add(-time.Hour)
	cases := []struct {
		name                       string
		running, synced, force, on bool
		want                       time.Time
		method                     Method
		code                       string
		warns                      []string
	}{
		{"synchronised, not forced: refused", true, true, false, true, fwd, "", "E-CLOCK-2", nil},
		{"synchronised, forced: through chrony", true, true, true, true, fwd, ViaChrony, "", []string{"W-CLOCK-1"}},
		{"running but not synchronised: through chrony", true, false, false, true, fwd, ViaChrony, "", []string{"W-CLOCK-1"}},
		{"stopped: directly, no NTP warning", false, false, false, false, fwd, Direct, "", nil},
		{"stopped, backwards: W-CLOCK-2", false, false, false, false, back, Direct, "", []string{"W-CLOCK-2"}},
		{"NTP on and backwards: both", true, false, false, true, back, ViaChrony, "", []string{"W-CLOCK-1", "W-CLOCK-2"}},
	}
	for _, c := range cases {
		m, w, err := DecideSet(c.running, c.synced, c.force, c.on, t0, c.want)
		if c.code != "" {
			var p *schema.Problem
			if !errors.As(err, &p) || p.Code != c.code {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if err != nil || m != c.method || len(w) != len(c.warns) {
			t.Errorf("%s: %v %v %v", c.name, m, w, err)
			continue
		}
		for i, code := range c.warns {
			if !strings.HasPrefix(w[i], code) {
				t.Errorf("%s: warning %d is %q, want %s", c.name, i, w[i], code)
			}
		}
	}
}

func TestSetActionRoutes(t *testing.T) {
	want := t0.Add(time.Hour).Format(time.RFC3339)
	// Synchronised chrony: refused, and nothing is touched (the control for the next case).
	ch, sys := &chrony{leap: "Normal"}, &fakeSys{}
	s, _ := newSub(t, ch, sys)
	_, err := s.Action(context.Background(), "", "set", nil, "", map[string]any{"time": want})
	var p *schema.Problem
	if !errors.As(err, &p) || p.Code != "E-CLOCK-2" || ch.settimes() != 0 || len(sys.set) != 0 {
		t.Fatalf("synchronised: %v, %d settime, %d direct", err, ch.settimes(), len(sys.set))
	}
	res, err := s.Action(context.Background(), "", "set", nil, "", map[string]any{"time": want, "force": true})
	if err != nil || ch.settimes() != 1 || len(sys.set) != 0 || res["via"] != string(ViaChrony) {
		t.Fatalf("forced: %v %v, %d settime, %d direct", res, err, ch.settimes(), len(sys.set))
	}
	// chronyd stopped: the clock is set directly.
	ch, sys = &chrony{}, &fakeSys{}
	s, _ = newSub(t, ch, sys)
	res, err = s.Action(context.Background(), "", "set", nil, "", map[string]any{"time": want})
	if err != nil || len(sys.set) != 1 || !sys.set[0].Equal(t0.Add(time.Hour)) || ch.settimes() != 0 || res["via"] != string(Direct) {
		t.Fatalf("stopped: %v %v %v", res, err, sys.set)
	}
	// A time that is not one is refused, and nothing is set.
	var ae *recon.ArgError
	if _, err = s.Action(context.Background(), "", "set", nil, "", map[string]any{"time": "yesterday"}); !errors.As(err, &ae) || ae.Arg != "time" || ae.Code != "E-CLOCK-3" || len(sys.set) != 1 {
		t.Errorf("a bad time: %v", err)
	}
	if _, err = s.Action(context.Background(), "", "nonsense", nil, "", nil); !errors.Is(err, recon.ErrNoAction) {
		t.Errorf("an unknown action: %v", err)
	}
}

func TestParseTimeUsesTheBoxZone(t *testing.T) {
	ny := time.FixedZone("EST", -5*3600)
	got, err := ParseTime("2026-01-02 15:04", ny)
	if err != nil || !got.Equal(time.Date(2026, 1, 2, 20, 4, 0, 0, time.UTC)) {
		t.Errorf("local form: %v %v", got, err)
	}
	got, _ = ParseTime("2026-01-02T15:04:05Z", ny)
	if !got.Equal(time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC)) {
		t.Errorf("explicit Z must not be moved by the zone: %v", got)
	}
}

func TestSyncRTC(t *testing.T) {
	ch, sys := &chrony{leap: "Normal"}, &fakeSys{}
	s, dir := newSub(t, ch, sys)
	// No RTC: refused.
	var se *recon.StateError
	if _, err := s.Action(context.Background(), "", "sync-rtc", nil, "", nil); !errors.Is(err, ErrNoRTC) || !errors.As(err, &se) || se.Code != "E-CLOCK-4" || len(sys.rtcSet) != 0 {
		t.Fatalf("no RTC: %v", err)
	}
	os.MkdirAll(filepath.Join(dir, "rtc0"), 0o755)
	res, err := s.Action(context.Background(), "", "sync-rtc", nil, "", nil)
	if err != nil || len(sys.rtcSet) != 1 || !sys.rtcSet[0].Equal(t0) || len(res["warnings"].([]string)) != 0 {
		t.Fatalf("synchronised: %v %v", res, err)
	}
	// Not synchronised: written, with a warning.
	ch.leap = "Not synchronised"
	res, _ = s.Action(context.Background(), "", "sync-rtc", nil, "", nil)
	if len(sys.rtcSet) != 2 || len(res["warnings"].([]string)) != 1 {
		t.Errorf("unsynchronised: %v", res)
	}
}

func TestCheckRefusesAnUnknownZone(t *testing.T) {
	s, dir := newSub(t, &chrony{}, &fakeSys{})
	addZone(t, dir, "Europe/London")
	mk := func(z string) []recon.Op { return []recon.Op{{Data: zoneOp{Settings{Zone: z}}}} }
	if err := s.Check(context.Background(), mk("Europe/London")); err != nil {
		t.Errorf("a zone in the database: %v", err)
	}
	for _, bad := range []string{"Europe/Nowhere", "../zoneinfo/Europe/London", "/etc/passwd", "Europe"} {
		var p *schema.Problem
		if err := s.Check(context.Background(), mk(bad)); !errors.As(err, &p) || p.Code != "E-CLOCK-1" {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestZoneLinkIsReplacedAtomically(t *testing.T) {
	s, dir := newSub(t, &chrony{}, &fakeSys{})
	addZone(t, dir, "Europe/London")
	addZone(t, dir, "America/New_York")
	if err := os.Symlink("x", filepath.Join(dir, "probe")); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	run := func(z string) error {
		op := recon.Op{Data: zoneOp{Settings{Zone: z}}}
		if err := s.Check(context.Background(), []recon.Op{op}); err != nil {
			return err
		}
		return s.Apply(context.Background(), []recon.Op{op})
	}
	if s.zoneNow() != "UTC" {
		t.Fatalf("no link yet reads %q", s.zoneNow())
	}
	if err := run("Europe/London"); err != nil || s.zoneNow() != "Europe/London" {
		t.Fatalf("London: %v, %q", err, s.zoneNow())
	}
	if err := run("America/New_York"); err != nil || s.zoneNow() != "America/New_York" {
		t.Fatalf("New York: %v, %q", err, s.zoneNow())
	}
	if _, err := os.Lstat(s.o.Link + ".new"); err == nil {
		t.Error("the temporary link was left behind")
	}
	// Verify sees a link that was changed from outside.
	a, _ := s.Actual(context.Background())
	if d := s.Verify(context.Background(), Settings{Zone: "Europe/London"}); len(d) != 1 || d[0].Got != "America/New_York" {
		t.Errorf("drift: %v (actual %v)", d, a)
	}
	if d := s.Verify(context.Background(), Settings{Zone: "America/New_York"}); len(d) != 0 {
		t.Errorf("no drift expected: %v", d)
	}
	// An unchanged zone is no op; a changed one is.
	if ops := s.Plan(Settings{Zone: "America/New_York"}, a); len(ops) != 0 {
		t.Errorf("unchanged: %v", ops)
	}
	if ops := s.Plan(Settings{Zone: "Europe/London"}, a); len(ops) != 1 {
		t.Errorf("changed: %v", ops)
	}
}

func TestStatusReadsTheKernelAndTheHardware(t *testing.T) {
	sys := &fakeSys{adj: Adj{Unsynced: false, MaxError: 1500 * time.Microsecond, EstError: 20 * time.Microsecond, TAI: 37}}
	s, dir := newSub(t, &chrony{leap: "Normal"}, sys)
	os.MkdirAll(filepath.Join(dir, "rtc0"), 0o755)
	os.WriteFile(filepath.Join(dir, "rtc0", "since_epoch"), []byte(strings.TrimSpace(itoa(t0.Add(-90*time.Second).Unix()))+"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "procrtc"), []byte("rtc_time\t: 11:58:30\nbatt_status\t: dead\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "clocksource"), []byte("tsc\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "record"), []byte("floor\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "manifest"), []byte("version=1\ntzdata=2026f-r0\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "leap"), []byte("#$ 3929\n#@ 4102444800\n"), 0o644)
	st, err := s.Status(context.Background(), schema.EffRow{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"synced": true, "kernel-sync": true, "max-error": "1.5ms", "est-error": "20µs", "tai-offset": 37, "rtc-present": true,
		"rtc-offset": "-1m30s", "rtc-battery": "dead", "clock-source": "tsc", "time-source-at-boot": "floor", "tzdata": "2026f-r0",
		"leap-list-expires": "2030-01-01T00:00:00Z", "gmt-offset": "+00:00", "dst-active": false, "date": "2026-03-01", "time": "12:00:00"}
	for k, v := range want {
		if st[k] != v {
			t.Errorf("%s = %v (%T), want %v", k, st[k], st[k], v)
		}
	}
	// The kernel saying unsynchronised is read as such, beside chrony's own view.
	sys.adj.Unsynced = true
	st, _ = s.Status(context.Background(), schema.EffRow{})
	if st["kernel-sync"] != false || st["synced"] != true {
		t.Errorf("kernel-sync and synced are separate views: %v %v", st["kernel-sync"], st["synced"])
	}
	// No RTC and no record: the fields say so rather than guessing.
	s2, _ := newSub(t, &chrony{}, &fakeSys{})
	st, _ = s2.Status(context.Background(), schema.EffRow{})
	if st["rtc-present"] != false || st["rtc-battery"] != "not reported" || st["time-source-at-boot"] != "unknown" {
		t.Errorf("bare box: %v", st)
	}
	// chronyc gave no answer: synced is not known, so it is left out and never false.
	if _, has := st["synced"]; has {
		t.Errorf("synced is said where chronyc did not answer: %v", st["synced"])
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestStampOnlyMovesForward(t *testing.T) {
	s, dir := newSub(t, &chrony{leap: "Normal"}, &fakeSys{})
	ctx := context.Background()
	if err := s.WriteStamp(ctx); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "stamp"))
	if strings.TrimSpace(string(b)) != "1772366400" {
		t.Fatalf("stamp %q", b)
	}
	s.o.Now = func() time.Time { return t0.Add(time.Hour) }
	s.WriteStamp(ctx)
	b, _ = os.ReadFile(filepath.Join(dir, "stamp"))
	if strings.TrimSpace(string(b)) != "1772370000" {
		t.Errorf("stamp did not advance: %q", b)
	}
}

// A stamp is written only from a clock something has checked. A clock that was once ahead (a hardware
// clock that came up wrong, a typed year) is not put back ahead at every boot: an unchecked clock is not
// written, and synchronised time behind the stamp lowers it. The controls: a synchronised clock is written,
// and a set by hand writes (up or down) and lets the hourly write go on, forward only.
func TestStampIsOnlyWrittenFromACheckedClock(t *testing.T) {
	ctx := context.Background()
	future := t0.AddDate(73, 0, 0).Unix() // a stamp in 2099
	stampOf := func(dir string) int64 {
		b, err := os.ReadFile(filepath.Join(dir, "stamp"))
		if err != nil {
			return -1
		}
		n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		return n
	}
	// Not synchronised, not set by hand: nothing is written, whether the stamp is behind or ahead.
	s, dir := newSub(t, &chrony{}, &fakeSys{})
	s.WriteStamp(ctx)
	if got := stampOf(dir); got != -1 {
		t.Errorf("an unchecked clock was written: %d", got)
	}
	os.WriteFile(filepath.Join(dir, "stamp"), []byte(itoa(future)+"\n"), 0o644)
	s.WriteStamp(ctx)
	if got := stampOf(dir); got != future {
		t.Errorf("an unchecked clock changed the stamp: %d", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "trusted")); err == nil {
		t.Error("an unchecked clock was marked as checked")
	}
	// Synchronised time behind the stamp: the stamp was wrong, and goes down to the time.
	s2, dir2 := newSub(t, &chrony{leap: "Normal"}, &fakeSys{})
	os.WriteFile(filepath.Join(dir2, "stamp"), []byte(itoa(future)+"\n"), 0o644)
	s2.WriteStamp(ctx)
	if got := stampOf(dir2); got != t0.Unix() {
		t.Errorf("a stamp ahead of synchronised time stayed at %d, want %d", got, t0.Unix())
	}
	if _, err := os.Stat(filepath.Join(dir2, "trusted")); err != nil {
		t.Error("a synchronised clock was not marked as checked")
	}
	// A set by hand puts the stamp at the time set, down as well as up, and a later hourly write goes forward only.
	s3, dir3 := newSub(t, &chrony{}, &fakeSys{})
	os.WriteFile(filepath.Join(dir3, "stamp"), []byte(itoa(future)+"\n"), 0o644)
	if _, err := s3.Action(ctx, "", "set", nil, "", map[string]any{"time": t0.Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	if got := stampOf(dir3); got != t0.Unix() {
		t.Errorf("a set by hand left the stamp at %d, want %d", got, t0.Unix())
	}
	s3.o.Now = func() time.Time { return t0.Add(time.Hour) }
	s3.WriteStamp(ctx)
	if got := stampOf(dir3); got != t0.Add(time.Hour).Unix() {
		t.Errorf("after a set by hand the hourly write did not go forward: %d", got)
	}
	s3.o.Now = func() time.Time { return t0.Add(-time.Hour) }
	s3.WriteStamp(ctx)
	if got := stampOf(dir3); got != t0.Add(time.Hour).Unix() {
		t.Errorf("a clock only set by hand lowered the stamp: %d", got)
	}
}

// The floor script's decision, run for real under sh: the clock is moved up to the later of the build
// time and the stamp and never down.
func TestFloorScript(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	script, _ := filepath.Abs("../../../image/overlay/usr/libexec/flintwall/fw-clock")
	if _, err := os.Stat(script); err != nil {
		t.Skip("no script")
	}
	cases := []struct{ now, build, stamp, rtc, want string }{
		{"946684800", "1767225600", "", "1", "1767225600 floor"},           // 2000 clock, 2026 image
		{"946684800", "1767225600", "1772366400", "0", "1772366400 floor"}, // the stamp is later than the build
		{"1772366400", "1767225600", "1767225700", "1", "1772366400 rtc"},  // ahead of both: unchanged
		{"1772366400", "1767225600", "", "0", "1772366400 none"},           // ahead, no RTC
		{"1767225600", "1767225600", "", "1", "1767225600 rtc"},            // exactly at the floor is not behind
		{"100", "", "", "0", "100 none"},                                   // nothing known: nothing to enforce
	}
	for _, c := range cases {
		out, err := exec.Command(sh, script, "decide", c.now, c.build, c.stamp, c.rtc).CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != c.want {
			t.Errorf("decide %v: %q %v, want %q", c, out, err, c.want)
		}
	}
}

// fw-clock stamp writes the clock to the stamp file and never lowers it, and fw-misc's stop runs it at
// shutdown. The controls: a stamp older than the clock is raised, and one in the future stays.
func TestStampAtShutdown(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	script, _ := filepath.Abs("../../../image/overlay/usr/libexec/flintwall/fw-clock")
	if _, err := os.Stat(script); err != nil {
		t.Skip("no script")
	}
	dir := t.TempDir()
	stamp := filepath.Join(dir, "clock-stamp")
	trusted := filepath.Join(dir, "clock-trusted")
	run := func() {
		cmd := exec.Command(sh, script, "stamp")
		cmd.Env = append(os.Environ(), "FW_CLOCK_STAMP="+stamp, "FW_CLOCK_TRUSTED="+trusted)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	read := func() int64 {
		b, err := os.ReadFile(stamp)
		if err != nil {
			t.Fatal(err)
		}
		n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		return n
	}
	// With no marker from the core the clock has not been checked, and nothing is written.
	os.WriteFile(stamp, []byte("1000\n"), 0o644)
	run()
	if got := read(); got != 1000 {
		t.Errorf("a clock nothing had checked was written to the stamp: %d", got)
	}
	os.WriteFile(trusted, []byte("1\n"), 0o644)
	run()
	if got := read(); got < 1700000000 {
		t.Errorf("an old stamp wasn't raised to the clock: %d", got)
	}
	future := time.Now().Add(48 * time.Hour).Unix()
	os.WriteFile(stamp, []byte(strconv.FormatInt(future, 10)+"\n"), 0o644)
	run()
	if got := read(); got != future {
		t.Errorf("a stamp ahead of the clock was lowered: %d, was %d", got, future)
	}

	misc, err := os.ReadFile("../../../image/overlay/etc/init.d/fw-misc")
	if err != nil {
		t.Fatal(err)
	}
	stop := string(misc)[strings.Index(string(misc), "\nstop() {"):]
	if !strings.Contains(stop, "fw-clock stamp") {
		t.Error("fw-misc's stop doesn't stamp the clock")
	}
}

// The core's chronyd listens on a Unix socket and no port, so chronyc must be given the socket: a bare
// chronyc cannot talk to it, and the clock would read as unsynchronised for ever (found in the lab). The
// control is a sub with no socket set, which runs chronyc as it was.
func TestChronycIsGivenTheCoreChronydsSocket(t *testing.T) {
	var got [][]string
	exec := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		got = append(got, args)
		return []byte("C0A80001,192.0.2.1,2,1.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,64.0,Normal\n"), nil
	}
	dir := t.TempDir()
	with := New(Options{Dir: dir, Exec: exec, ChronySock: "/run/flintwall/ntp/chronyd.sock", Now: func() time.Time { return t0 }})
	without := New(Options{Dir: dir, Exec: exec, Now: func() time.Time { return t0 }})
	running, synced := with.chrony(context.Background())
	if !running || !synced {
		t.Fatalf("running %v synced %v", running, synced)
	}
	if len(got) != 1 || strings.Join(got[0], " ") != "-h /run/flintwall/ntp/chronyd.sock -c tracking" {
		t.Errorf("chronyc was run with %v", got)
	}
	got = nil
	without.chrony(context.Background())
	if len(got) != 1 || strings.Join(got[0], " ") != "-c tracking" {
		t.Errorf("control: with no socket chronyc was run with %v", got)
	}
}

// release-retention lifts the places the one-pass cap refuses, once, with the places in the result; with
// none refused it says so and lifts nothing (the control), and a place a forward step holds is not lifted.
func TestReleaseRetention(t *testing.T) {
	var wall time.Time = t0
	var el time.Duration
	g := clockguard.New(func() time.Time { return wall }, func() time.Duration { return el })
	g.Check()
	s, _ := newSub(t, &chrony{leap: "Normal"}, &fakeSys{})
	s.o.Guard = g
	res, err := s.Action(context.Background(), "", "release-retention", nil, "", nil)
	if err != nil || len(res["lifted"].([]string)) != 0 || !strings.Contains(res["message"].(string), "nothing was lifted") {
		t.Fatalf("nothing refused: %v %v", res, err)
	}
	if g.Allow("the audit log", 60, 100) {
		t.Fatal("the cap did not refuse")
	}
	res, err = s.Action(context.Background(), "", "release-retention", nil, "", nil)
	if err != nil || strings.Join(res["lifted"].([]string), ",") != "the audit log" {
		t.Fatalf("lifted: %v %v", res, err)
	}
	if !g.Allow("the audit log", 60, 100) || g.Allow("the audit log", 60, 100) {
		t.Fatal("the lift was not for one cut")
	}
	wall = wall.Add(30 * 24 * time.Hour)
	g.Allow("the history", 1, 100)
	res, _ = s.Action(context.Background(), "", "release-retention", nil, "", nil)
	if len(res["lifted"].([]string)) != 0 || g.Allow("the history", 1, 100) {
		t.Fatalf("a place a forward step holds was lifted: %v", res)
	}
}

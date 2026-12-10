package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox"
	"flintwall.org/flintwall/internal/update/sign"
)

func checks(e *env) int { return len(e.fw.called("check")) }

// A check that fails is a failed check: no alarm that a release is available, a retry 15 minutes
// on and then doubling, and the honest mirror right beside it is the control. Both families.
func TestFailedCheckRetriesAndRaisesNothingFalse(t *testing.T) {
	for _, f := range families {
		t.Run(f.network, func(t *testing.T) {
			good, _ := sign.Generate()
			other, _ := sign.Generate()
			// The mirror's index is signed by a key this box does not trust.
			forged := mirror(t, f.network, f.addr, other, 3, rel("9.9.9", "security"))
			e := newEnv(t, good, "")
			e.set(testbox.F{"source": []any{forged}})
			e.tick()
			e.advance(11 * time.Minute)
			e.tick() // the catch-up check
			if checks(e) != 1 {
				t.Fatalf("the check did not run: %d", checks(e))
			}
			if _, ok := e.alarm(KindAvailable); ok {
				t.Error("a release signed by an untrusted key was announced")
			}
			if _, ok := e.alarm(KindSecurity); ok {
				t.Error("a forged security release raised update-security")
			}
			st, _ := e.sub.Status(context.Background(), mustRow(t, e))
			if r, _ := st["result"].(string); !strings.Contains(r, "E-UPDATE-INDEX-SIG") {
				t.Errorf("result %q: the refusal's code is missing", r)
			}
			// Retry: 15 minutes after the failure, not before.
			e.advance(14 * time.Minute)
			e.tick()
			if checks(e) != 1 {
				t.Fatalf("retried after 14 minutes: %d", checks(e))
			}
			e.advance(time.Minute + time.Second)
			e.tick()
			if checks(e) != 2 {
				t.Fatalf("no retry after 15 minutes: %d", checks(e))
			}
			// Doubling: the second failure waits 30.
			e.advance(29 * time.Minute)
			e.tick()
			if checks(e) != 2 {
				t.Fatalf("second retry came early: %d", checks(e))
			}
			e.advance(2 * time.Minute)
			e.tick()
			if checks(e) != 3 {
				t.Fatalf("no second retry: %d", checks(e))
			}
			// Control: point it at the honest mirror (the same family), and the same release path works.
			honest := mirror(t, f.network, f.addr, good, 4, rel("1.1.0", "bugfix"))
			e.set(testbox.F{"source": []any{honest}})
			e.advance(time.Hour)
			e.tick()
			if checks(e) != 4 {
				t.Fatalf("the retry after the source changed did not run: %d", checks(e))
			}
			if a, ok := e.alarm(KindAvailable); !ok || !strings.Contains(a.Detail, "1.1.0") {
				t.Errorf("control: the honest mirror's release was not announced: %v", e.box.Engine.Alarms())
			}
			if f := e.sub.flow.Failures; f != 0 {
				t.Errorf("a good check left %d failures", f)
			}
		})
	}
}

// A source that nothing answers on is a failed check on either family, and says why.
func TestUnreachableSourceBothFamilies(t *testing.T) {
	for _, u := range []string{"http://127.0.0.1:1", "http://[::1]:1"} {
		k, _ := sign.Generate()
		e := newEnv(t, k, "")
		e.set(testbox.F{"source": []any{u}})
		res, err := e.sub.RunCheck(context.Background(), e.ae(), mustSettings(t, e), "test")
		if err == nil || res == nil || !strings.Contains(err.Error(), "E-UPDATE-INDEX-FETCH") {
			t.Errorf("%s: %v %v", u, res, err)
		}
		if _, ok := e.alarm(KindAvailable); ok {
			t.Errorf("%s: an alarm from a check that found nothing", u)
		}
	}
}

func TestSecurityAlarmEscalatesThroughTheEngine(t *testing.T) {
	k, _ := sign.Generate()
	url := mirror(t, "tcp4", "127.0.0.1:0", k, 3, rel("1.0.1", "security"))
	e := newEnv(t, k, "")
	e.set(testbox.F{"source": []any{url}})
	if _, err := e.sub.RunCheck(context.Background(), e.ae(), mustSettings(t, e), "test"); err != nil {
		t.Fatal(err)
	}
	a, ok := e.alarm(KindSecurity)
	if !ok || a.Severity != "warning" {
		t.Fatalf("a day-old security release: %+v", a)
	}
	raised := a.Time
	// The release is 1h old; security-overdue is 14d. Thirteen days on it is still a warning.
	e.advance(13 * 24 * time.Hour)
	e.sub.refreshStatus(context.Background())
	e.sub.refreshAlerts(context.Background(), e.ae())
	if a, _ := e.alarm(KindSecurity); a.Severity != "warning" {
		t.Errorf("after 13 days: %s", a.Severity)
	}
	// At 14 days from the release it is an error: the same alarm, escalated, not a second one.
	e.advance(24*time.Hour - time.Hour)
	e.sub.refreshStatus(context.Background())
	e.sub.refreshAlerts(context.Background(), e.ae())
	n := 0
	for _, x := range e.box.Engine.Alarms() {
		if x.Kind == KindSecurity {
			n++
		}
	}
	a, _ = e.alarm(KindSecurity)
	if a.Severity != "error" || n != 1 {
		t.Errorf("at security-overdue: %+v (%d alarms)", a, n)
	}
	if !a.Time.Equal(raised) {
		t.Error("the escalated alarm is dated from the escalation, not from when it was first raised")
	}
	if !e.box.HasAudit("alarm.severity") {
		t.Error("the escalation is not in the audit log")
	}
	// It survives a daemon restart with its severity.
	e.box.Restart()
	if a, _ := e.alarm(KindSecurity); a.Severity != "error" {
		t.Errorf("after a restart: %+v", a)
	}
}

func TestNoSourceAndChannelOff(t *testing.T) {
	k, _ := sign.Generate()
	empty := filepath.Join(t.TempDir(), "sources")
	os.WriteFile(empty, []byte("# empty until public releases\n"), 0o644)
	e := newEnv(t, k, empty)
	e.sub.refreshStatus(context.Background())
	e.sub.refreshAlerts(context.Background(), e.ae())
	a, ok := e.alarm(KindNoSource)
	if !ok || a.Severity != "warning" || !strings.Contains(a.Detail, "empty") {
		t.Fatalf("update-no-source at once: %+v %v", a, e.box.Engine.Alarms())
	}
	// No check runs, however long the box waits.
	for i := 0; i < 5; i++ {
		e.advance(48 * time.Hour)
		e.tick()
	}
	if checks(e) != 0 {
		t.Errorf("%d checks ran with no source", checks(e))
	}
	if _, err := e.sub.RunCheck(context.Background(), e.ae(), mustSettings(t, e), "asked"); err == nil || !strings.Contains(err.Error(), "E-UPDATE-INDEX-CONFIG") {
		t.Errorf("a check with no source: %v", err)
	}
	if checks(e) != 0 {
		t.Errorf("a check with no source reached fw-update: %d", checks(e))
	}
	// Asked for by hand with the channel off: refused too, and nothing runs.
	off := mustSettings(t, e)
	off.Channel, off.Sources = "none", []string{"https://updates.example.net/flintwall"}
	if _, err := e.sub.RunCheck(context.Background(), e.ae(), off, "asked"); err == nil || !strings.Contains(err.Error(), "channel is none") {
		t.Errorf("a check with the channel off: %v", err)
	}
	if checks(e) != 0 {
		t.Errorf("a check with the channel off reached fw-update: %d", checks(e))
	}
	// channel=none: update-off at info, update-no-source gone, still no check.
	e.set(testbox.F{"channel": "none"})
	if a, ok := e.alarm(KindOff); !ok || a.Severity != "info" {
		t.Errorf("update-off: %+v", a)
	}
	if _, ok := e.alarm(KindNoSource); ok {
		t.Error("update-no-source stayed with the channel off")
	}
	// Back on, with a source of its own: the standing alarms clear.
	url := mirror(t, "tcp6", "[::1]:0", k, 3)
	e.set(testbox.F{"channel": "testing", "source": []any{url}})
	if _, ok := e.alarm(KindOff); ok {
		t.Error("update-off stayed after the channel came back")
	}
	if _, ok := e.alarm(KindNoSource); ok {
		t.Error("update-no-source stayed with a source set")
	}
}

// The image's list: a good file is used, and a file with one bad line refuses all of it.
func TestImageSourceList(t *testing.T) {
	list, why := ParseSources("# mirrors\nhttps://updates.example.net/flintwall\n\nhttp://192.0.2.10/fw\nhttps://[2001:db8::10]:8443/fw\n")
	if why != "" || len(list) != 3 {
		t.Fatalf("a good list: %v %q", list, why)
	}
	for _, bad := range []string{
		"https://updates.example.net/flintwall\nftp://192.0.2.1/x\n",
		"https://user:pw@updates.example.net/x\n",
		"https://updates.example.net/x?token=1\n",
		"https://a.example.net/x\nhttps://a.example.net/x\n",
		"updates.example.net\n",
		strings.Repeat("https://a.example.net/x\n", 1) + "https://b.example.net\nhttps://c.example.net\nhttps://d.example.net\nhttps://e.example.net\nhttps://f.example.net\nhttps://g.example.net\nhttps://h.example.net\nhttps://i.example.net\n",
	} {
		if l, why := ParseSources(bad); why == "" {
			t.Errorf("%q was accepted as %v", bad, l)
		}
	}
	// Through the subsystem: configured sources win, and the file is read only without them.
	k, _ := sign.Generate()
	f := filepath.Join(t.TempDir(), "sources")
	os.WriteFile(f, []byte("https://updates.example.net/flintwall\n"), 0o644)
	e := newEnv(t, k, f)
	if got, why := e.sub.sources(Settings{}); why != "" || !slices.Equal(got, []string{"https://updates.example.net/flintwall"}) {
		t.Errorf("the image's list: %v %q", got, why)
	}
	if got, _ := e.sub.sources(Settings{Sources: []string{"https://mine.example.net/x"}}); !slices.Equal(got, []string{"https://mine.example.net/x"}) {
		t.Errorf("a configured source did not replace the image's: %v", got)
	}
	os.WriteFile(f, []byte("https://updates.example.net/flintwall\nnonsense\n"), 0o644)
	if got, why := e.sub.sources(Settings{}); got != nil || !strings.Contains(why, "line 2") {
		t.Errorf("a file with a bad line: %v %q", got, why)
	}
	os.Remove(f)
	if got, why := e.sub.sources(Settings{}); got != nil || why == "" {
		t.Errorf("no file: %v %q", got, why)
	}
}

// The slot is picked once and kept across restarts; a new interval picks a new one; two boxes with
// different random draws get different slots (the control).
func TestOffsetKeptAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	mk := func(draw int64) *Subsystem {
		return New(Options{FWUpdate: "x", Dir: dir, Rand: func(n int64) int64 { return draw % n }, Exec: nil})
	}
	st := Settings{Channel: "testing", Interval: 24 * time.Hour}
	a := mk(1234)
	a.mu.Lock()
	a.syncSchedule(st, t0, time.Time{})
	a.mu.Unlock()
	if a.flow.Offset != 1234 {
		t.Fatalf("offset %d", a.flow.Offset)
	}
	b := mk(9999) // a restart, with a different draw: the kept offset wins
	b.mu.Lock()
	b.syncSchedule(st, t0.Add(time.Hour), time.Time{})
	b.mu.Unlock()
	if b.flow.Offset != 1234 {
		t.Errorf("a restart moved the slot to %d", b.flow.Offset)
	}
	// A new interval picks a new slot.
	b.mu.Lock()
	b.syncSchedule(Settings{Channel: "testing", Interval: 6 * time.Hour}, t0.Add(2*time.Hour), time.Time{})
	b.mu.Unlock()
	if b.flow.Interval != 6*3600 || b.flow.Offset != 9999%(6*3600) {
		t.Errorf("a new interval: %+v", b.flow)
	}
	// A box with another draw has another slot.
	c := New(Options{FWUpdate: "x", Dir: t.TempDir(), Rand: func(n int64) int64 { return 5000 }})
	c.mu.Lock()
	c.syncSchedule(st, t0, time.Time{})
	c.mu.Unlock()
	if c.flow.Offset == a.flow.Offset {
		t.Error("two boxes drew the same slot")
	}
	// A damaged flow.json is a fresh slot and not a crash.
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "flow.json"), []byte("{not json"), 0o600)
	x := New(Options{FWUpdate: "x", Dir: d, Rand: func(n int64) int64 { return 77 }})
	x.mu.Lock()
	x.syncSchedule(st, t0, time.Time{})
	x.mu.Unlock()
	if x.flow.Offset != 77 {
		t.Errorf("after a damaged flow.json: %+v", x.flow)
	}
}

// A good check in the last interval means no catch-up at the start; an old one means one.
func TestCatchupOnlyWhenTheLastCheckIsOld(t *testing.T) {
	st := Settings{Channel: "testing", Interval: 24 * time.Hour}
	for _, c := range []struct {
		lastOK time.Duration // how long ago
		want   bool
	}{{time.Hour, false}, {24*time.Hour - time.Second, false}, {24 * time.Hour, true}, {10 * 24 * time.Hour, true}} {
		s := New(Options{FWUpdate: "x", Dir: t.TempDir(), Rand: func(n int64) int64 { return 0 }})
		s.mu.Lock()
		s.syncSchedule(st, t0, t0.Add(-c.lastOK))
		s.mu.Unlock()
		if got := !s.catchup.IsZero(); got != c.want {
			t.Errorf("last good check %v ago: catch-up %v, want %v", c.lastOK, got, c.want)
		}
	}
	s := New(Options{FWUpdate: "x", Dir: t.TempDir(), Rand: func(n int64) int64 { return 0 }})
	s.mu.Lock()
	s.syncSchedule(st, t0, time.Time{})
	s.mu.Unlock()
	if s.catchup.IsZero() {
		t.Error("a box that never checked makes no catch-up")
	}
}

// Through the engine: a wall clock that jumps back a year makes no storm of checks.
func TestWallClockJump(t *testing.T) {
	k, _ := sign.Generate()
	url := mirror(t, "tcp4", "127.0.0.1:0", k, 3, rel("1.1.0", "bugfix"))
	e := newEnv(t, k, "")
	e.set(testbox.F{"source": []any{url}})
	e.tick()
	e.advance(11 * time.Minute)
	e.tick()
	if checks(e) != 1 {
		t.Fatal("setup: the catch-up check did not run")
	}
	e.mu.Lock()
	e.now = e.now.AddDate(-1, 0, 0) // the clock goes back; the monotonic time does not
	e.mono += 6 * time.Minute
	e.mu.Unlock()
	for i := 0; i < 5; i++ {
		e.advance(10 * time.Minute)
		e.tick()
	}
	if checks(e) != 1 {
		t.Errorf("a clock that went back ran %d checks", checks(e))
	}
	// A day on from the reset, the slot comes round once.
	e.advance(25 * time.Hour)
	e.tick()
	e.tick()
	if checks(e) != 2 {
		t.Errorf("the next slot after the jump: %d checks", checks(e))
	}
}

func TestCheckArgsCarrySecretsInFilesOnly(t *testing.T) {
	var gotFile, gotCA string
	var gotArgs []string
	var mode os.FileMode
	s := New(Options{FWUpdate: "fw-update", Dir: t.TempDir(), Secrets: secretsMap{"ref1": "hunter2\n"},
		Exec: func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
			if args[0] != "check" {
				return []byte(`{}`), nil, nil
			}
			gotArgs = slices.Clone(args)
			for i, a := range args {
				switch a {
				case "-proxy-password-file":
					b, _ := os.ReadFile(args[i+1])
					gotFile = string(b)
					if fi, err := os.Stat(args[i+1]); err == nil {
						mode = fi.Mode().Perm()
					}
				case "-source-ca":
					b, _ := os.ReadFile(args[i+1])
					gotCA = string(b)
				}
			}
			return []byte(`{"available":[]}`), nil, nil
		}})
	st := Settings{Channel: "stable", Proxy: "http://proxy.example.net:3128", PasswordRef: "ref1", CAPEM: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
		Skip: "1.2.0", HoldBelow: "2.0.0", Overdue: 48 * time.Hour}
	if _, err := s.RunCheck(context.Background(), nil, withSource(st), "test"); err != nil {
		t.Fatal(err)
	}
	if gotFile != "hunter2\n" || !strings.Contains(gotCA, "BEGIN CERTIFICATE") {
		t.Errorf("the files held %q and %q", gotFile, gotCA)
	}
	for _, a := range gotArgs {
		if strings.Contains(a, "hunter2") || strings.Contains(a, "BEGIN CERTIFICATE") {
			t.Errorf("a secret or a certificate is an argument: %q", a)
		}
	}
	for _, want := range []string{"-channel", "stable", "-proxy", "http://proxy.example.net:3128", "-skip", "1.2.0", "-hold-below", "2.0.0", "-security-overdue", "48h0m0s"} {
		if !slices.Contains(gotArgs, want) {
			t.Errorf("no %q in %v", want, gotArgs)
		}
	}
	if runtime.GOOS != "windows" && mode != 0o600 {
		t.Errorf("the password file was %v", mode)
	}
	ents, _ := os.ReadDir(s.o.Dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".fwu-check-") {
			t.Errorf("the temporary file %s was left behind", e.Name())
		}
	}
	// Control: a password that can't be read fails the check before anything runs.
	ran := false
	s.o.Exec = func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
		if args[0] == "check" {
			ran = true
		}
		return []byte(`{}`), nil, nil
	}
	st.PasswordRef = "missing"
	if _, err := s.RunCheck(context.Background(), nil, withSource(st), "test"); err == nil || ran {
		t.Errorf("a missing password: err %v, ran %v", err, ran)
	}
}

func withSource(st Settings) Settings {
	st.Sources = []string{"https://updates.example.net/flintwall"}
	st.Interval = 24 * time.Hour
	return st
}

type secretsMap map[string]string

func (m secretsMap) Get(ref string) ([]byte, error) {
	if v, ok := m[ref]; ok {
		return []byte(v), nil
	}
	return nil, errors.New("no such secret")
}

// A second check while one runs is refused.
func TestOneCheckAtATime(t *testing.T) {
	block, release := make(chan struct{}), make(chan struct{})
	s := New(Options{FWUpdate: "fw-update", Dir: t.TempDir(),
		Exec: func(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
			if args[0] != "check" {
				return []byte(`{}`), nil, nil
			}
			select {
			case <-block:
			default:
				close(block)
			}
			// A check that is let through beside the first must not wait for ever.
			select {
			case <-release:
			case <-time.After(2 * time.Second):
			}
			return []byte(`{"available":[]}`), nil, nil
		}})
	done := make(chan error, 1)
	go func() {
		_, err := s.RunCheck(context.Background(), nil, withSource(Settings{Channel: "testing"}), "a")
		done <- err
	}()
	<-block
	if _, err := s.RunCheck(context.Background(), nil, withSource(Settings{Channel: "testing"}), "b"); !errors.Is(err, ErrBusy) {
		t.Errorf("the second check: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Errorf("the first check: %v", err)
	}
	if _, err := s.RunCheck(context.Background(), nil, withSource(Settings{Channel: "testing"}), "c"); errors.Is(err, ErrBusy) {
		t.Error("control: a check after the first ended is still busy")
	}
}

// Without fw-update, the subsystem is inert and says so.
func TestInertWithoutFWUpdate(t *testing.T) {
	s := New(Options{})
	if a := s.alerts(Settings{Channel: "none"}); a != nil {
		t.Errorf("alerts: %v", a)
	}
	if _, err := s.RunCheck(context.Background(), nil, Settings{Channel: "testing"}, "x"); err == nil {
		t.Error("a check ran with no fw-update")
	}
	if _, err := s.Action(context.Background(), "/system/update", "check", nil, "", nil); err == nil {
		t.Error("an action ran with no fw-update")
	}
	s.Run(context.Background(), nil) // returns at once
}

func mustSettings(t *testing.T, e *env) Settings {
	t.Helper()
	st, ok := settingsOf(e.ae().Running())
	if !ok {
		t.Fatal("no settings")
	}
	return st
}

func TestFlowIsKeptInTheStateDirectory(t *testing.T) {
	k, _ := sign.Generate()
	e := newEnv(t, k, "")
	url := mirror(t, "tcp4", "127.0.0.1:0", k, 3, rel("1.1.0", "bugfix"))
	e.set(testbox.F{"source": []any{url}})
	if _, err := e.sub.RunCheck(context.Background(), e.ae(), mustSettings(t, e), "x"); err != nil {
		t.Fatal(err)
	}
	var f flowState
	d, _ := store.OpenDir(e.sub.o.Dir)
	if ok, err := d.Load("flow.json", &f); err != nil || !ok || f.LastOK.IsZero() {
		t.Errorf("flow.json: %+v %v %v", f, ok, err)
	}
	_ = commit.AllPerms
}

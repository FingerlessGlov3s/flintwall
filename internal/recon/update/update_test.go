package update

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/fetch"
	"flintwall.org/flintwall/internal/update/index"
	"flintwall.org/flintwall/internal/update/sign"
)

var issued = time.Date(2026, 11, 7, 0, 0, 0, 0, time.UTC)

// fakeFW stands in for fw-update: its check is the real fetch.Check against the real index
// verification, on the flags the core passes, and its status is built the way fw-update builds
// it from the same files. The command's own flag handling is cmd/fw-update's tests (both families).
type fakeFW struct {
	t     *testing.T
	u     *box.Updater
	mu    sync.Mutex
	calls [][]string
	now   func() time.Time
	// failStatus makes status fail.
	failStatus bool
	trusted    []string
	// extra changes the status it reports.
	extra func(*box.Status)
	// ext answers the verbs the install tests simulate, or says it did not (the last result).
	ext func(ctx context.Context, args []string) (out, errOut []byte, err error, handled bool)
}

func newFakeFW(t *testing.T, k sign.SecretKey, now func() time.Time) *fakeFW {
	d := t.TempDir()
	p := box.Paths{State: filepath.Join(d, "state"), ImageKeys: filepath.Join(d, "keys"), ImageChain: filepath.Join(d, "chain"), Manifest: filepath.Join(d, "manifest"),
		Staging: filepath.Join(d, "staging")}
	os.WriteFile(p.ImageKeys, []byte("key="+k.Public().String()+" roles=image,index channels=testing name=t\n"), 0o644)
	os.WriteFile(p.Manifest, []byte("version=1.0.0\nalpine=v3.24\nkernel=6.18.1\nzfs=2.4.4\n"), 0o644)
	os.MkdirAll(p.State, 0o700)
	os.MkdirAll(p.Staging, 0o700)
	return &fakeFW{t: t, u: &box.Updater{P: p, Arch: "x86_64", Now: now}, now: now}
}

func (f *fakeFW) called(verb string) [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]string
	for _, c := range f.calls {
		if c[0] == verb {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeFW) exec(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, slices.Clone(args))
	f.mu.Unlock()
	if f.ext != nil {
		if o, e, err, ok := f.ext(ctx, args); ok {
			return o, e, err
		}
	}
	switch args[0] {
	case "status":
		if f.failStatus {
			return nil, []byte("zfs: no pool"), errors.New("exit status 1")
		}
		img, _ := f.u.P.Image()
		st := box.Status{Version: img.Version, Alpine: img.Alpine, Kernel: img.Kernel, ZFS: img.ZFS, State: "idle", Floor: "",
			TrustedKeys: f.trusted}
		st.Check, st.Index, st.IndexError = f.u.CheckState()
		st.Alarms, _ = f.u.P.Alarms()
		if f.extra != nil {
			f.extra(&st)
		}
		b, _ := json.Marshal(st)
		return b, nil, nil
	case "check":
		fs := flag.NewFlagSet("check", flag.ContinueOnError)
		var srcs multi
		fs.Var(&srcs, "source", "")
		channel := fs.String("channel", "testing", "")
		ca := fs.String("source-ca", "", "")
		proxy := fs.String("proxy", "", "")
		pwf := fs.String("proxy-password-file", "", "")
		skip := fs.String("skip", "", "")
		hold := fs.String("hold-below", "", "")
		overdue := fs.Duration("security-overdue", 14*24*time.Hour, "")
		fetched := fs.String("fetched", "", "")
		indexFile := fs.String("index-file", "", "")
		if err := fs.Parse(args[1:]); err != nil {
			return nil, []byte(err.Error()), err
		}
		cfg := fetch.Config{Sources: srcs, Proxy: *proxy, Timeout: 3 * time.Second}
		if *indexFile != "" {
			fd, src, err := fetch.ReadIndexFile(*indexFile)
			if err != nil {
				return nil, []byte(err.Error()), err
			}
			cfg.Fetched, cfg.Sources = fd, []string{src}
		}
		if *fetched != "" {
			fd, err := fetch.ReadFetched(*fetched)
			if err != nil {
				return nil, []byte(err.Error()), err
			}
			cfg.Fetched = fd
		}
		if *ca != "" {
			b, err := os.ReadFile(*ca)
			if err != nil {
				return nil, []byte(err.Error()), err
			}
			cfg.SourceCA = b
		}
		if *pwf != "" {
			b, err := os.ReadFile(*pwf)
			if err != nil {
				return nil, []byte(err.Error()), err
			}
			cfg.ProxyPassword = strings.TrimRight(string(b), "\r\n")
		}
		set, _, err := f.u.P.Trust()
		if err != nil {
			return nil, []byte(err.Error()), err
		}
		res := fetch.Check(ctx, cfg, set, fetch.Store{Dir: f.u.P.State}, fetch.Settings{Channel: *channel, Skip: *skip, HoldBelow: *hold,
			Version: "1.0.0", Arch: f.u.Arch}, f.now(), *overdue)
		b, _ := json.Marshal(res)
		if err := res.Err(); err != nil {
			return b, []byte(err.Error()), errors.New("exit status 1")
		}
		return b, nil, nil
	case "trust-key", "distrust-key":
		return []byte("done " + args[0]), nil, nil
	}
	return nil, []byte("unexpected " + args[0]), errors.New("exit status 1")
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// mirror serves a signed index on a loopback address of one family and returns its base URL.
func mirror(t *testing.T, network, addr string, k sign.SecretKey, version int64, rels ...index.Release) string {
	t.Helper()
	x := &index.Index{Format: index.Format, Version: version, Issued: issued, Expires: issued.Add(index.Lifetime), Releases: rels}
	data, err := x.Encode()
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := index.Sign(data, x, k)
	l, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("no %s on this machine: %v", network, err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index.json":
			w.Write(data)
		case "/index.json.minisig":
			w.Write([]byte(sig))
		default:
			http.NotFound(w, r)
		}
	}))
	s.Listener.Close()
	s.Listener = l
	s.Start()
	t.Cleanup(s.Close)
	return s.URL
}

func rel(version, severity string) index.Release {
	return index.Release{Version: version, Channel: "testing", Arch: "x86_64", Counter: 1, Severity: severity, Alpine: "v3.24",
		Released: issued, File: "f-" + version + ".fwi", Size: 10, SHA256: strings.Repeat("b", 64)}
}

// env is a running engine with the update subsystem in its graph, and clocks the test moves.
type env struct {
	t     *testing.T
	box   *testbox.Box
	fwKey sign.SecretKey
	sub   *Subsystem
	fw    *fakeFW
	act   commit.Actor
	mu    sync.Mutex
	now   time.Time
	mono  time.Duration
	// notes are the messages shown to every session, and ended the ones taken down.
	notes, ended []string
	// powered counts the reboots /system/reboot did, commits the commits install_test made.
	powered, commits int
}

func (e *env) notify(text string, _ time.Time) func() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.notes = append(e.notes, text)
	return func() { e.mu.Lock(); e.ended = append(e.ended, text); e.mu.Unlock() }
}

func newEnv(t *testing.T, k sign.SecretKey, sourcesFile string) *env {
	e := &env{t: t, now: issued.Add(time.Hour), fwKey: k}
	clock := func() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return e.now }
	e.fw = newFakeFW(t, k, clock)
	e.sub = New(Options{FWUpdate: "fw-update", Dir: filepath.Join(t.TempDir(), "flow"), SourcesFile: sourcesFile, Staging: e.fw.u.P.Staging,
		Notify: e.notify, Now: clock, Mono: func() time.Duration { e.mu.Lock(); defer e.mu.Unlock(); return e.mono },
		Rand: func(n int64) int64 { return n / 2 }, Exec: e.fw.exec})
	e.box = testbox.NewWith(t, testbox.With{Objects: updateObjects(), Subsystems: []recon.Subsystem{e.sub}},
		func(o *commit.Options) { o.Power = func(context.Context, string) error { e.powered++; return nil } })
	e.act = testbox.Admin("root")
	e.box.Engine.SetUpdateHold(e.sub.Hold)
	e.box.Engine.SetTrialGuards(e.sub.TrialNote, e.sub.RebootGuard)
	// A job still running when the test ends (a revert's activation, say) is stopped and waited for before
	// the flow directory goes: it wrote there after t.TempDir's removal had begun, and that failed the test.
	// Cleanups run last first, so this runs before the removal registered above.
	t.Cleanup(func() {
		e.sub.mu.Lock()
		j := e.sub.job
		e.sub.mu.Unlock()
		if j == nil {
			return
		}
		j.cancel()
		select {
		case <-j.done:
		case <-time.After(10 * time.Second):
			t.Error("the update's background work did not end within 10 s of being cancelled")
		}
	})
	return e
}

// advance moves both clocks.
func (e *env) advance(d time.Duration) {
	e.mu.Lock()
	e.now = e.now.Add(d)
	e.mono += d
	e.mu.Unlock()
}

func (e *env) ae() *recon.ActionEnv { return e.box.Engine.ActionEnv(e.act) }

func (e *env) set(f testbox.F) {
	e.t.Helper()
	c := e.box.Candidate(e.act)
	if !e.box.Set(e.act, c, system.UpdatePath, "", f) {
		e.t.Fatal("set refused")
	}
	// The mirrors here are plain http on loopback, which W-UPDATE-HTTP warns of.
	e.box.MustApply(e.act, c, func(r *commit.Request) { r.Acknowledge = []string{"W-UPDATE-HTTP"} })
}

func (e *env) alarm(kind string) (commit.Alarm, bool) {
	for _, a := range e.box.Engine.Alarms() {
		if a.Kind == kind {
			return a, true
		}
	}
	return commit.Alarm{}, false
}

// tick runs the scheduler once.
func (e *env) tick() { e.sub.Tick(context.Background(), e.ae()) }

var families = []struct{ network, addr string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}}

// T-UPD-21 (A-1397 and the schedule), end to end through the engine, on both families: the start's catch-up
// check runs 1 to 10 minutes after the start, the release it finds raises update-available at info,
// and the slot is kept in flow.json.
func TestScheduledCheckRaisesAlarms(t *testing.T) {
	for _, f := range families {
		t.Run(f.network, func(t *testing.T) {
			k, _ := sign.Generate()
			url := mirror(t, f.network, f.addr, k, 3, rel("1.1.0", "bugfix"))
			e := newEnv(t, k, "")
			e.set(testbox.F{"source": []any{url}})
			ctx := context.Background()

			e.tick() // the first look: nothing runs yet, the catch-up is waiting
			if n := len(e.fw.called("check")); n != 0 {
				t.Fatalf("a check ran at the first look: %d", n)
			}
			e.advance(30 * time.Second)
			e.tick()
			if n := len(e.fw.called("check")); n != 0 {
				t.Fatalf("a check ran before the catch-up delay: %d", n)
			}
			e.advance(10 * time.Minute) // past the longest catch-up delay
			e.tick()
			if n := len(e.fw.called("check")); n != 1 {
				t.Fatalf("the catch-up check did not run once: %d", n)
			}
			// The same tick again does not run another: a good check cleared the catch-up, and the gap holds.
			e.tick()
			if n := len(e.fw.called("check")); n != 1 {
				t.Fatalf("a second check ran at once: %d", n)
			}
			// The arguments carry the settings; the channel and the one source.
			c := e.fw.called("check")[0]
			if !slices.Contains(c, url) || !slices.Contains(c, "testing") {
				t.Errorf("fw-update check was run with %v", c)
			}
			a, ok := e.alarm(KindAvailable)
			if !ok || a.Severity != "info" || !strings.Contains(a.Detail, "1.1.0") {
				t.Fatalf("update-available: %+v %v", a, e.box.Engine.Alarms())
			}
			if _, ok := e.alarm(KindSecurity); ok {
				t.Error("a bugfix release raised update-security")
			}
			// Status shows it, from fw-update's record.
			st, err := e.sub.Status(ctx, mustRow(t, e))
			if err != nil {
				t.Fatal(err)
			}
			if av, _ := st["available"].([]string); len(av) != 1 || !strings.HasPrefix(av[0], "1.1.0 ") {
				t.Errorf("available: %v", st["available"])
			}
			if st["result"] != "ok" || !strings.HasPrefix(st["index"].(string), "version 3,") {
				t.Errorf("result %v, index %v", st["result"], st["index"])
			}
			if st["next-check"] == "" {
				t.Error("no next check is scheduled")
			}
			// flow.json holds the slot, and a restart of the subsystem keeps it.
			offset := e.sub.flow.Offset
			if offset == 0 || e.sub.flow.Interval != 86400 {
				t.Errorf("flow: %+v", e.sub.flow)
			}
			again := New(Options{FWUpdate: "fw-update", Dir: e.sub.o.Dir, Exec: e.fw.exec, Rand: func(int64) int64 { return 1 }})
			again.loadFlow()
			if again.flow.Offset != offset {
				t.Errorf("a restart picked offset %d, had %d", again.flow.Offset, offset)
			}
		})
	}
}

func mustRow(t *testing.T, e *env) schemaRow {
	t.Helper()
	r, ok := e.ae().Running().Row(system.UpdatePath, "singleton")
	if !ok {
		rows := e.ae().Running().Rows(system.UpdatePath)
		if len(rows) == 0 {
			t.Fatal("no /system/update row")
		}
		return rows[0]
	}
	return r
}

type schemaRow = schema.EffRow

// updateObjects are the update objects and the objects they refer to.
func updateObjects() []*schema.Object {
	target := stub(system.BackupTargetPath)
	target.Fields = append(target.Fields, schema.Field{Name: "push", Type: schema.Bool, Default: true, Impact: schema.Live, Help: "On."})
	return append(system.UpdateObjects(), target, stub("/routing/check"), stub("/system/certificate", "certificate"))
}

// stub stands in for an object the update settings refer to, with the fields given.
func stub(path string, more ...string) *schema.Object {
	o := &schema.Object{Path: path, Title: "Stub", Kind: schema.Collection, Key: "name", Help: "A stand-in.",
		Fields: []schema.Field{{Name: "name", Type: schema.String(64), Required: true, Impact: schema.Live, Help: "Its name."}}}
	for _, m := range more {
		o.Fields = append(o.Fields, schema.Field{Name: m, Type: schema.Text(4096), Impact: schema.Live, Help: "A field."})
	}
	return o
}

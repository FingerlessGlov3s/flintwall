package ha

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/ha/hatest"
	"flintwall.org/flintwall/internal/ha/keepalived"
	"flintwall.org/flintwall/internal/ha/role"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// rec records everything the fakes are asked to do, in order.
type rec struct {
	mu  sync.Mutex
	log []string
}

func (r *rec) add(f string, a ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.log = append(r.log, fmt.Sprintf(f, a...))
}

func (r *rec) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.log
	r.log = nil
	return out
}

type fakeDaemon struct {
	name string
	r    *rec
	up   *bool
	fail error
	// onSignal, when set, is what the daemon does on a signal: keepalived's dump on USR1.
	onSignal func(sig string)
}

func (d fakeDaemon) PID() int {
	if *d.up {
		return 42
	}
	return 0
}
func (d fakeDaemon) Start(context.Context) error {
	if d.fail != nil {
		return d.fail
	}
	d.r.add("%s start", d.name)
	*d.up = true
	return nil
}
func (d fakeDaemon) Stop() error {
	if *d.up {
		d.r.add("%s stop", d.name)
	}
	*d.up = false
	return nil
}
func (d fakeDaemon) Signal(sig string) error {
	d.r.add("%s %s", d.name, sig)
	if d.onSignal != nil {
		d.onSignal(sig)
	}
	return nil
}

type fakeActor struct{ r *rec }

func (a fakeActor) Gate(_ context.Context, open bool) error {
	a.r.add("gate open=%v", open)
	return nil
}
func (a fakeActor) VMACSpeak(_ context.Context, names []string) error {
	a.r.add("vmac speak %v", names)
	return nil
}
func (a fakeActor) ActiveOnly(_ context.Context, start bool, e []string) error {
	a.r.add("active-only start=%v %v", start, e)
	return nil
}
func (a fakeActor) Routes(_ context.Context, active bool) error {
	a.r.add("routes active=%v", active)
	return nil
}
func (a fakeActor) OSPF(_ context.Context, stub bool) error {
	a.r.add("ospf stub=%v", stub)
	return nil
}
func (a fakeActor) GracefulShutdown(_ context.Context, ao []string) error {
	a.r.add("graceful-shutdown %v", ao)
	return nil
}

type world struct {
	s          *Subsystem
	r          *rec
	kaUp, ctUp bool
	peer       role.Peer
	checks     map[string]role.CheckState
	refuse     string
	// checkErr is the config test's error with nothing printed, such as a missing program.
	checkErr error
	// now is the fake clock. The test goroutine moves it with advance while the subsystem's own goroutines (the
	// announcement sender) read it through Now, so both go through clockMu (HA-RACE-TEST-1). A read by the test
	// goroutine itself needs no lock: it is the only writer.
	now     time.Time
	clockMu sync.Mutex
	// kaDump is what keepalived writes to its dump on SIGUSR1; ctFail fails conntrackd's start.
	kaDump string
	// kaStray is written to the old fallback path /tmp/keepalived.data on SIGUSR1, by someone else.
	kaStray string
	ctFail  error
}

// advance moves the fake clock.
func (w *world) advance(d time.Duration) {
	w.clockMu.Lock()
	w.now = w.now.Add(d)
	w.clockMu.Unlock()
}

// clock is the world's Now, safe to call from any goroutine.
func (w *world) clock() time.Time {
	w.clockMu.Lock()
	defer w.clockMu.Unlock()
	return w.now
}

func newWorld(t *testing.T, dir string) *world {
	w := &world{r: &rec{}, now: time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)}
	w.s = New(Options{
		Dir: filepath.Join(dir, "state"), RunDir: filepath.Join(dir, "run"),
		KeepalivedDaemon: func(string, bool) Daemon {
			return fakeDaemon{name: "keepalived", r: w.r, up: &w.kaUp, onSignal: func(sig string) {
				if sig == "USR1" && w.kaStray != "" {
					os.WriteFile("/tmp/keepalived.data", []byte(w.kaStray), 0o666)
				}
				if sig == "USR1" && w.kaDump != "" {
					os.MkdirAll(filepath.Join(dir, "run"), 0o700)
					os.WriteFile(filepath.Join(dir, "run", "keepalived.data"), []byte(w.kaDump), 0o600)
				}
			}}
		},
		ConntrackdDaemon: func(string) Daemon { return fakeDaemon{name: "conntrackd", r: w.r, up: &w.ctUp, fail: w.ctFail} },
		Exec: func(_ context.Context, name string, args ...string) (string, error) {
			if slices.Contains(args, "--config-test") {
				if w.refuse != "" {
					return w.refuse, errors.New("exit status 1")
				}
				if w.checkErr != nil {
					return "", w.checkErr
				}
				return "", nil
			}
			if i := slices.Index(args, "-C"); i >= 0 {
				args = append(args[:i:i], args[i+2:]...)
			}
			w.r.add("%s %s", filepath.Base(name), strings.Join(args, " "))
			if len(args) > 0 && args[0] == "-c" && len(args) == 1 {
				// As conntrackd 1.4.9 does: nothing on the client, the count in the daemon's log, after
				// an earlier commit's line.
				f, err := os.OpenFile(filepath.Join(dir, "run", "conntrackd.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
				if err == nil {
					fmt.Fprint(f, "[Sun Nov  8 03:06:13 2026] (pid=1) [notice] committing all external caches\n[Sun Nov  8 03:06:13 2026] (pid=1) [notice] Committed 10 new entries\n")
					f.Close()
				}
				return "", nil
			}
			if len(args) == 2 && args[1] == "cache" {
				data, err := os.ReadFile("../../ha/conntrackd/testdata/s-cache.txt")
				if err != nil {
					t.Fatal(err)
				}
				// The lab's capture, with the external cache at 10.
				return strings.Replace(string(data), "cache:external\tactive objects:\t\t           4", "cache:external\tactive objects:\t\t          10", 1), nil
			}
			return "", nil
		},
		Actor:        fakeActor{w.r},
		Peer:         func() role.Peer { return w.peer },
		Checks:       func() map[string]role.CheckState { return w.checks },
		ConntrackMax: func() int64 { return 1000 },
		Now:          w.clock,
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	return w
}

// commit runs one reconcile of a config through the subsystem, as the engine would.
func (w *world) commit(t *testing.T, e *schema.Effective) []recon.Op {
	t.Helper()
	ctx := context.Background()
	d, err := w.s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	a, err := w.s.Actual(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ops := w.s.Plan(d, a)
	if err := w.s.Check(ctx, ops); err != nil {
		t.Fatal(err)
	}
	if err := w.s.Apply(ctx, ops); err != nil {
		t.Fatal(err)
	}
	if drift := w.s.Verify(ctx, d); len(drift) != 0 {
		t.Fatalf("drift after apply: %v", drift)
	}
	return ops
}

func kinds(ops []recon.Op) []string {
	var out []string
	for _, o := range ops {
		out = append(out, o.Kind)
	}
	return out
}

func TestLifecycle(t *testing.T) {
	w := newWorld(t, t.TempDir())
	off := hatest.Pair().Set("/system/ha", hatest.M{"disabled": true})
	if ops := w.commit(t, off.Effective(t)); len(ops) != 0 {
		t.Fatalf("HA off planned %v", kinds(ops))
	}
	ops := w.commit(t, hatest.Pair().Effective(t))
	if got := kinds(ops); !slices.Equal(got, []string{opStartConntrackd, opStartKeepalived}) {
		t.Fatalf("enable: %v", got)
	}
	if got := w.r.take(); !slices.Equal(got, []string{"conntrackd start", "keepalived start"}) {
		t.Fatalf("enable ran %v", got)
	}
	if data, _ := os.ReadFile(w.s.TrackFile()); string(data) != "0\n" {
		t.Fatalf("track file %q", data)
	}
	conf, _ := os.ReadFile(w.s.keepalivedConf())
	if !strings.Contains(string(conf), "vrrp_instance fw_") {
		t.Fatal("keepalived.conf wasn't written")
	}
	// Nothing changed, nothing sent (R-01). An unrelated row neither.
	if ops := w.commit(t, hatest.Pair().Effective(t)); len(ops) != 0 {
		t.Fatalf("an unchanged commit planned %v", kinds(ops))
	}
	unrelated := hatest.Pair().With(hatest.Row{Path: "/system/identity", Fields: hatest.M{"name": "other"}})
	if ops := w.commit(t, unrelated.Effective(t)); len(ops) != 0 {
		t.Fatalf("an unrelated commit planned %v", kinds(ops))
	}
	// A keepalived change is a reload; a conntrackd change a restart of it alone.
	if got := kinds(w.commit(t, hatest.Pair().Set(hatest.LAN4, hatest.M{"priority": 150}).Effective(t))); !slices.Equal(got, []string{opReloadKeepalived}) {
		t.Fatalf("priority: %v", got)
	}
	if got := w.r.take(); !slices.Equal(got, []string{"keepalived HUP"}) {
		t.Fatalf("priority ran %v", got)
	}
	if got := kinds(w.commit(t, hatest.Pair().Set(hatest.LAN4, hatest.M{"priority": 150}).Set("/system/ha/sync", hatest.M{"purge-timeout": 90}).Effective(t))); !slices.Equal(got, []string{opRestartConntrackd}) {
		t.Fatalf("purge-timeout: %v", got)
	}
	// keep-vip-on-stop is a restart of keepalived.
	if got := kinds(w.commit(t, hatest.Pair().Set(hatest.LAN4, hatest.M{"priority": 150}).Set("/system/ha/sync", hatest.M{"purge-timeout": 90}).Set("/system/ha", hatest.M{"keep-vip-on-stop": true}).Effective(t))); !slices.Equal(got, []string{opRestartKeepalived}) {
		t.Fatalf("keep-vip-on-stop: %v", got)
	}
	// conntrack-sync off stops conntrackd alone.
	if got := kinds(w.commit(t, hatest.Pair().Set(hatest.LAN4, hatest.M{"priority": 150}).Set("/system/ha/sync", hatest.M{"conntrack-sync": false}).Set("/system/ha", hatest.M{"keep-vip-on-stop": true}).Effective(t))); !slices.Equal(got, []string{opStopConntrackd}) {
		t.Fatalf("conntrack-sync off: %v", got)
	}
	w.r.take()
	// Off: both go.
	if got := kinds(w.commit(t, off.Effective(t))); !slices.Equal(got, []string{opStopKeepalived}) {
		t.Fatalf("disable: %v", got)
	}
	if _, err := os.Stat(w.s.keepalivedConf()); err == nil {
		t.Fatal("keepalived.conf stayed")
	}
}

// A daemon that died is started again by the next pass.
func TestDaemonGoneIsRestarted(t *testing.T) {
	w := newWorld(t, t.TempDir())
	w.commit(t, hatest.Pair().Effective(t))
	w.kaUp = false
	if got := kinds(w.commit(t, hatest.Pair().Effective(t))); !slices.Equal(got, []string{opStartKeepalived}) {
		t.Fatalf("%v", got)
	}
}

func TestCheckRefusal(t *testing.T) {
	w := newWorld(t, t.TempDir())
	w.refuse = "line 3: unknown keyword 'garp_interval'"
	d, _ := w.s.Desired(hatest.Pair().Effective(t))
	a, _ := w.s.Actual(context.Background())
	err := w.s.Check(context.Background(), w.s.Plan(d, a))
	if err == nil || !strings.Contains(err.Error(), "garp_interval") {
		t.Fatalf("refusal: %v", err)
	}
}

// keepalived's config test resolves the track file's path, and refuses the file when its directory
// isn't there ("realpath() error 2 ... track file fw_track not found"). The check is run where nothing
// has made the run directory yet: the new image's preflight (Desired, Plan and Check, nothing else),
// which failed every update of a pair on the OS gate (test 47, A-2190). The fake does what keepalived
// does with the path; the control is the same fake refusing a track file in a directory that is not
// there, so the fake can fail.
func TestCheckRunsWhereNothingMadeTheRunDirectory(t *testing.T) {
	dir := t.TempDir()
	trackDir := func(conf string) string {
		b, _ := os.ReadFile(conf)
		in := false
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "track_file ") {
				in = true
			} else if f := strings.Fields(l); in && len(f) == 2 && f[0] == "file" {
				return filepath.Dir(f[1])
			}
		}
		return ""
	}
	keepalived := func(_ context.Context, _ string, args ...string) (string, error) {
		i := slices.Index(args, "-f")
		if i < 0 || !slices.Contains(args, "--config-test") {
			return "", nil
		}
		d := trackDir(args[i+1])
		if d == "" {
			return "no track_file in the config", errors.New("exit status 1")
		}
		if st, err := os.Stat(d); err != nil || !st.IsDir() {
			return fmt.Sprintf("(%s: Line 13) realpath() error 2 (No such file or directory) for fw_track", args[i+1]), errors.New("exit status 1")
		}
		return "", nil
	}
	s := New(Options{Dir: filepath.Join(dir, "files"), RunDir: filepath.Join(dir, "files", "run"), Exec: keepalived,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	d, err := s.Desired(hatest.Pair().Effective(t))
	if err != nil {
		t.Fatal(err)
	}
	ops := s.Plan(d, nil)
	if err := s.Check(context.Background(), ops); err != nil {
		t.Fatalf("the check with no run directory made yet: %v", err)
	}
	// Control: the fake refuses a track file whose directory is not there.
	conf := filepath.Join(dir, "control.conf")
	os.WriteFile(conf, []byte("track_file fw_track {\n    file "+filepath.Join(dir, "nowhere", "track")+"\n}\n"), 0o600)
	if out, err := keepalived(context.Background(), "keepalived", "-f", conf, "--config-test"); err == nil || !strings.Contains(out, "realpath") {
		t.Fatalf("control: the fake took a track file in a missing directory: %q %v", out, err)
	}
}

// A config test that fails with nothing printed still says why: a keepalived that isn't on the box,
// or one that exits with no words.
func TestCheckFailureWithNothingPrintedSaysWhy(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{&fs.PathError{Op: "fork/exec", Path: "/usr/sbin/keepalived", Err: fs.ErrNotExist}, "keepalived can't run, so HA can't be turned on: fork/exec /usr/sbin/keepalived"},
		{errors.New("exit status 2"), "keepalived refuses the generated config: exit status 2"},
	} {
		w := newWorld(t, t.TempDir())
		w.checkErr = c.err
		d, _ := w.s.Desired(hatest.Pair().Effective(t))
		a, _ := w.s.Actual(context.Background())
		err := w.s.Check(context.Background(), w.s.Plan(d, a))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: got %v, want %q", c.err, err, c.want)
		}
	}
}

func line(id, state string) string {
	return fmt.Sprintf(`INSTANCE "%s" %s 100`+"\n", keepalived.InstanceName(id), strings.ToUpper(state))
}

// The takeover and give-up orders, as the box carries them out.
func TestTakeoverAndGiveUp(t *testing.T) {
	w := newWorld(t, t.TempDir())
	w.commit(t, hatest.Pair().Set("/system/ha", hatest.M{"active-only": []any{"/ipv6/nd:lan0"}}).
		With(hatest.Row{Path: "/ipv6/nd", Fields: hatest.M{"interface": "lan0", "ra-src-address": []any{"fe80::1"}}}).Effective(t))
	w.r.take()
	ctx := context.Background()
	for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
		w.s.HandleLine(ctx, line(id, "master"))
	}
	want := []string{"conntrackd -s cache", "conntrackd -c", "conntrackd -f", "conntrackd -R", "conntrackd -B", "gate open=true", "routes active=true", "ospf stub=false", "active-only start=true [/ipv6/nd:lan0]"}
	if got := w.r.take(); !slices.Equal(got, want) {
		t.Fatalf("takeover:\n%v\nwant\n%v", got, want)
	}
	st, _ := w.s.Status(ctx, statusRow(t))
	if st["role"] != "active" || !strings.Contains(st["takeover-last-commit"].(string), "committed 10 of 10") {
		t.Fatalf("status %v", st)
	}
	w.r.take()
	w.s.HandleLine(ctx, line(hatest.LAN4, "backup"))
	want = []string{"active-only start=false [/ipv6/nd:lan0]", "routes active=false", "ospf stub=true", "gate open=false", "conntrackd -t"}
	if got := w.r.take(); !slices.Equal(got, want) {
		t.Fatalf("give-up:\n%v\nwant\n%v", got, want)
	}
}

func statusRow(t *testing.T) schema.EffRow {
	e := hatest.Pair().Effective(t)
	return e.Rows("/system/ha/status")[0]
}

// A planned failover runs graceful shutdown and the give-up steps before the track file fails, and
// maintenance survives a restart of the core.
func TestFailoverAndMaintenance(t *testing.T) {
	dir := t.TempDir()
	w := newWorld(t, dir)
	// An active-only BGP peer, whose session the give-up closes: graceful shutdown is told of it.
	w.commit(t, hatest.Pair().Set("/system/ha", hatest.M{"active-only": []any{"/routing/bgp/peer:isp6"}}).With(
		hatest.Row{Path: "/routing/bgp/instance", ID: "01J0000000000000000000BGPN", Fields: hatest.M{"name": "edge", "as": 64512}},
		hatest.Row{Path: "/routing/bgp/peer", Fields: hatest.M{"name": "isp6", "instance": "01J0000000000000000000BGPN",
			"remote-address": "2001:db8:2::6", "remote-as": 64496, "in-filter": "in"}}).Effective(t))
	ctx := context.Background()
	for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
		w.s.HandleLine(ctx, line(id, "master"))
	}
	w.r.take()
	if _, err := w.s.Action(ctx, "/system/ha", "failover", nil, "", nil); err == nil {
		t.Fatal("failover to an unreachable peer wasn't refused")
	}
	// The last poll saw the peer in fault; it's standby now, and the action reads it then, not a
	// second later (the lab's failback right after clear-failover).
	w.peer = role.Peer{Reachable: true, Role: "fault", Priority: 100}
	w.s.Poll(ctx)
	w.peer = role.Peer{Reachable: true, Role: "standby", Priority: 100}
	w.r.take()
	if _, err := w.s.Action(ctx, "/system/ha", "failover", nil, "", nil); err != nil {
		t.Fatal(err)
	}
	if got := w.r.take(); len(got) < 2 || got[0] != "graceful-shutdown [/routing/bgp/peer:isp6]" || got[1] != "active-only start=false [/routing/bgp/peer:isp6]" {
		t.Fatalf("failover ran %v", got)
	}
	if data, _ := os.ReadFile(w.s.TrackFile()); string(data) != "2\n" {
		t.Fatalf("track file after failover %q", data)
	}
	if _, err := w.s.Action(ctx, "/system/ha", "clear-failover", nil, "", nil); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(w.s.TrackFile()); string(data) != "0\n" {
		t.Fatalf("track file after clear %q", data)
	}
	if _, err := w.s.Action(ctx, "/system/ha", "maintenance", nil, "", map[string]any{"by": "alice"}); err != nil {
		t.Fatal(err)
	}
	// A new core reads the hold back, and writes it before keepalived starts. /run is gone, as after a
	// reboot, so only the state dataset can carry it.
	os.RemoveAll(filepath.Join(dir, "run"))
	w2 := newWorld(t, dir)
	w2.commit(t, hatest.Pair().Effective(t))
	if data, _ := os.ReadFile(w2.s.TrackFile()); string(data) != "1\n" {
		t.Fatalf("maintenance didn't survive: %q", data)
	}
	if _, err := w2.s.Action(ctx, "/system/ha", "clear-maintenance", nil, "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "state", "maintenance.json")); err == nil {
		t.Fatal("the hold's file stayed")
	}
}

// drainActor is fakeActor with something that happens while graceful shutdown waits.
type drainActor struct {
	fakeActor
	during func()
}

func (a drainActor) GracefulShutdown(ctx context.Context, ao []string) error {
	a.fakeActor.GracefulShutdown(ctx, ao)
	a.during()
	return nil
}

// A-2650: while a planned failover or maintenance waits in graceful shutdown, the core's poll, which
// writes the track file every second, keeps it at its value from before the hold, so keepalived keeps
// the VIPs here and the sessions being drained stay up; it fails once the give-up steps are done. The
// lab found the VIP gone a second into the wait. Status says the hold is coming, not that it's in the
// file, and a poll after the steps, before keepalived says backup, doesn't start the active-only
// entries again. A box that isn't active has no graceful shutdown and holds at once: the control.
func TestPlannedGiveUpHoldsTrackThroughGracefulShutdown(t *testing.T) {
	w := newWorld(t, t.TempDir())
	w.commit(t, hatest.Pair().Set("/system/ha", hatest.M{"active-only": []any{"/routing/bgp/peer:isp6"}}).With(
		hatest.Row{Path: "/routing/bgp/instance", ID: "01J0000000000000000000BGPN", Fields: hatest.M{"name": "edge", "as": 64512}},
		hatest.Row{Path: "/routing/bgp/peer", Fields: hatest.M{"name": "isp6", "instance": "01J0000000000000000000BGPN",
			"remote-address": "2001:db8:2::6", "remote-as": 64496, "in-filter": "in"}}).Effective(t))
	ctx := context.Background()
	w.peer = role.Peer{Reachable: true, Role: "standby", Priority: 100}
	track := func() string { data, _ := os.ReadFile(w.s.TrackFile()); return strings.TrimSpace(string(data)) }
	var during []string
	w.s.o.Actor = drainActor{fakeActor{w.r}, func() {
		w.s.Poll(ctx)
		st, _ := w.s.Status(ctx, statusRow(t))
		during = append(during, track(), fmt.Sprint(st["failover-held"]))
		// The poll leaves the active-only entries to the steps: still running while the wait lasts.
		w.r.mu.Lock()
		for _, l := range w.r.log {
			if strings.HasPrefix(l, "active-only") {
				during = append(during, "the poll ran "+l)
			}
		}
		w.r.mu.Unlock()
	}}
	for _, c := range []struct{ action, clear, held string }{{"failover", "clear-failover", "2"}, {"maintenance", "clear-maintenance", "1"}} {
		for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
			w.s.HandleLine(ctx, line(id, "master"))
		}
		w.s.Poll(ctx)
		w.r.take()
		during = nil
		if _, err := w.s.Action(ctx, "/system/ha", c.action, nil, "", nil); err != nil {
			t.Fatal(err)
		}
		if len(during) != 2 || during[0] != "0" || !strings.Contains(during[1], "will hold") {
			t.Errorf("%s: during graceful shutdown the track file was %v, want 0 and status saying the hold is coming", c.action, during)
		}
		// The poll during the wait reads conntrackd's counters; what it doesn't do is start or stop anything.
		got := slices.DeleteFunc(w.r.take(), func(l string) bool { return strings.HasPrefix(l, "conntrackd -s ") })
		if len(got) < 2 || got[0] != "graceful-shutdown [/routing/bgp/peer:isp6]" || got[1] != "active-only start=false [/routing/bgp/peer:isp6]" {
			t.Errorf("%s ran %v", c.action, got)
		}
		if got := track(); got != c.held {
			t.Errorf("%s: the track file after the steps is %q, want %s", c.action, got, c.held)
		}
		st, _ := w.s.Status(ctx, statusRow(t))
		if v := fmt.Sprint(st["failover-held"]); strings.Contains(v, "will hold") {
			t.Errorf("%s: status after the steps: %s", c.action, v)
		}
		// Keepalived hasn't said backup yet, so the box is still active: a poll now leaves the
		// active-only entries the give-up stopped stopped.
		w.s.Poll(ctx)
		if got := w.r.take(); slices.ContainsFunc(got, func(l string) bool { return strings.HasPrefix(l, "active-only start=true") }) {
			t.Errorf("%s: a poll before keepalived's backup started the active-only entries again: %v", c.action, got)
		}
		// The control: the box isn't active any more, so a second hold has no graceful shutdown and
		// the poll during it isn't asked; the file holds at once.
		for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
			w.s.HandleLine(ctx, line(id, "fault"))
		}
		during = nil
		other := map[string]string{"failover": "maintenance", "maintenance": "failover"}[c.action]
		if _, err := w.s.Action(ctx, "/system/ha", other, nil, "", map[string]any{"force": true}); err != nil {
			t.Fatal(err)
		}
		if during != nil || track() != "3" {
			t.Errorf("control, %s on a box in fault: ran graceful shutdown %v, track file %q, want 3", other, during, track())
		}
		for _, a := range []string{"clear-failover", "clear-maintenance"} {
			if _, err := w.s.Action(ctx, "/system/ha", a, nil, "", nil); err != nil {
				t.Fatal(err)
			}
		}
		if track() != "0" {
			t.Fatalf("after clearing: %q", track())
		}
	}
}

// With preempt on and the box not ready, keepalived's file holds nopreempt while the model doesn't,
// and readiness reloads it.
func TestPreemptHeld(t *testing.T) {
	w := newWorld(t, t.TempDir())
	rows := hatest.Pair().Set(hatest.LAN4, hatest.M{"preempt": true})
	w.commit(t, rows.Effective(t))
	w.s.Poll(context.Background())
	conf, _ := os.ReadFile(w.s.keepalivedConf())
	model, _ := os.ReadFile(w.s.keepalivedModel())
	if strings.Contains(string(conf), "preempt_delay") || !strings.Contains(string(model), "preempt_delay 300") {
		t.Fatalf("held:\n%s", conf)
	}
	if got := w.r.take(); !slices.Contains(got, "keepalived HUP") {
		t.Fatalf("no reload: %v", got)
	}
	// Ready: conntrackd up 10 s and its cache readable.
	w.advance(time.Minute)
	w.s.Poll(context.Background())
	conf, _ = os.ReadFile(w.s.keepalivedConf())
	if !strings.Contains(string(conf), "preempt_delay 300") {
		t.Fatalf("not released:\n%s", conf)
	}
	// The held file isn't drift: the model is what's compared.
	d, _ := w.s.Desired(rows.Effective(t))
	if drift := w.s.Verify(context.Background(), d); len(drift) != 0 {
		t.Fatal(drift)
	}
}

func TestSyncActions(t *testing.T) {
	w := newWorld(t, t.TempDir())
	w.commit(t, hatest.Pair().Effective(t))
	w.r.take()
	ctx := context.Background()
	if _, err := w.s.Action(ctx, "/system/ha/sync", "flush-caches", nil, "", nil); err == nil {
		t.Fatal("flush without confirm")
	}
	for _, a := range []string{"resync-state", "commit-state"} {
		if _, err := w.s.Action(ctx, "/system/ha/sync", a, nil, "", nil); err != nil {
			t.Fatal(a, err)
		}
	}
	if got := w.r.take(); !slices.Equal(got, []string{"conntrackd -n", "conntrackd -c"}) {
		t.Fatal(got)
	}
	if _, err := w.s.Action(ctx, "/system/ha", "pair", nil, "", nil); err == nil || !strings.Contains(err.Error(), "replicator") {
		t.Fatalf("pair: %v", err)
	}
}

// inGroup reports whether keepalived's file, as written, has an instance in the sync group, and
// whether it has the instance at all.
func inGroup(t *testing.T, w *world, id string) (member, present bool) {
	t.Helper()
	data, err := os.ReadFile(w.s.keepalivedConf())
	if err != nil {
		t.Fatal(err)
	}
	name := keepalived.InstanceName(id)
	text := string(data)
	start := strings.Index(text, "vrrp_sync_group ")
	group := text[start : start+strings.Index(text[start:], "\n}")]
	return strings.Contains(group, "        "+name+"\n"), strings.Contains(text, "vrrp_instance "+name+" {")
}

// HA review S-5 (A-811): an instance added to a running keepalived on the active box starts outside
// the sync group, so the group isn't taken through backup (keepalived does that to a group a reload
// adds a member to: the lab), and the box stays active, stopping nothing, while it reports backup
// and then master. Then it joins the group, a reload, with no steps. The controls: a start puts
// every instance in the group; an added instance that never reaches master joins when the time is
// up and the box gives up, as keepalived's group will; and the same instance on a standby joins
// once it's backup. An instance removed from a mixed box whose others are master runs the
// takeover at the next poll, as an event would.
func TestInstanceAddedOnTheActive(t *testing.T) {
	const extra = "01J0000000000000000000VR04"
	ao := hatest.Pair().Set("/system/ha", hatest.M{"active-only": []any{"/ipv6/nd:lan0"}}).
		With(hatest.Row{Path: "/ipv6/nd", Fields: hatest.M{"interface": "lan0", "ra-src-address": []any{"fe80::1"}}})
	more := ao.With(hatest.Row{Path: "/system/ha/vrrp", ID: extra, Fields: hatest.M{"name": "lan4b", "interface": "lan0", "virtual-router-id": 3, "virtual-address": []any{"192.0.2.254/24"}}})
	ctx := context.Background()
	boxAs := func(t *testing.T, state string) *world {
		w := newWorld(t, t.TempDir())
		w.commit(t, ao.Effective(t))
		for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
			w.s.HandleLine(ctx, line(id, state))
		}
		w.s.Poll(ctx)
		w.r.take()
		return w
	}
	stops := func(got []string) bool {
		return slices.ContainsFunc(got, func(l string) bool {
			return strings.Contains(l, "start=false") || strings.Contains(l, "open=false") || strings.Contains(l, "routes active=false")
		})
	}
	poll := func(w *world, d time.Duration) []string {
		w.advance(d)
		w.s.Poll(ctx)
		return w.r.take()
	}

	// The control for the file: a start has every instance in the group.
	w := newWorld(t, t.TempDir())
	w.commit(t, more.Effective(t))
	if m, p := inGroup(t, w, extra); !m || !p {
		t.Fatalf("a start: in the group %v, in the file %v", m, p)
	}

	w = boxAs(t, "master")
	if w.s.machine.Role() != "active" {
		t.Fatalf("setup: %s", w.s.machine.Role())
	}
	w.commit(t, more.Effective(t))
	if m, p := inGroup(t, w, extra); m || !p {
		t.Fatalf("added on the active: in the group %v, in the file %v", m, p)
	}
	if m, _ := inGroup(t, w, hatest.LAN4); !m {
		t.Fatal("an existing instance left the group")
	}
	if got := poll(w, time.Second); stops(got) || w.s.machine.Role() != "active" || !w.s.machine.GateOpen() {
		t.Fatalf("an instance added on the active: %s, gate %v, ran %v", w.s.machine.Role(), w.s.machine.GateOpen(), got)
	}
	w.s.HandleLine(ctx, line(extra, "backup"))
	if got := poll(w, 100*time.Millisecond); stops(got) || w.s.machine.Role() != "active" {
		t.Fatalf("the new instance backup, outside the group: %s, ran %v", w.s.machine.Role(), got)
	}
	w.s.HandleLine(ctx, line(extra, "master"))
	got := poll(w, time.Second)
	if stops(got) || slices.Contains(got, "conntrackd -c") || slices.Contains(got, "routes active=true") || !slices.Contains(got, "keepalived HUP") {
		t.Fatalf("the new instance master, joining: ran %v", got)
	}
	if m, _ := inGroup(t, w, extra); !m || w.s.machine.Role() != "active" {
		t.Fatalf("after joining: in the group %v, role %s", m, w.s.machine.Role())
	}
	if got := poll(w, time.Second); slices.Contains(got, "keepalived HUP") || stops(got) {
		t.Fatalf("after joining, a poll ran %v", got)
	}

	// The control: it stays backup, joins when the time's up, and the box gives up.
	w = boxAs(t, "master")
	w.commit(t, more.Effective(t))
	w.s.HandleLine(ctx, line(extra, "backup"))
	if got := poll(w, 5*time.Second); stops(got) {
		t.Fatalf("before the time is up: %v", got)
	}
	got = poll(w, 5*time.Second)
	if !stops(got) || !slices.Contains(got, "keepalived HUP") || w.s.machine.Role() != "mixed" {
		t.Fatalf("the time up with the new instance backup: %s, ran %v", w.s.machine.Role(), got)
	}
	if m, _ := inGroup(t, w, extra); !m {
		t.Fatal("not in the group after the time was up")
	}

	// On a standby: outside the group until it's backup, standby throughout.
	w = boxAs(t, "backup")
	w.commit(t, more.Effective(t))
	if m, _ := inGroup(t, w, extra); m {
		t.Fatal("added on the standby: in the group at once")
	}
	w.s.HandleLine(ctx, line(extra, "backup"))
	got = poll(w, time.Second)
	if m, _ := inGroup(t, w, extra); !m || w.s.machine.Role() != "standby" || !slices.Contains(got, "keepalived HUP") || slices.Contains(got, "conntrackd -c") {
		t.Fatalf("the standby's new instance backup: in the group %v, %s, ran %v", m, w.s.machine.Role(), got)
	}

	// Removed from a mixed box: the takeover runs at the next poll.
	w = newWorld(t, t.TempDir())
	w.commit(t, more.Effective(t))
	for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
		w.s.HandleLine(ctx, line(id, "master"))
	}
	w.s.HandleLine(ctx, line(extra, "backup"))
	w.s.Poll(ctx)
	if w.s.machine.Role() != "mixed" {
		t.Fatalf("setup: %s", w.s.machine.Role())
	}
	w.r.take()
	w.commit(t, ao.Effective(t))
	got = poll(w, time.Second)
	if !slices.Contains(got, "conntrackd -c") || !slices.Contains(got, "routes active=true") || !slices.Contains(got, "gate open=true") || !w.s.machine.GateOpen() {
		t.Fatalf("the backup instance removed: %s, gate %v, ran %v", w.s.machine.Role(), w.s.machine.GateOpen(), got)
	}
}

// The track file is the one file that decides failover weight, and a poll that changes
// nothing leaves it alone (same inode, no rename every second). The controls: a changed value is
// written, and a file that was removed is written again.
func TestPollLeavesUnchangedTrackFile(t *testing.T) {
	w := newWorld(t, t.TempDir())
	w.commit(t, hatest.Pair().Effective(t))
	ctx := context.Background()
	w.s.Poll(ctx)
	before, err := os.Stat(w.s.TrackFile())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		w.s.Poll(ctx)
	}
	after, err := os.Stat(w.s.TrackFile())
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("polls that changed nothing replaced the track file")
	}
	if _, err := w.s.Action(ctx, "/system/ha", "maintenance", nil, "", map[string]any{"by": "alice", "force": true}); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(w.s.TrackFile()); string(data) != "1\n" {
		t.Fatalf("control: a changed value wasn't written: %q", data)
	}
	os.Remove(w.s.TrackFile())
	w.s.Poll(ctx)
	if data, _ := os.ReadFile(w.s.TrackFile()); string(data) != "1\n" {
		t.Fatalf("control: a removed file wasn't written again: %q", data)
	}
}

// The conntrackd file follows the configuration, not the kernel as it is this second.
// HashLimit is twice max-entries when that is set (70000 gives 140000, whatever the default is), and
// twice the firewall's own rule for an unset one (RAM / 16 KiB, read here independently); so a hand
// edit of nf_conntrack_max changes nothing in the file and Plan has no restart to make. The control:
// a different max-entries does change the file.
func TestConntrackdFileFollowsConfig(t *testing.T) {
	w := newWorld(t, t.TempDir())
	pair := hatest.Pair()
	text := func(e *schema.Effective) string {
		d, err := w.s.Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		return d.(State).Model.Conntrackd
	}
	a := text(pair.Set("/firewall/conntrack", hatest.M{"max-entries": 70000}).Effective(t))
	if !strings.Contains(a, "HashLimit 140000") {
		t.Fatalf("max-entries 70000 gave %q", a)
	}
	if b := text(pair.Set("/firewall/conntrack", hatest.M{"max-entries": 80000}).Effective(t)); b == a || !strings.Contains(b, "HashLimit 160000") {
		t.Fatalf("control: max-entries 80000 gave %q", b)
	}
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		t.Skip("no /proc/meminfo")
	}
	var kib int64
	for _, l := range strings.Split(string(data), "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "MemTotal:" {
			fmt.Sscan(f[1], &kib)
		}
	}
	if got, want := defaultConntrackMax(), kib*1024/(16<<10); got != want || got == 0 {
		t.Fatalf("the unset default is %d, want RAM / 16 KiB = %d", got, want)
	}
}

// A-2210: the config sync's first copy gives the secondary the primary's row ids, so every instance
// is renamed, and keepalived carries each across the reload with its state and writes nothing to the
// FIFO. The lab: a secondary that took over just before that copy wrote master under the old names,
// the runtime read them after the commit had renamed the instances, dropped them, and the box stayed
// standby with every instance master. Here the old names' masters are read after the rename and the
// takeover runs; a renamed instance stays in the sync group, while one added beside the rename runs
// outside it until it joins. The control: the box's own config, unchanged, with the same events.
func TestRenamedInstancesKeepTheirState(t *testing.T) {
	ctx := context.Background()
	ids := map[string]string{hatest.LAN4: "01J0000000000000000000VRA1", hatest.LAN6: "01J0000000000000000000VRA2", hatest.WAN4: "01J0000000000000000000VRA3"}
	const extra = "01J0000000000000000000VRA4"
	renamed := hatest.Pair()
	for i, r := range renamed {
		if id, ok := ids[r.ID]; ok {
			renamed[i].ID = id
		}
	}
	renamed = renamed.With(hatest.Row{Path: "/system/ha/vrrp", ID: extra, Fields: hatest.M{"name": "lan4b", "interface": "lan0", "virtual-router-id": 3, "virtual-address": []any{"192.0.2.254/24"}}})
	for _, rename := range []bool{false, true} {
		w := newWorld(t, t.TempDir())
		w.commit(t, hatest.Pair().Effective(t))
		for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
			w.s.HandleLine(ctx, line(id, "backup"))
		}
		w.s.Poll(ctx)
		if w.s.machine.Role() != "standby" {
			t.Fatalf("setup: %s", w.s.machine.Role())
		}
		if rename {
			if got := kinds(w.commit(t, renamed.Effective(t))); !slices.Equal(got, []string{opReloadKeepalived}) {
				t.Fatalf("the rename: %v", got)
			}
			for old, id := range ids {
				if m, p := inGroup(t, w, id); !m || !p {
					t.Errorf("renamed %s: in the group %v, in the file %v", old, m, p)
				}
			}
			if m, p := inGroup(t, w, extra); m || !p {
				t.Errorf("added beside the rename: in the group %v, in the file %v", m, p)
			}
			if st := w.s.machine.Instances(); st[ids[hatest.LAN4]].State != "backup" {
				t.Errorf("the renamed instances' states: %v", st)
			}
		}
		w.r.take()
		// keepalived's masters under the old names, written before the reload.
		for _, id := range []string{hatest.LAN4, hatest.LAN6, hatest.WAN4} {
			w.s.HandleLine(ctx, line(id, "master"))
		}
		got := w.r.take()
		if !slices.Contains(got, "gate open=true") || !slices.Contains(got, "conntrackd -c") || !slices.Contains(got, "routes active=true") {
			t.Fatalf("rename %v: the old names' masters ran %v, role %s", rename, got, w.s.machine.Role())
		}
		if w.s.machine.Role() != "active" {
			t.Fatalf("rename %v: role %s", rename, w.s.machine.Role())
		}
	}
}

// The key is keepalived's match across a reload (A-2210): interface, VRID and family. The pair's lan4
// and lan6 share lan0 and VRID 1 and differ by family; a row whose id changed has the key it had; a
// changed VRID is another key.
func TestInstanceKeyIsKeepalivedsMatch(t *testing.T) {
	keys := MachineConfig(hatest.Pair().Effective(t)).Keys
	if keys[hatest.LAN4] == "" || keys[hatest.LAN4] == keys[hatest.LAN6] || keys[hatest.LAN4] == keys[hatest.WAN4] || len(keys) != 3 {
		t.Fatalf("keys %v", keys)
	}
	renamed := hatest.Pair()
	for i, r := range renamed {
		if r.ID == hatest.LAN6 {
			renamed[i].ID = "01J0000000000000000000VRA2"
		}
	}
	if k := MachineConfig(renamed.Effective(t)).Keys; k["01J0000000000000000000VRA2"] != keys[hatest.LAN6] {
		t.Fatalf("renamed lan6: %v, was %v", k, keys)
	}
	if k := MachineConfig(hatest.Pair().Set(hatest.LAN6, hatest.M{"virtual-router-id": 7}).Effective(t)).Keys; k[hatest.LAN6] == keys[hatest.LAN6] {
		t.Fatalf("a changed VRID kept the key %s", k[hatest.LAN6])
	}
}

// A-3442: a hold names the user the action's environment carries, not "operator". The control
// is a call with no environment, which keeps the old word.
func TestAHoldNamesTheUserWhoAsked(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct{ user, want string }{{"alice", "alice"}, {"", "operator"}} {
		w := newWorld(t, t.TempDir())
		e := hatest.Pair().Effective(t)
		w.commit(t, e)
		call := ctx
		if c.user != "" {
			call = recon.WithActionEnv(ctx, &recon.ActionEnv{User: c.user})
		}
		if _, err := w.s.Action(call, "/system/ha", "maintenance", nil, "", map[string]any{"force": true}); err != nil {
			t.Fatal(err)
		}
		d, err := w.s.Desired(e)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, a := range w.s.Alerts(ctx, d) {
			if a.Kind == "ha-maintenance" {
				found = true
				if !strings.HasSuffix(a.Detail, "by "+c.want) {
					t.Errorf("user %q: the alarm reads %q", c.user, a.Detail)
				}
			}
		}
		if !found {
			t.Errorf("user %q: no maintenance alarm", c.user)
		}
	}
}

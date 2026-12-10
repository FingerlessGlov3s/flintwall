package sshd

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/system"
)

// sshdProc is sshd as the core sees it: a pid file, whether that pid lives, what it was sent, and
// how a start goes.
type sshdProc struct {
	mu       sync.Mutex
	dir      string
	live     map[int]bool
	next     int
	signals  []string
	starts   int
	startErr error
}

func (f *sshdProc) pidFile() string { return filepath.Join(f.dir, "sshd.pid") }

func (f *sshdProc) alive(pid int) bool { f.mu.Lock(); defer f.mu.Unlock(); return f.live[pid] }

func (f *sshdProc) run() {
	f.next++
	f.live[f.next] = true
	os.WriteFile(f.pidFile(), []byte(strconv.Itoa(f.next)+"\n"), 0o644)
}

func (f *sshdProc) start(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts++
	if f.startErr != nil {
		return f.startErr
	}
	f.run()
	return nil
}

func (f *sshdProc) signal(pid int, sig string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signals = append(f.signals, sig)
	if sig == "TERM" {
		delete(f.live, pid)
	}
	return nil
}

// die is sshd exiting by itself.
func (f *sshdProc) die() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.live = map[int]bool{}
}

func sshdRig(t *testing.T) (*Subsystem, *sshdProc) {
	t.Helper()
	dir := t.TempDir()
	f := &sshdProc{dir: dir, live: map[int]bool{}, next: 500}
	s := New(Options{ConfigFile: filepath.Join(dir, "etc", "sshd_config"), Dir: filepath.Join(dir, "ssh"), SSHD: "sshd", Keygen: "ssh-keygen",
		Helper: "flint-auth", PIDFile: f.pidFile(),
		Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "ssh-keygen" && args[0] == "-q" {
				path := args[len(args)-1]
				os.WriteFile(path, []byte("private"), 0o600)
				os.WriteFile(path+".pub", []byte(system.SampleKey+"\n"), 0o644)
			}
			return nil, nil
		},
		Signal: f.signal, Start: f.start, Alive: f.alive,
		// Every look finds a socket bound afresh: these tests are about running, and reload_test.go's
		// listener is about what a HUP leaves.
		Sockets: func(map[int]bool) []Socket { f.next++; return []Socket{{Addr: "::", Port: 22, Inode: uint64(f.next)}} },
		HasAddr: func(netip.Addr) bool { return true },
	})
	return s, f
}

// sshdPass is one pass: desired, actual, plan, check, apply. It returns the op kinds.
func sshdPass(t *testing.T, s *Subsystem, fields map[string]any) (string, error) {
	t.Helper()
	d, err := s.Desired(effective(t, fields))
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Actual(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ops := s.Plan(d, a)
	var k []string
	for _, o := range ops {
		k = append(k, o.Kind)
	}
	if err := s.Check(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
	return strings.Join(k, ","), s.Apply(context.Background(), ops)
}

func runningDrift(ds []recon.Drift) string {
	for _, d := range ds {
		if d.Object == "sshd" && d.Field == "running" {
			return d.Got
		}
	}
	return ""
}

func verifySSHD(t *testing.T, s *Subsystem, fields map[string]any) []recon.Drift {
	t.Helper()
	d, _ := s.Desired(effective(t, fields))
	return s.Verify(context.Background(), d)
}

func alerts(t *testing.T, s *Subsystem, fields map[string]any) []recon.Alert {
	t.Helper()
	d, _ := s.Desired(effective(t, fields))
	return s.Alerts(context.Background(), d)
}

func alertText(as []recon.Alert, kind string) (string, bool) {
	for _, a := range as {
		if a.Kind == kind {
			return a.Detail, true
		}
	}
	return "", false
}

// Enabled=no stops sshd and enabled=yes starts it again, though the config's text is the
// same both ways; a sshd that died is started again, and Verify says when it isn't running.
func TestEnabledOffAndOnAgain(t *testing.T) {
	s, f := sshdRig(t)
	f.run() // the OS's service started it at boot
	on, off := map[string]any{"disabled": false}, map[string]any{"disabled": true}
	if _, err := sshdPass(t, s, on); err != nil {
		t.Fatal(err)
	}
	if k, _ := sshdPass(t, s, on); k != "" {
		t.Fatalf("nothing changed: %s", k)
	}
	if k, err := sshdPass(t, s, off); k != "stop" || err != nil || s.pid() != 0 {
		t.Fatalf("enabled=no: %q %v, pid %d, signals %v", k, err, s.pid(), f.signals)
	}
	if d := runningDrift(verifySSHD(t, s, off)); d != "" {
		t.Errorf("stopped as asked, and drift: %s", d)
	}
	if k, _ := sshdPass(t, s, off); k != "" {
		t.Fatalf("stopped, and again: %s", k)
	}
	if k, err := sshdPass(t, s, on); k != "start" || err != nil || s.pid() == 0 {
		t.Fatalf("enabled=yes again: %q %v, pid %d", k, err, s.pid())
	}
	if d := runningDrift(verifySSHD(t, s, on)); d != "" {
		t.Errorf("running as asked, and drift: %s", d)
	}
	if k, _ := sshdPass(t, s, on); k != "" {
		t.Fatalf("running, and again: %s", k)
	}
	// It dies: Verify says so, and the next pass starts it.
	f.die()
	if d := runningDrift(verifySSHD(t, s, on)); d != "no" {
		t.Errorf("a dead sshd's drift: %q", d)
	}
	if k, err := sshdPass(t, s, on); k != "start" || err != nil || s.pid() == 0 {
		t.Fatalf("a dead sshd: %q %v", k, err)
	}
}

// A start that fails isn't an apply error, which would revert an unrelated commit or stop
// the rest of a reconcile. It's the sshd-not-running alarm, with sshd's words, and it's tried again;
// once it starts, the alarm goes (the control).
func TestFailedStartIsAnAlarm(t *testing.T) {
	s, f := sshdRig(t)
	on := map[string]any{"disabled": false}
	f.startErr = errors.New("sshd: Cannot bind any address.")
	if k, err := sshdPass(t, s, on); k != "update" || err != nil {
		t.Fatalf("first pass: %q %v", k, err)
	}
	if f.starts != 1 {
		t.Fatalf("starts: %d", f.starts)
	}
	if why, ok := alertText(alerts(t, s, on), "sshd-not-running"); !ok || !strings.Contains(why, "Cannot bind any address") {
		t.Errorf("the alarm: %q %v", why, ok)
	}
	if k, err := sshdPass(t, s, on); k != "start" || err != nil || f.starts != 2 {
		t.Fatalf("the retry: %q %v, starts %d", k, err, f.starts)
	}
	f.startErr = nil
	if _, err := sshdPass(t, s, on); err != nil || s.pid() == 0 {
		t.Fatalf("a start that works: %v", err)
	}
	if _, ok := alertText(alerts(t, s, on), "sshd-not-running"); ok {
		t.Error("the alarm stays with sshd running")
	}
	// enabled=no and not running: no alarm, nothing to do.
	f.die()
	off := map[string]any{"disabled": true}
	if _, ok := alertText(alerts(t, s, off), "sshd-not-running"); ok {
		t.Error("an alarm with enabled=no")
	}
}

// NoStart, for a test that runs its own sshd or none: nothing is started and nothing is said about
// one not running, while enabled=no still stops one that runs.
func TestNoStartLeavesStartingAlone(t *testing.T) {
	s, f := sshdRig(t)
	s.o.NoStart = true
	on := map[string]any{"disabled": false}
	sshdPass(t, s, on)
	if k, _ := sshdPass(t, s, on); k != "" || f.starts != 0 {
		t.Fatalf("NoStart: %q, %d starts", k, f.starts)
	}
	if _, ok := alertText(alerts(t, s, on), "sshd-not-running"); ok {
		t.Error("an alarm with NoStart")
	}
	if d := runningDrift(verifySSHD(t, s, on)); d != "" {
		t.Errorf("drift with NoStart: %s", d)
	}
	f.run()
	if k, _ := sshdPass(t, s, map[string]any{"disabled": true}); k != "stop" || s.pid() != 0 {
		t.Fatalf("enabled=no with NoStart: %q", k)
	}
}

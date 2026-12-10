//go:build linux

package dhcp

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestMain lets the test binary stand in for dhcpcd: copied to a file called dhcpcd, it does what
// dhcpcd does with its own files, which is to write <interface>-<family>.pid and .sock in its run
// directory and to remove them on a clean exit and not when it is killed.
func TestMain(m *testing.M) {
	own := os.Getenv("FAKE_DHCPCD_OWN")
	if own == "" {
		os.Exit(m.Run())
	}
	fam := strings.TrimPrefix(os.Args[1], "-")
	iface := os.Args[len(os.Args)-1]
	base := filepath.Join(own, iface+"-"+fam)
	os.WriteFile(base+".pid", []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o644)
	os.WriteFile(base+".sock", nil, 0o600)
	if os.Getenv("FAKE_DHCPCD_STUBBORN") != "" {
		signal.Ignore(syscall.SIGTERM)
		// Not select {}: in a build without cgo the runtime sees no goroutine that could ever wake and ends
		// the process, so the stand-in would not be there to ignore anything.
		for {
			time.Sleep(time.Hour)
		}
	}
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM)
	<-c
	os.Remove(base + ".pid")
	os.Remove(base + ".sock")
	os.Exit(0)
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type fakeLab struct {
	p        *proc
	own, run string
	log      *lockedBuf
}

func newFakeLab(t *testing.T, stubborn bool) *fakeLab {
	t.Helper()
	dir := t.TempDir()
	self, _ := os.Executable()
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(dir, "dhcpcd")
	if err := os.WriteFile(fake, b, 0o755); err != nil {
		t.Fatal(err)
	}
	l := &fakeLab{own: filepath.Join(dir, "own"), run: filepath.Join(dir, "run"), log: &lockedBuf{}}
	os.MkdirAll(l.own, 0o755)
	os.MkdirAll(l.run, 0o755)
	t.Setenv("FAKE_DHCPCD_OWN", l.own)
	if stubborn {
		t.Setenv("FAKE_DHCPCD_STUBBORN", "1")
	}
	l.p = newProc(Options{Dhcpcd: fake, Paths: Paths{RunDir: l.run}, OwnRunDir: l.own,
		Log: slog.New(slog.NewTextHandler(l.log, nil))}).(*proc)
	return l
}

func (l *fakeLab) start(t *testing.T, iface string, fam int) Instance {
	t.Helper()
	in := Instance{Key: Key(iface, fam), Iface: iface, Fam: fam}
	if err := l.p.Start(in); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(l.own, fmt.Sprintf("%s-%d.sock", iface, fam))
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(f); err == nil {
			return in
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("the stand-in dhcpcd for %s didn't write its files", in.Key)
	return in
}

// leftovers lists dhcpcd's own files in the lab.
func (l *fakeLab) leftovers() []string {
	var out []string
	es, _ := os.ReadDir(l.own)
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

// A dhcpcd that doesn't end on SIGTERM is killed, and the files it never got to remove go with it,
// on both families, and the core says it killed it. The clean exit is the control: it removes its
// own, so nothing is for Stop to do.
func TestStopRemovesWhatAKilledDhcpcdLeft(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out Stop's 5 seconds")
	}
	for _, fam := range []int{4, 6} {
		t.Run(fmt.Sprintf("v%d", fam), func(t *testing.T) {
			l := newFakeLab(t, true)
			in := l.start(t, "ppp0", fam)
			pid, ok := l.p.Running(in.Key)
			if !ok {
				t.Fatal("not running after Start")
			}
			if got := l.leftovers(); len(got) != 2 {
				t.Fatalf("before Stop, dhcpcd's own files are %v, want its pid file and socket", got)
			}
			l.p.Stop(in.Key)
			if alive(pid) {
				t.Errorf("pid %d still alive after Stop", pid)
			}
			if got := l.leftovers(); len(got) != 0 {
				t.Errorf("a killed dhcpcd left %v", got)
			}
			if !strings.Contains(l.log.String(), "was killed") || !strings.Contains(l.log.String(), "left behind") {
				t.Errorf("the core didn't say what it did: %s", l.log.String())
			}
		})
	}
	t.Run("clean exit is the control", func(t *testing.T) {
		l := newFakeLab(t, false)
		in := l.start(t, "ppp0", 6)
		l.p.Stop(in.Key)
		if got := l.leftovers(); len(got) != 0 {
			t.Errorf("a dhcpcd that ended on SIGTERM left %v", got)
		}
		if strings.Contains(l.log.String(), "left behind") {
			t.Errorf("it removed files nobody left: %s", l.log.String())
		}
	})
}

// A dhcpcd that was killed from outside, as a torn-down namespace does, leaves its files too. The
// core finds out when it looks at the instance, and clears them. A file whose pid is a live dhcpcd
// is not touched, and one whose pid has gone to another program is not trusted.
func TestGoneDhcpcdFilesAreCleared(t *testing.T) {
	for _, fam := range []int{4, 6} {
		t.Run(fmt.Sprintf("v%d", fam), func(t *testing.T) {
			l := newFakeLab(t, false)
			in := l.start(t, "ppp0", fam)
			other := l.start(t, "ppp1", fam)
			pid, _ := l.p.Running(in.Key)
			syscall.Kill(pid, syscall.SIGKILL)
			for i := 0; i < 100 && alive(pid); i++ {
				time.Sleep(20 * time.Millisecond)
			}
			// Reaped by Wait in the goroutine Start made, so the pid is really gone.
			if got := l.leftovers(); len(got) != 4 {
				t.Fatalf("the kill should leave ppp0's two files beside ppp1's, got %v", got)
			}
			if _, ok := l.p.Running(in.Key); ok {
				t.Fatal("a killed dhcpcd reads as running")
			}
			got := strings.Join(l.leftovers(), " ")
			if strings.Contains(got, "ppp0") {
				t.Errorf("ppp0's files are still there: %s", got)
			}
			if !strings.Contains(got, fmt.Sprintf("ppp1-%d.pid", fam)) || !strings.Contains(got, fmt.Sprintf("ppp1-%d.sock", fam)) {
				t.Errorf("the other instance's files went too: %s", got)
			}
			if _, ok := l.p.Running(other.Key); !ok {
				t.Error("the other instance stopped reading as running")
			}
			l.p.Stop(other.Key)
		})
	}
	t.Run("pid reused by another program", func(t *testing.T) {
		l := newFakeLab(t, false)
		sleeper := exec.Command("sleep", "30")
		if err := sleeper.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { sleeper.Process.Kill(); sleeper.Wait() }()
		base := filepath.Join(l.own, "ppp0-6")
		os.WriteFile(base+".pid", []byte(fmt.Sprintf("%d\n", sleeper.Process.Pid)), 0o644)
		os.WriteFile(base+".sock", nil, 0o600)
		in := l.start(t, "ppp0", 6)
		pid, ok := l.p.Running(in.Key)
		if !ok || pid == sleeper.Process.Pid {
			t.Fatalf("Start didn't replace the stale file: running %v, pid %d", ok, pid)
		}
		if !alive(sleeper.Process.Pid) {
			t.Error("the other program was disturbed")
		}
		if !strings.Contains(l.log.String(), "found before starting") {
			t.Errorf("Start cleared a stale file and didn't say: %s", l.log.String())
		}
		l.p.Stop(in.Key)
	})
}

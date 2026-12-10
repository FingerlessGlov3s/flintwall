package ppp

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/store"
)

// sysctlLog is an OS that records the sysctls written and does nothing else.
type sysctlLog struct {
	OS
	mu    sync.Mutex
	paths []string
}

func (o *sysctlLog) Sysctl(path, value string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.paths = append(o.paths, path)
	return nil
}
func (o *sysctlLog) ReadFile(string) ([]byte, error) { return nil, os.ErrNotExist }

// Pppd's log carries the concentrator's text, so a line in it that says "Using interface
// X" is not proof of X. The sysctls go to the client's own interface, whatever the log says; the
// control is the honest line, which writes all four to it.
func TestLogCannotNameAnotherInterface(t *testing.T) {
	for _, c := range []struct {
		name, line string
		want       int // sysctl writes to ppp0
	}{
		{"the honest line (control)", "Using interface ppp0", 4},
		{"another interface", "Using interface lan1", 4},
		{"a path", "Using interface ../../ipv4/conf/all", 4},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := &sysctlLog{}
			s := &Subsystem{o: Options{Log: slog.New(slog.DiscardHandler)}, os: o, ctx: context.Background()}
			cl := &client{spec: Spec{Name: "ppp0", Live: Live{AcceptRA: true, Autoconf: true}}, att: &Attempt{}}
			s.logLine(cl, c.line)
			if len(o.paths) != c.want {
				t.Fatalf("%d sysctls written, want %d: %v", len(o.paths), c.want, o.paths)
			}
			for _, p := range o.paths {
				if !strings.HasPrefix(p, "/proc/sys/net/ipv6/conf/ppp0/") {
					t.Errorf("wrote %s", p)
				}
			}
			if cl.att.Iface != "ppp0" {
				t.Errorf("the attempt's interface is %q", cl.att.Iface)
			}
		})
	}
}

// The peer's word is not stored at all, so no second reader can use it: the attempt has no
// interface until the client's own name is put there, and a live-setting change in the gap, or after,
// writes to the client's name.
func TestPeersInterfaceWordIsNotKept(t *testing.T) {
	var a Attempt
	if ev := a.Line("Using interface lan1"); ev != "interface" {
		t.Fatalf("event %q", ev)
	}
	if a.Iface != "" {
		t.Errorf("the log's word %q was stored", a.Iface)
	}

	dir, err := store.OpenDir(filepath.Join(t.TempDir(), "ppp"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, iface string // what the attempt holds when the change lands
		want        int
	}{
		{"before the interface is known", "", 0},
		{"a word the peer chose", "lan1", 4},
		{"the client's own (control)", "ppp0", 4},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := &sysctlLog{}
			s := &Subsystem{o: Options{Log: slog.New(slog.DiscardHandler)}, os: o, ctx: context.Background(), dir: dir,
				clients: map[string]*client{"c1": {spec: Spec{ID: "c1", Name: "ppp0"}, att: &Attempt{Iface: c.iface}}}}
			if err := s.Apply(context.Background(), []recon.Op{{Data: opData{Do: "update", ID: "c1", Spec: Spec{ID: "c1", Name: "ppp0", Live: Live{AcceptRA: true}}}}}); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				o.mu.Lock()
				n := len(o.paths)
				o.mu.Unlock()
				if n >= c.want {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			time.Sleep(20 * time.Millisecond)
			o.mu.Lock()
			defer o.mu.Unlock()
			if len(o.paths) != c.want {
				t.Fatalf("%d sysctls written, want %d: %v", len(o.paths), c.want, o.paths)
			}
			for _, p := range o.paths {
				if !strings.HasPrefix(p, "/proc/sys/net/ipv6/conf/ppp0/") {
					t.Errorf("wrote %s", p)
				}
			}
		})
	}
}

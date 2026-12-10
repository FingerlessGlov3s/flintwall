//go:build linux

package ppp

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/wan"
)

// procTable is a fake process table with a fake clock. The old pppd (pid 100) goes when it is
// told to, after dieAfter of fake time for "term", and at once for "kill". A zero dieAfter
// means it never obeys "term".
type procTable struct {
	OS
	mu       sync.Mutex
	now      time.Duration
	events   []string
	oldAlive bool
	termAt   time.Duration
	termed   bool
	dieAfter time.Duration
	newPID   int
	exit     chan struct{}
	startedA time.Duration
	oldAtNew bool
}

func (p *procTable) log(e string) { p.events = append(p.events, e) }

func (p *procTable) Alive(pid int, _, _ string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if pid == 100 {
		if p.termed && p.dieAfter > 0 && p.now-p.termAt >= p.dieAfter {
			p.oldAlive = false
		}
		return p.oldAlive
	}
	return false
}

func (p *procTable) Signal(pid int, sig string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.log(sig + " " + map[int]string{100: "old", 200: "new"}[pid])
	switch {
	case pid == 100 && sig == "term":
		p.termed, p.termAt = true, p.now
	case pid == 100 && sig == "kill":
		p.oldAlive = false
	case pid == 200:
		select {
		case <-p.exit:
		default:
			close(p.exit)
		}
	}
}

func (p *procTable) Start(string, []string, []byte, []*os.File) (int, func() int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.log("start")
	p.oldAtNew, p.startedA = p.oldAlive, p.now
	return 200, func() int { <-p.exit; return 0 }, nil
}

func (p *procTable) Link(string) LinkState           { return LinkState{Exists: true, Carrier: true, MTU: 1500} }
func (p *procTable) VLANPriority(string, int) error  { return nil }
func (p *procTable) Sysctl(string, string) error     { return nil }
func (p *procTable) PPPoESessions() map[string]int   { return nil }
func (p *procTable) WatchLink(string, func()) func() { return func() {} }
func (p *procTable) ReadFile(string) ([]byte, error) { return nil, os.ErrNotExist }

func (p *procTable) sleep(ctx context.Context, d time.Duration) bool {
	p.mu.Lock()
	p.now += d
	p.mu.Unlock()
	return ctx.Err() == nil
}

func staleStart(t *testing.T, dieAfter time.Duration) *procTable {
	t.Helper()
	dir, err := store.OpenDir(filepath.Join(t.TempDir(), "ppp"))
	if err != nil {
		t.Fatal(err)
	}
	p := &procTable{oldAlive: true, dieAfter: dieAfter, exit: make(chan struct{})}
	s := &Subsystem{
		o:       Options{RunDir: t.TempDir(), Pppd: "pppd", Log: slog.New(slog.DiscardHandler)},
		os:      p,
		rt:      wan.New(nil, nil, nil),
		dir:     dir,
		topic:   "ppp-client",
		clients: map[string]*client{},
		ctx:     context.Background(),
		sleep:   p.sleep,
	}
	s.rec.client("c1", "ppp0").Pid = 100
	s.rec.client("c1", "ppp0").Restart = "old-settings"
	sp := Spec{ID: "c1", Name: "ppp0", Kind: KindPPPoE, Parent: "eth1", Restart: "new-settings"}
	s.start(sp)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		n := len(p.events)
		started := n > 0 && p.events[n-1] == "start"
		p.mu.Unlock()
		if started {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	s.stop("c1", "test")
	return p
}

func TestNewPppdWaitsForTheStaleOne(t *testing.T) {
	// The old pppd obeys SIGTERM after 3 s: the new one starts after it has gone, with no kill.
	p := staleStart(t, 3*time.Second)
	if p.oldAtNew {
		t.Fatalf("the new pppd started while the old one was alive: %v", p.events)
	}
	if p.startedA < 3*time.Second {
		t.Fatalf("started at %v, before the old pppd exited at 3s: %v", p.startedA, p.events)
	}
	for _, e := range p.events {
		if e == "kill old" {
			t.Fatalf("killed a pppd that obeyed the stop: %v", p.events)
		}
	}
}

func TestStalePppdIgnoringTermIsKilledAfterGrace(t *testing.T) {
	p := staleStart(t, 0)
	if p.oldAtNew {
		t.Fatalf("the new pppd started while the old one was alive: %v", p.events)
	}
	if p.startedA < staleTermGrace {
		t.Fatalf("started at %v, before the %v grace: %v", p.startedA, staleTermGrace, p.events)
	}
	want := []string{"term old", "kill old", "start"}
	if len(p.events) < 3 || p.events[0] != want[0] || p.events[1] != want[1] || p.events[2] != want[2] {
		t.Fatalf("events %v, want prefix %v", p.events, want)
	}
}

package ha

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/ha/hatest"
)

// A status read runs conntrackd's tool without the subsystem's lock, so a tool that is slow
// to answer does not hold up what the engine reads (HoldsActiveOnly, Role) on every build of the
// effective config. The control is that the read does finish, with the tool's answer in it, once the
// tool does.
func TestStatusDoesNotHoldTheLockAcrossTheTool(t *testing.T) {
	w := newWorld(t, t.TempDir())
	pair := hatest.Pair()
	w.commit(t, pair.Effective(t))
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	orig := w.s.o.Exec
	w.s.o.Exec = func(ctx context.Context, name string, args ...string) (string, error) {
		if strings.Contains(strings.Join(args, " "), "-s cache") {
			once.Do(func() { close(entered) })
			<-release
		}
		return orig(ctx, name, args...)
	}
	done := make(chan map[string]any, 1)
	go func() {
		st, _ := w.s.Status(context.Background(), statusRow(t))
		done <- st
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the status read never ran conntrackd's tool: the control does not hold")
	}
	read := make(chan struct{})
	go func() { w.s.HoldsActiveOnly(); w.s.Role(); close(read) }()
	select {
	case <-read:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("HoldsActiveOnly waits for a status read that is waiting for conntrackd's tool")
	}
	close(release)
	select {
	case st := <-done:
		if _, ok := st["sync-internal-entries"]; !ok {
			t.Errorf("the status read lost the tool's answer: %v", st)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the status read did not finish")
	}
}

// Check and the track file read the role machine under the subsystem's lock, which the poll
// writes it under. With the lock held elsewhere they wait (so the race detector, which the lab runs,
// has nothing to report); with it free they finish (the control).
func TestMachineReadsTakeTheLock(t *testing.T) {
	w := newWorld(t, t.TempDir())
	d, err := w.s.Desired(hatest.Pair().Effective(t))
	if err != nil {
		t.Fatal(err)
	}
	ops := w.s.Plan(d, nil)
	for name, fn := range map[string]func(){
		"writeTrack": func() { w.s.writeTrack() },
		"Check":      func() { w.s.Check(context.Background(), ops) },
	} {
		done := make(chan struct{})
		go func() { fn(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s did not finish with the lock free", name)
		}
		w.s.mu.Lock()
		done = make(chan struct{})
		go func() { fn(); close(done) }()
		select {
		case <-done:
			w.s.mu.Unlock()
			t.Errorf("%s read the role machine without the lock", name)
			continue
		case <-time.After(300 * time.Millisecond):
		}
		w.s.mu.Unlock()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s did not finish once the lock was free", name)
		}
	}
}

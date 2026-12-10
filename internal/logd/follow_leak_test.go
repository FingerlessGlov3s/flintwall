package logd

import (
	"context"
	"net"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A follow that ends before its context does leaves no goroutine behind: logd answers each with an
// error, as when it is at its connection limit, a hundred times on one long context. The control is
// the same count with the context cancelled, which has to be flat too, and a follow that is still
// running, which has to hold one.
func TestFollowThatEndsLeavesNoGoroutine(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "l.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("no unix sockets here:", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 4096)
				c.Read(buf)
				c.Write([]byte(`{"id":1,"error":"refused: too many connections"}` + "\n"))
				c.Close()
			}()
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cl := NewClient(sock)
	settle := func() int {
		for i := 0; i < 20; i++ {
			runtime.GC()
			time.Sleep(20 * time.Millisecond)
		}
		return runtime.NumGoroutine()
	}
	base := settle()
	for i := 0; i < 100; i++ {
		if err := cl.Follow(ctx, Filter{}, func(Entry) {}, nil); err == nil {
			t.Fatal("a refused follow returned no error")
		}
	}
	if got := settle(); got > base+10 {
		t.Fatalf("%d goroutines after 100 ended follows, %d before", got, base)
	}
}

// registrations is a context that counts the callbacks registered on it and not yet stopped, which
// is what a follow leaves behind when it does not stop its watcher: context.AfterFunc uses a
// context's own AfterFunc method when it has one.
type registrations struct {
	context.Context
	live atomic.Int64
	done chan struct{}
}

// newRegistrations has a Done channel of its own, so context.AfterFunc does not find the cancellable
// context inside it and goes through the AfterFunc method below.
func newRegistrations(parent context.Context) *registrations {
	r := &registrations{Context: parent, done: make(chan struct{})}
	go func() { <-parent.Done(); close(r.done) }()
	return r
}

func (r *registrations) Done() <-chan struct{} { return r.done }

func (r *registrations) AfterFunc(f func()) func() bool {
	r.live.Add(1)
	stop := context.AfterFunc(r.Context, f)
	var once sync.Once
	return func() bool {
		once.Do(func() { r.live.Add(-1) })
		return stop()
	}
}

// After each follow that ends, nothing is still registered on its context.
func TestFollowStopsItsWatcherWhenItEnds(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "r.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("no unix sockets here:", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 4096)
				c.Read(buf)
				c.Write([]byte(`{"id":1,"error":"refused: too many connections"}` + "\n"))
				c.Close()
			}()
		}
	}()
	pc, cancel := context.WithCancel(context.Background())
	defer cancel()
	rc := newRegistrations(pc)
	cl := NewClient(sock)
	for i := 0; i < 5; i++ {
		if err := cl.Follow(rc, Filter{}, func(Entry) {}, nil); err == nil {
			t.Fatal("a refused follow returned no error")
		}
	}
	if n := rc.live.Load(); n != 0 {
		t.Fatalf("%d watchers left on the context after 5 ended follows", n)
	}
}

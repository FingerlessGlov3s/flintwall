package logd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// holdServer answers every request only when release is closed, and counts the requests it has read
// and the most it had unanswered at once.
type holdServer struct {
	release  chan struct{}
	once     sync.Once
	read     atomic.Int64
	inflight atomic.Int64
	most     atomic.Int64
}

// free lets every held request be answered, once.
func (h *holdServer) free() { h.once.Do(func() { close(h.release) }) }

func serveHold(t *testing.T) (string, *holdServer) {
	t.Helper()
	// Unix socket paths are short on some systems: a short name in a temp directory.
	path := filepath.Join(t.TempDir(), "l.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Skipf("no unix sockets here: %v", err)
	}
	h := &holdServer{release: make(chan struct{})}
	var wg sync.WaitGroup
	var cmu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		h.free()
		ln.Close()
		cmu.Lock()
		for _, c := range conns {
			c.Close()
		}
		cmu.Unlock()
		wg.Wait()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			cmu.Lock()
			conns = append(conns, c)
			cmu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadBytes('\n')
					if err != nil {
						return
					}
					var req Request
					if json.Unmarshal(line, &req) != nil {
						return
					}
					h.read.Add(1)
					n := h.inflight.Add(1)
					for {
						m := h.most.Load()
						if n <= m || h.most.CompareAndSwap(m, n) {
							break
						}
					}
					<-h.release
					h.inflight.Add(-1)
					b, _ := json.Marshal(Reply{ID: req.ID})
					c.Write(append(b, '\n'))
				}
			}()
		}
	}()
	return path, h
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// A call waiting its turn gives up when its context ends, and never reaches logd; the
// control is the call that was running, which still finishes.
// A call waiting for a slot gives up when its context ends, both when it waits at its user's share (the same user's
// call holds the slot) and when it waits for a slot of the pool (another user's call holds the only slot): the
// second is the one a user not at their share meets, and it is what the break check of the slot wait reads.
func TestAWaitingCallGivesUpWithItsContext(t *testing.T) {
	t.Run("at the user's share", func(t *testing.T) { testAWaitingCallGivesUpWithItsContext(t, "alice", "alice") })
	t.Run("at the pool", func(t *testing.T) { testAWaitingCallGivesUpWithItsContext(t, "alice", "bob") })
}

func testAWaitingCallGivesUpWithItsContext(t *testing.T, firstUser, waitingUser string) {
	path, h := serveHold(t)
	c := NewClient(path)
	defer c.Close()
	first := make(chan error, 1)
	go func() { _, err := c.Hello(WithUser(context.Background(), firstUser)); first <- err }()
	waitUntil(t, "the first request", func() bool { return h.read.Load() == 1 })
	ctx, cancel := context.WithTimeout(WithUser(context.Background(), waitingUser), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	waiting := make(chan error, 1)
	go func() { _, err := c.Hello(ctx); waiting <- err }()
	var err error
	select {
	case err = <-waiting:
	case <-time.After(3 * time.Second):
		h.free() // so nothing is left hanging
		t.Fatal("the waiting call did not give up when its context ended")
	}
	if err == nil || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "given up") || time.Since(start) > 2*time.Second {
		t.Fatalf("the waiting call: %v after %v", err, time.Since(start))
	}
	h.free()
	if err := <-first; err != nil {
		t.Errorf("the running call: %v", err)
	}
	if n := h.read.Load(); n != 1 {
		t.Errorf("logd read %d requests, want 1: the one that gave up must not run", n)
	}
	// Control: the client works after.
	if _, err := c.Hello(context.Background()); err != nil {
		t.Errorf("after: %v", err)
	}
}

// With a pool, that many calls run at once, each on its own connection; with none, one.
func TestPoolRunsCallsAtOnce(t *testing.T) {
	for _, tc := range []struct{ pool, want int }{{4, 4}, {0, 1}} {
		path, h := serveHold(t)
		c := NewClient(path)
		c.Pool = tc.pool
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// One user each: a user's own share (A-3770) is tested on its own.
				c.Hello(WithUser(context.Background(), "user"+string(rune('a'+i))))
			}()
		}
		waitUntil(t, "requests at the server", func() bool { return h.inflight.Load() == int64(tc.want) })
		time.Sleep(100 * time.Millisecond)
		if m := h.most.Load(); m != int64(tc.want) {
			t.Errorf("pool %d: %d unanswered at once, want %d", tc.pool, m, tc.want)
		}
		h.free()
		wg.Wait()
		c.Close()
	}
}

package logd

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// A-3770: a log read whose caller's context ends closes its connection and frees its slot at once,
// well under the client's 10 s timeout. The control is the same read left alone: it keeps the slot.
func TestACancelledReadFreesItsSlot(t *testing.T) {
	path, h := serveHold(t)
	c := NewClient(path)
	c.Pool = 1
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := c.Read(ctx, Filter{}); first <- err }()
	waitUntil(t, "the first request", func() bool { return h.read.Load() == 1 })
	// Control: left alone, the read holds the only slot, so a second call does not reach logd.
	second := make(chan error, 1)
	go func() { _, err := c.Hello(context.Background()); second <- err }()
	time.Sleep(200 * time.Millisecond)
	if n := h.read.Load(); n != 1 {
		t.Fatalf("control: the second call reached logd (%d requests) while the first held the slot", n)
	}
	start := time.Now()
	cancel()
	select {
	case err := <-first:
		if !errors.Is(err, context.Canceled) || errors.Is(err, ErrUnreachable) {
			t.Errorf("the cancelled read: %v, want the caller's cancel and not 'logd isn't answering'", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the read did not end with its caller")
	}
	// The slot is free: the waiting call is sent on a fresh connection, long before the 10 s timeout.
	waitUntil(t, "the second request after the cancel", func() bool { return h.read.Load() == 2 })
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the slot took %v to free", d)
	}
	h.free()
	if err := <-second; err != nil {
		t.Errorf("the second call: %v", err)
	}
}

// A-3770: one user holds at most half the pool (at least one). A user at their share waits, and says
// so if they give up; another user, and the box's own work, still get a slot while the first user's
// reads are stuck. The control is the first user's third read, which runs once one of theirs is done.
func TestAUserHoldsOnlyItsShareOfThePool(t *testing.T) {
	path, h := serveHold(t)
	c := NewClient(path)
	c.Pool = 4
	defer c.Close()
	alice := WithUser(context.Background(), "alice")
	for i := 0; i < 2; i++ {
		go c.Read(alice, Filter{})
	}
	waitUntil(t, "alice's two reads", func() bool { return h.read.Load() == 2 })
	// A third: it waits, does not reach logd, and the refusal names the cause when it gives up.
	short, cancel := context.WithTimeout(alice, 300*time.Millisecond)
	defer cancel()
	_, err := c.Read(short, Filter{})
	if err == nil || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "alice") || !strings.Contains(err.Error(), "other log reads") {
		t.Errorf("alice's third read: %v, want it given up naming her other reads", err)
	}
	if n := h.read.Load(); n != 2 {
		t.Errorf("alice's third read reached logd (%d requests)", n)
	}
	// Positive control: bob, and the box's own work, are served while alice's reads are stuck.
	go c.Read(WithUser(context.Background(), "bob"), Filter{})
	go c.Hello(context.Background())
	waitUntil(t, "bob and the system", func() bool { return h.read.Load() == 4 })
	// The pool is now full, and alice's own waiting read runs when a slot is free.
	done := make(chan error, 1)
	go func() { _, err := c.Read(alice, Filter{}); done <- err }()
	time.Sleep(100 * time.Millisecond)
	h.free()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("alice's waiting read: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("alice's waiting read never ran")
	}
}

// A-3770: the share is half the pool, and one at least.
func TestShare(t *testing.T) {
	for pool, want := range map[int]int{0: 1, 1: 1, 2: 1, 3: 1, 4: 2, 5: 2, 8: 4} {
		if got := share(pool); got != want {
			t.Errorf("share(%d) = %d, want %d", pool, got, want)
		}
	}
}

// A-3890: a read at its user's share is refused after ShareWait with an error that names the user, and
// not held until its caller's context ends. The controls: it is refused no sooner than the wait, another
// user is still served, and with ShareWait zero it waits as before.
func TestAReadAtItsShareIsRefusedAfterTheWait(t *testing.T) {
	path, h := serveHold(t)
	c := NewClient(path)
	c.Pool = 4
	c.ShareWait = 400 * time.Millisecond
	defer c.Close()
	alice := WithUser(context.Background(), "alice")
	for i := 0; i < 2; i++ {
		go c.Read(alice, Filter{})
	}
	waitUntil(t, "alice's two reads", func() bool { return h.read.Load() == 2 })
	start := time.Now()
	_, err := c.Read(alice, Filter{}) // no deadline of its own
	took := time.Since(start)
	var be *ShareBusyError
	if !errors.As(err, &be) || !errors.Is(err, ErrShareBusy) || be.User != "alice" || !strings.Contains(err.Error(), "alice") {
		t.Fatalf("alice's third read: %v, want a ShareBusyError naming alice", err)
	}
	if took < 350*time.Millisecond || took > 3*time.Second {
		t.Errorf("refused after %v, want about 400ms", took)
	}
	if n := h.read.Load(); n != 2 {
		t.Errorf("the refused read reached logd (%d requests)", n)
	}
	// Positive control: bob is served while alice's reads are stuck, and alice's share is free again
	// once one of her reads ends.
	go c.Read(WithUser(context.Background(), "bob"), Filter{})
	waitUntil(t, "bob", func() bool { return h.read.Load() == 3 })
	h.free()
	waitUntil(t, "a slot", func() bool { return h.read.Load() >= 3 })
	time.Sleep(100 * time.Millisecond)
	done := make(chan error, 1)
	go func() { _, err := c.Read(alice, Filter{}); done <- err }()
	h.free()
	select {
	case err := <-done:
		if errors.Is(err, ErrShareBusy) {
			t.Errorf("alice's read after one ended was refused: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("alice's read never ended")
	}
}

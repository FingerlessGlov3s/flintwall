//go:build linux

package l2tp

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPollUntilStopsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(30 * time.Millisecond); cancel() }()
	t0 := time.Now()
	if pollUntil(ctx, 10*time.Second, 5*time.Millisecond, func() bool { return false }) {
		t.Error("reported ready")
	}
	if d := time.Since(t0); d > 2*time.Second {
		t.Errorf("stopping waited %v of 10 s", d)
	}
}

func TestPollUntilControls(t *testing.T) {
	n := 0
	if !pollUntil(context.Background(), 5*time.Second, time.Millisecond, func() bool { n++; return n == 3 }) {
		t.Error("never saw it ready")
	}
	if pollUntil(context.Background(), 30*time.Millisecond, 5*time.Millisecond, func() bool { return false }) {
		t.Error("ready after the time was up")
	}
	// Already stopped, but ready: it is still ready.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !pollUntil(ctx, time.Second, time.Millisecond, func() bool { return true }) {
		t.Error("a ready route is not ready for a stopped client")
	}
}

// A call of the library that never returns does not hold the dial.
func TestWithinGivesUpOnACallThatNeverReturns(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	start := time.Now()
	_, err := within(context.Background(), 50*time.Millisecond, func() (int, error) { <-block; return 1, nil })
	if err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("a call that blocks gave %v after %s", err, time.Since(start))
	}
	// Controls: a call that returns gives its value and its error, and a stopped context ends the wait.
	if v, err := within(context.Background(), time.Second, func() (int, error) { return 7, nil }); v != 7 || err != nil {
		t.Errorf("a call that returns: %d, %v", v, err)
	}
	want := errors.New("refused")
	if _, err := within(context.Background(), time.Second, func() (int, error) { return 0, want }); !errors.Is(err, want) {
		t.Errorf("the call's error: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := within(ctx, time.Minute, func() (int, error) { <-block; return 0, nil }); !errors.Is(err, context.Canceled) {
		t.Errorf("a stopped context: %v", err)
	}
}

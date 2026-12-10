package box

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A migration that hangs must not hold the boot environment mounted forever.
func TestRunWithDeadlineStopsAHungCommand(t *testing.T) {
	hung := func(ctx context.Context, name string, args ...string) (string, error) {
		<-ctx.Done()
		return "partial output", ctx.Err()
	}
	start := time.Now()
	out, err := runWithDeadline(hung, 50*time.Millisecond, "chroot", "/x", "flintwalld", "migrate")
	if err == nil {
		t.Fatal("a command that never returns must fail")
	}
	if !strings.Contains(err.Error(), "did not finish within") {
		t.Fatalf("error does not say it timed out: %v", err)
	}
	if out != "partial output" {
		t.Fatalf("output lost: %q", out)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("deadline not enforced")
	}
}

// Positive control: a command that finishes in time is untouched.
func TestRunWithDeadlinePassesAFastCommand(t *testing.T) {
	fast := func(ctx context.Context, name string, args ...string) (string, error) { return "ok", nil }
	out, err := runWithDeadline(fast, time.Second, "x")
	if err != nil || out != "ok" {
		t.Fatalf("got %q, %v", out, err)
	}
}

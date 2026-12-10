package supportbundle

import (
	"context"
	"strings"
	"testing"
	"time"
)

// One command's output is kept to MaxCommandBytes and says it was cut; a small output is kept
// whole, as the control. Needs a program that prints a lot: the test binary's own helper is not
// portable, so it uses the shell where there is one.
func TestCommandOutputIsCapped(t *testing.T) {
	run := ExecRunner(20 * time.Second)
	out, err := run(context.Background(), "sh", "-c", "echo 2001:db8::1 route; echo 192.0.2.1 route")
	if err != nil {
		t.Skipf("no sh here: %v", err)
	}
	if string(out) != "2001:db8::1 route\n192.0.2.1 route\n" {
		t.Errorf("a small output: %q", out)
	}
	// Bounded here, so a runner that never returns fails this test in seconds, not at the package timeout.
	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		o, e := run(context.Background(), "sh", "-c", "yes 192.0.2.0/24")
		done <- result{o, e}
	}()
	select {
	case r := <-done:
		out, err = r.out, r.err
	case <-time.After(60 * time.Second):
		t.Fatal("the runner did not return after the output passed its cap")
	}
	if err != nil {
		t.Fatalf("a cut output is not an error: %v", err)
	}
	if len(out) > MaxCommandBytes+200 || !strings.Contains(string(out), "output cut") || !strings.HasPrefix(string(out), "192.0.2.0/24\n") {
		t.Errorf("%d bytes, tail %q", len(out), out[max(0, len(out)-80):])
	}
}

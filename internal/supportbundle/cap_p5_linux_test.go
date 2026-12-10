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
	out, err = run(context.Background(), "sh", "-c", "yes 192.0.2.0/24")
	if err != nil {
		t.Fatalf("a cut output is not an error: %v", err)
	}
	if len(out) > MaxCommandBytes+200 || !strings.Contains(string(out), "output cut") || !strings.HasPrefix(string(out), "192.0.2.0/24\n") {
		t.Errorf("%d bytes, tail %q", len(out), out[max(0, len(out)-80):])
	}
}

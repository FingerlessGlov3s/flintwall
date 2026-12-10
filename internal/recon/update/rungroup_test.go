package update

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// A-2068: a run refused for want of its control group raises update-run-group at error with the
// reason; the next run that has its group clears it, whatever that run's own outcome. The control
// is a run that fails for another reason, which raises nothing.
func TestRunGroupAlarm(t *testing.T) {
	var next error
	s := New(Options{FWUpdate: "fw-update", Dir: t.TempDir(), ExecUpdater: func(context.Context, string, ...string) ([]byte, []byte, error) {
		return nil, nil, next
	}})
	alarm := func() (string, bool) {
		in := baseIn()
		s.mu.Lock()
		in.GroupError = s.groupErr
		s.mu.Unlock()
		a, ok := byKind(Judge(in))[KindRunGroup]
		return a.Severity + " " + a.Detail, ok
	}
	next = errors.New("exit status 1")
	s.o.ExecUpdater(context.Background(), "fw-update")
	if a, ok := alarm(); ok {
		t.Fatalf("control: a run that failed on its own raised %q", a)
	}
	next = fmt.Errorf("%w: no cgroup2 here", ErrUpdaterCgroup)
	s.o.ExecUpdater(context.Background(), "fw-update")
	a, ok := alarm()
	if !ok || !strings.HasPrefix(a, "error ") || !strings.Contains(a, "no cgroup2 here") {
		t.Fatalf("a run refused for its group: %v %q", ok, a)
	}
	next = errors.New("exit status 1")
	s.o.ExecUpdater(context.Background(), "fw-update")
	if a, ok := alarm(); ok {
		t.Errorf("a run that had its group left the alarm: %q", a)
	}
}

// A-2068: the start sweeps what an earlier core's runs left, and a sweep that fails is the alarm.
func TestSweepAtStartRaisesWhenItFails(t *testing.T) {
	old := sweepRuns
	defer func() { sweepRuns = old }()
	calls := 0
	sweepRuns = func() (int, error) { calls++; return 2, nil }
	s := New(Options{FWUpdate: "fw-update", Dir: t.TempDir(), ExecUpdater: func(context.Context, string, ...string) ([]byte, []byte, error) { return nil, nil, nil }})
	s.sweep()
	if calls != 1 || s.groupErr != "" {
		t.Fatalf("control: %d sweeps, %q", calls, s.groupErr)
	}
	sweepRuns = func() (int, error) { return 0, fmt.Errorf("%w: the run's group did not empty", ErrUpdaterCgroup) }
	s.sweep()
	if !strings.Contains(s.groupErr, "did not empty") {
		t.Errorf("a failed sweep raised nothing: %q", s.groupErr)
	}
}

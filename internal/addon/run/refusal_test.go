package run

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/addon/supervisor"
)

// Only the causes that don't mend are refusals; a wrapped refusal still is one, and a
// plain error, such as a ZFS command failing, is not.
func TestRefusalClassification(t *testing.T) {
	if isRefusal(errors.New("zfs create: busy")) {
		t.Fatal("a passing error is a refusal")
	}
	if !isRefusal(fmt.Errorf("outer: %w", refuse(errors.New("landlock too old")))) {
		t.Fatal("a refusal isn't one")
	}
}

// The join the fix lacked: the runner's own Start handling sends a passing start
// error to the backoff and a refusal to Failed. A fake start fails once with a bare error and then
// works: the addon reaches Running. The control, a refusal, stays Failed and is never tried again.
func TestRunnerRetriesAPassingStartError(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	mk := func(start func(n int) error) (*Runner, *proc, *int) {
		calls := 0
		r := New(Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }})
		r.verifyFn = func(string) error { return nil }
		r.startFn = func(*proc) error { calls++; return start(calls) }
		p := &proc{name: "demo", m: supervisor.New(supervisor.DefaultSettings())}
		r.procs["demo"] = p
		return r, p, &calls
	}

	r, p, calls := mk(func(n int) error {
		if n == 1 {
			return errors.New("zfs create: busy")
		}
		return nil
	})
	r.do(p, p.m.Enable(now))
	if st := p.m.State(); st == supervisor.Failed {
		t.Fatal("a passing start error left the addon failed for good")
	}
	for i := 0; i < 10 && *calls < 2; i++ {
		now = now.Add(2 * time.Second)
		r.do(p, p.m.Tick(now))
	}
	if *calls != 2 {
		t.Fatalf("start tried %d times, want a retry", *calls)
	}
	r.Ready("demo")
	if st := p.m.State(); st != supervisor.Running {
		t.Fatalf("state %s after the retry worked, want running", st)
	}

	r2, p2, calls2 := mk(func(int) error { return refuse(errors.New("landlock too old")) })
	r2.do(p2, p2.m.Enable(now))
	for i := 0; i < 10; i++ {
		now = now.Add(time.Minute)
		r2.do(p2, p2.m.Tick(now))
	}
	if st := p2.m.State(); st != supervisor.Failed || *calls2 != 1 {
		t.Fatalf("a refusal: state %s after %d starts, want failed after 1", st, *calls2)
	}
}

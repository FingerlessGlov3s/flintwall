package tool

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A probe that could not be sent is an error with its reason, not a timeout. Controls: the wait
// running out, a context that ended and a deadline are silence, as before.
func TestAProbeThatCouldNotBeSentIsNotATimeout(t *testing.T) {
	bg := context.Background()
	for _, err := range []error{syscall.EADDRINUSE, syscall.ENETUNREACH, syscall.EMSGSIZE, syscall.EPERM, errors.New("write: operation not permitted")} {
		if r := failedProbe(bg, err); r.Status != "error" || r.Err == "" {
			t.Errorf("%v became %+v", err, r)
		}
	}
	done, cancel := context.WithCancel(bg)
	cancel()
	for name, r := range map[string]probeResult{
		"deadline": failedProbe(bg, os.ErrDeadlineExceeded), "context deadline": failedProbe(bg, context.DeadlineExceeded),
		"ended context": failedProbe(done, errors.New("x")), "no error": failedProbe(bg, nil),
	} {
		if r.Status != "timeout" || r.Err != "" {
			t.Errorf("control %s: %+v", name, r)
		}
	}
}

// A run in which every probe failed to go out stops at the first hop and is an error with the reason; a run
// in which some went out shows the error on the lines that failed. Both families.
func TestATraceWhoseProbesCannotGoOutStopsAndSaysWhy(t *testing.T) {
	for _, target := range []string{"198.51.100.9", "2001:db8:9::9"} {
		tgt := netip.MustParseAddr(target)
		sp := traceSpec{Target: tgt, MaxHops: 30, FirstHop: 1, Queries: 3, Simul: 16, Timeout: time.Second}
		calls := 0
		lines := traceOnce(context.Background(), sp, func(context.Context, traceSpec, int, int) probeResult {
			calls++
			return probeResult{Status: "error", Err: "bind: address already in use"}
		})
		if calls != 3 || len(lines) != 3 {
			t.Errorf("%s: %d probes sent, %d lines", target, calls, len(lines))
		}
		if err := allUnsent(lines); err == nil || !strings.Contains(err.Error(), "address already in use") {
			t.Errorf("%s: the run's error is %v", target, err)
		}
		if lines[0]["error"] != "bind: address already in use" || lines[0]["status"] != "error" {
			t.Errorf("%v", lines[0])
		}
		// Control: silence goes on to max-hops and is no error.
		sp.MaxHops = 4
		lines = traceOnce(context.Background(), sp, func(context.Context, traceSpec, int, int) probeResult { return probeResult{} })
		if len(lines) != 12 || allUnsent(lines) != nil || lines[0]["error"] != nil {
			t.Errorf("control %s: %d lines, %v", target, len(lines), allUnsent(lines))
		}
		// Control: one failed probe among answers is shown, and is no error of the run.
		mixed := func(_ context.Context, _ traceSpec, ttl, n int) probeResult {
			if n == 1 {
				return probeResult{Status: "error", Err: "message too long"}
			}
			return probeResult{Addr: tgt, Status: "reached", Reached: true, RTT: time.Millisecond}
		}
		lines = traceOnce(context.Background(), sp, mixed)
		if allUnsent(lines) != nil || lines[1]["error"] != "message too long" {
			t.Errorf("mixed %s: %v", target, lines)
		}
	}
}

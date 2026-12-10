package bird

import (
	"context"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

var _ recon.Failsafer = (*Subsystem)(nil)

// A-3948, A-4061: in the failsafe state BIRD is stopped, which closes its sessions, and its routes
// leave the kernel; the stop is a deliberate one, so nothing restarts it with graceful restart, and the
// next apply (the operator's commit) starts it again as an ordinary start. The control: a BIRD that is
// not running is not stopped or flushed again.
func TestTheFailsafeStateShutsTheRoutingSessions(t *testing.T) {
	r := newRig(t)
	e := effective(t, peerRows()...)
	if ops := r.commit(t, e); kinds(ops) != "start" {
		t.Fatalf("first: %s", kinds(ops))
	}
	if err := r.s.Failsafe(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.p.stops != 1 || r.p.pid != 0 || r.flush != 1 {
		t.Fatalf("in the failsafe state: stops %d, pid %d, flushes %d", r.p.stops, r.p.pid, r.flush)
	}
	a, err := r.s.Actual(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st := a.(State); st.Recover {
		t.Fatal("the failsafe's stop reads as a crash, to be restarted with graceful restart")
	}
	if err := r.s.Failsafe(context.Background()); err != nil || r.p.stops != 1 || r.flush != 1 {
		t.Fatalf("a BIRD already stopped was stopped again: %v, stops %d, flushes %d", err, r.p.stops, r.flush)
	}
	if ops := r.commit(t, e); kinds(ops) != "start" || len(r.p.starts) != 2 || r.p.starts[1] {
		t.Fatalf("the commit after the failsafe state: %s, starts %v", kinds(ops), r.p.starts)
	}
}

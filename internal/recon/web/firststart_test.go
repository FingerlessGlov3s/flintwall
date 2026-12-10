package web

import (
	"testing"
)

// The first pass after the boot logged the web service's first start as drift. The
// first start since the core started follows the core's start; once the process has run, a start because it is gone
// is drift again (the control).
func TestTheFirstStartIsNotDrift(t *testing.T) {
	r := newRig(t)
	d := r.desired(r.certA)
	ops := r.s.Plan(d, Actual{})
	if len(ops) != 1 || ops[0].Kind != "start" || ops[0].Follows == "" {
		t.Fatalf("the first start: %+v, want one start that follows the core's start", ops)
	}
	if err := r.s.Apply(t.Context(), ops); err != nil {
		t.Fatal(err)
	}
	ops = r.s.Plan(d, Actual{})
	if len(ops) != 1 || ops[0].Kind != "start" || ops[0].Follows != "" {
		t.Errorf("a start after the process ran: %+v, want one start, said as drift", ops)
	}
}

package bird

import (
	"testing"

	"flintwall.org/flintwall/internal/schema/routing"
)

// A-4005: status, the session history, alerts and the filter test read what Desired keeps,
// and Desired keeps it only for the running config. A build for a candidate between two of the running
// config leaves the kept config; the control is the candidate built as the running one.
func TestACandidatesDesiredLeavesTheKeptConfig(t *testing.T) {
	r := newRig(t)
	running := effective(t, peerRows()...)
	cand := effective(t, row{routing.BGPInstancePath, m("name", "edge", "as", 64512)})
	cand.Running = false
	kept := func() any {
		r.s.mu.Lock()
		defer r.s.mu.Unlock()
		return r.s.lastE
	}
	if _, err := r.s.Desired(running); err != nil || kept() != running {
		t.Fatalf("the control: the running build is not kept (%v)", err)
	}
	if _, err := r.s.Desired(cand); err != nil {
		t.Fatal(err)
	}
	if kept() != running {
		t.Error("a candidate's Desired replaced the running config's")
	}
	cand.Running = true
	if _, err := r.s.Desired(cand); err != nil || kept() != cand {
		t.Errorf("the control: the same config built as the running one is not kept (%v)", err)
	}
}

package ra

import (
	"reflect"
	"testing"
)

// A-4005: status reads the advertisements Desired keeps, and only the running config's are
// kept. A candidate without them, built between two builds of the running config, leaves them; the
// control is the candidate built as the running one.
func TestACandidatesDesiredLeavesTheAdvertisementStatus(t *testing.T) {
	running, _ := world(t, t0, nil, append(lanAddrs(), ndRow(map[string]any{}))...)
	running.Running = true
	cand, _ := world(t, t0, nil)
	sub := &Subsystem{o: Options{Proc: fakeProc{}}, mon: newMonitor()}
	kept := func() Desired {
		sub.mu.Lock()
		defer sub.mu.Unlock()
		return sub.last
	}
	if _, err := sub.Desired(running); err != nil || len(kept().Ifaces) != 1 {
		t.Fatalf("the control: the running config's advertisement is not kept: %v %+v", err, kept())
	}
	before := kept()
	if _, err := sub.Desired(cand); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(kept(), before) {
		t.Errorf("a candidate's Desired replaced the status's advertisements: %+v", kept())
	}
	cand.Running = true
	if _, err := sub.Desired(cand); err != nil || len(kept().Ifaces) != 0 {
		t.Errorf("the control: the same config built as the running one is not kept: %+v", kept())
	}
}

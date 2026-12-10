package snmpd

import (
	"slices"
	"testing"
)

// A-4006: the feed writer acts on the status programs Desired keeps, and only the running
// config's are kept. A candidate without them, built between two builds of the running config, leaves
// them, so the writer does not remove the feeds the running agent reads; the control is the candidate
// built as the running one.
func TestACandidatesDesiredLeavesTheFeedNames(t *testing.T) {
	s := New(Options{Dir: "/var/lib/flintwall/snmp"})
	kept := func() []string {
		s.feedMu.Lock()
		defer s.feedMu.Unlock()
		return slices.Clone(s.feedNames)
	}
	running := effective(t, withAgent(map[string]any{"extend": []string{"conntrack"}}), alice)
	running.Running = true
	if _, err := s.Desired(running); err != nil || !slices.Contains(kept(), "conntrack") {
		t.Fatalf("the control: the running config's programs are not kept: %v %v", err, kept())
	}
	cand := effective(t, withAgent(map[string]any{}), alice)
	if _, err := s.Desired(cand); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(kept(), "conntrack") {
		t.Errorf("a candidate's Desired replaced the feed names: %v", kept())
	}
	cand.Running = true
	if _, err := s.Desired(cand); err != nil || slices.Contains(kept(), "conntrack") {
		t.Errorf("the control: the same config built as the running one is not kept: %v", kept())
	}
}

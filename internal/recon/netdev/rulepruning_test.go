package netdev

import (
	"fmt"
	"testing"
)

// Retired generated owners are bounded; a row's number and a live owner's are never taken.
func TestRetiredGeneratedOwnersAreBounded(t *testing.T) {
	prefs := map[string]int{"01J00000000000000000000001": 1000, "own:wan:192.0.2.1": 2000}
	for i := 0; i < 1000; i++ {
		prefs[fmt.Sprintf("source:wan:2001:db8:%x::/48", i)] = 3000 + i
	}
	rules := []RuleSpec{{Owner: "own:wan:192.0.2.1"}, {Owner: "01J00000000000000000000001"}}
	pruneRetiredOwners(prefs, rules)
	if len(prefs) != 2+maxRetiredOwners {
		t.Errorf("%d owners kept, want %d", len(prefs), 2+maxRetiredOwners)
	}
	if prefs["01J00000000000000000000001"] != 1000 || prefs["own:wan:192.0.2.1"] != 2000 {
		t.Error("a row's or a live owner's number was taken")
	}
	// Control: below the bound nothing goes, and the choice is the same again.
	small := map[string]int{"source:a:1": 1, "source:b:2": 2}
	pruneRetiredOwners(small, nil)
	if len(small) != 2 {
		t.Errorf("under the bound: %v", small)
	}
	again := map[string]int{}
	for k, v := range prefs {
		again[k] = v
	}
	pruneRetiredOwners(again, rules)
	if len(again) != len(prefs) {
		t.Error("a second pass changed the record")
	}
}

package linkread

import (
	"errors"
	"testing"
)

func TestKeeperKeepsLastGoodOnFailure(t *testing.T) {
	var k Keeper[map[string]int]
	good := map[string]int{"lan0": 1}
	got, stale := k.Read("links", nil, func() (map[string]int, error) { return good, nil })
	if stale || got["lan0"] != 1 {
		t.Fatalf("good read: %v %v", got, stale)
	}
	got, stale = k.Read("links", nil, func() (map[string]int, error) { return map[string]int{}, errors.New("boom") })
	if !stale || got["lan0"] != 1 || !k.Stale() {
		t.Fatalf("failed read must keep the last good answer: %v %v", got, stale)
	}
	// Control: a read that works and finds nothing is an empty answer, not a kept one.
	got, stale = k.Read("links", nil, func() (map[string]int, error) { return map[string]int{}, nil })
	if stale || len(got) != 0 || k.Stale() {
		t.Fatalf("an empty good read must be reported as empty: %v %v", got, stale)
	}
}

func TestKeeperFirstFailureIsNotGood(t *testing.T) {
	var k Keeper[map[string]int]
	got, stale := k.Read("links", nil, func() (map[string]int, error) { return nil, errors.New("boom") })
	if stale || got != nil {
		t.Fatalf("%v %v", got, stale)
	}
}

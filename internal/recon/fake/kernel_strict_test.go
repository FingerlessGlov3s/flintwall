package fake

import (
	"strings"
	"testing"
)

// The fake kernel refuses what a real one refuses, so a plan that creates what is already
// there, or deletes what is not, fails a test instead of passing it.
func TestKernelRefusesWhatARealOneRefuses(t *testing.T) {
	k, err0 := Open("")
	if err0 != nil {
		t.Fatal(err0)
	}
	k.Strict = true
	attrs := map[string]string{"mtu": "1500"}
	if err := k.Do("create", "link/a", attrs); err != nil {
		t.Fatal(err)
	}
	idx := k.state.Objects["link/a"].Index
	// A second create is EEXIST, and changes nothing: not the attributes, not the index.
	err := k.Do("create", "link/a", map[string]string{"mtu": "9000"})
	if err == nil || !strings.Contains(err.Error(), "exists") {
		t.Errorf("create over an existing object: %v", err)
	}
	if o := k.state.Objects["link/a"]; o.Attrs["mtu"] != "1500" || o.Index != idx {
		t.Errorf("a refused create changed the object: %+v", o)
	}
	// The controls: recreate and update are the ways to change one.
	if err := k.Do("update", "link/a", map[string]string{"mtu": "9000"}); err != nil {
		t.Error(err)
	}
	if err := k.Do("recreate", "link/a", map[string]string{"mtu": "1400"}); err != nil {
		t.Error(err)
	}
	// Deleting what is not there is ENOENT.
	err = k.Do("delete", "link/missing", nil)
	if err == nil || !strings.Contains(err.Error(), "no such") {
		t.Errorf("delete of a missing object: %v", err)
	}
	if err := k.Do("delete", "link/a", nil); err != nil {
		t.Error(err)
	}
	if err := k.Do("delete", "link/a", nil); err == nil {
		t.Error("a second delete succeeded")
	}
}

// Off, the kernel stays as forgiving as it was, which a full apply relies on, and it counts what it
// let through so a test can assert there was none.
func TestKernelLenientCountsWhatItLetThrough(t *testing.T) {
	k, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Do("create", "link/a", map[string]string{"mtu": "1500"}); err != nil {
		t.Fatal(err)
	}
	if k.Dups != 0 || k.Missing != 0 {
		t.Fatalf("counted before anything was let through: %d %d", k.Dups, k.Missing)
	}
	if err := k.Do("create", "link/a", map[string]string{"mtu": "9000"}); err != nil {
		t.Error(err)
	}
	if err := k.Do("delete", "link/none", nil); err != nil {
		t.Error(err)
	}
	if k.Dups != 1 || k.Missing != 1 {
		t.Errorf("Dups %d Missing %d, wanted 1 and 1", k.Dups, k.Missing)
	}
}

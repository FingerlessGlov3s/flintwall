package cli

import (
	"slices"
	"testing"
)

// A-5430, lab 9 finding 4. /ip/route has no key column, and print kernel at 80 columns kept ORIGIN, TABLE, METRIC and
// IMMEDIATE-GW and dropped DST-ADDRESS and TYPE, so four default routes read alike. The columns a narrow terminal keeps
// start with the destination, then what tells two routes for one destination apart, then the route's kind; the state
// columns the flags already say go last. The same order serves /ipv6/route, whose columns have the same names. The
// control: an object with a key keeps its key first.
func TestKernelColumnsKeepTheDestinationFirst(t *testing.T) {
	names := []string{"dst-address", "type", "table", "metric", "origin", "dynamic", "installed", "active", "immediate-gw",
		"immediate-interface", "next-hops", "ecmp", "kernel-scope", "hop-interfaces", "local-address"}
	var cols []column
	for _, n := range names {
		cols = append(cols, column{name: n})
	}
	got := func(o *Object) []string {
		var out []string
		for _, c := range kernelColumnOrder(o, cols) {
			out = append(out, c.name)
		}
		return out
	}
	route := got(&Object{Path: "/ip/route"})
	want := []string{"dst-address", "immediate-gw", "immediate-interface", "table", "metric", "type", "origin", "local-address"}
	if !slices.Equal(route[:len(want)], want) {
		t.Errorf("the kernel route table's order: %v, want it to start %v", route, want)
	}
	for _, state := range []string{"dynamic", "installed", "active", "ecmp", "next-hops"} {
		if i := slices.Index(route, state); i < len(want) {
			t.Errorf("%s at %d, ahead of a column that tells rows apart: %v", state, i, route)
		}
	}
	// Control: a key column comes first.
	if k := got(&Object{Path: "/test/thing", Key: "local-address"}); k[0] != "local-address" {
		t.Errorf("control, an object with a key: %v", k)
	}
}

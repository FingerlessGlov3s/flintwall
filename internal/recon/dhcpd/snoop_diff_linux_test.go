//go:build linux

package dhcpd

import (
	"slices"
	"testing"
)

// One socket for each served interface. Nothing served opens none; an interface that is
// gone is dropped; one that came back with another index is dropped and opened again; one unchanged is
// left alone (the control).
func TestSnoopDiff(t *testing.T) {
	cases := []struct {
		name       string
		have, want map[string]int
		open, drop []string
	}{
		{"nothing served, nothing open", nil, nil, nil, nil},
		{"two served", nil, map[string]int{"lan0": 2, "lan1": 3}, []string{"lan0", "lan1"}, nil},
		{"unchanged", map[string]int{"lan0": 2}, map[string]int{"lan0": 2}, nil, nil},
		{"one no longer served", map[string]int{"lan0": 2, "lan1": 3}, map[string]int{"lan0": 2}, nil, []string{"lan1"}},
		{"recreated with a new index", map[string]int{"lan0": 2}, map[string]int{"lan0": 9}, []string{"lan0"}, []string{"lan0"}},
		{"all gone", map[string]int{"lan0": 2}, nil, nil, []string{"lan0"}},
	}
	for _, c := range cases {
		open, drop := snoopDiff(c.have, c.want)
		if !slices.Equal(open, c.open) || !slices.Equal(drop, c.drop) {
			t.Errorf("%s: open %v drop %v, want %v and %v", c.name, open, drop, c.open, c.drop)
		}
	}
}

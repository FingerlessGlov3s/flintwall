//go:build linux

package tool

import "testing"

// Probes sent at once must not share an echo identifier: connection tracking would see one new connection
// arriving several times and drop the losers of its creation race. Control: the check below counts repeats
// among identifiers a constant would give, so it can fail.
func TestProbeIdentifiersDiffer(t *testing.T) {
	seen := map[uint16]bool{}
	for i := 0; i < 4096; i++ {
		id := probeID()
		if seen[id] {
			t.Fatalf("identifier %d given twice within %d probes", id, i)
		}
		seen[id] = true
	}
	same := map[uint16]bool{}
	repeats := 0
	for i := 0; i < 3; i++ {
		if same[runID] {
			repeats++
		}
		same[runID] = true
	}
	if repeats == 0 {
		t.Fatal("control: a fixed identifier shows no repeat")
	}
}

package qos

import (
	"testing"

	"flintwall.org/flintwall/internal/schema/all"
	q "flintwall.org/flintwall/internal/schema/qos"
	"flintwall.org/flintwall/internal/schema/statuscheck"
)

// A figure the kernel does not report for a tin leaves its list empty and never holds a null (A-3594): the
// packets waiting in each tin are not reported on 6.18, and the typed check dropped the list with a fault.
// The control is a kernel that reports every figure, whose lists are as long as the tins.
func TestTinListsHoldNoNull(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	full := map[string]int64{}
	for _, k := range tinSource {
		full[k] = 7
	}
	partial := map[string]int64{}
	for k, v := range full {
		if k != "backlog_packets" {
			partial[k] = v
		}
	}
	for name, tins := range map[string][]map[string]int64{"every figure": {full, full, full}, "no packets waiting": {partial, partial, partial}} {
		out := map[string]any{}
		fillTins(out, &QdiscState{Kind: "cake", Opts: Opts{"diffserv": 0}, Cake: &CakeStats{Tins: tins}})
		statuscheck.Check(t, reg.Object(q.ShaperPath), out)
		want := 3
		if name != "every figure" {
			want = 0
		}
		if got := len(out["tin-backlog-packets"].([]any)); got != want {
			t.Errorf("%s: tin-backlog-packets has %d entries, want %d", name, got, want)
		}
		if got := len(out["tin-packets"].([]any)); got != 3 {
			t.Errorf("%s: tin-packets has %d entries, want 3", name, got)
		}
	}
}

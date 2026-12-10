package netdev

import (
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// A-4113: a listing of more than a few rows leaves rate-history out; a short one keeps it.
func TestLongListingsLeaveOutRateHistory(t *testing.T) {
	rows := func(n int) []recon.RowStatus {
		out := make([]recon.RowStatus, n)
		for i := range out {
			out[i].Status = map[string]any{"rx-rate": uint64(1), "rate-history": []map[string]uint64{{"rx": 1}}}
		}
		return out
	}
	short := rows(listingHistoryRows)
	leaveOutRateHistory(short)
	for _, r := range short {
		if _, ok := r.Status["rate-history"]; !ok {
			t.Fatal("a short listing lost its history")
		}
	}
	long := rows(listingHistoryRows + 1)
	leaveOutRateHistory(long)
	for _, r := range long {
		if _, ok := r.Status["rate-history"]; ok {
			t.Fatal("a long listing kept its history")
		}
		if r.Status["rx-rate"] != uint64(1) {
			t.Fatal("the rate went with it")
		}
	}
}

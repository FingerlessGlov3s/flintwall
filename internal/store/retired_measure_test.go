package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Measurement, run by hand: FW_MEASURE=1 go test -run TestMeasureRetiredReason. Each
// token request asks RetiredReason once; this times it as the set grows.
func TestMeasureRetiredReason(t *testing.T) {
	if os.Getenv("FW_MEASURE") == "" {
		t.Skip("measurement, set FW_MEASURE=1")
	}
	s, err := OpenSecrets(t.TempDir(), KeyFile{Path: filepath.Join(t.TempDir(), "master.key")}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	var probe string
	for _, n := range []int{10, 100, 1000} {
		for len(s.RetiredSet()) < n {
			ref, err := s.Put([]byte("x"))
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Retire(ref, RetiredRevoked); err != nil {
				t.Fatal(err)
			}
			probe = ref
		}
		const asks = 2000
		t0 := time.Now()
		for i := 0; i < asks; i++ {
			s.RetiredReason(probe)
		}
		per := time.Since(t0) / asks
		allocs := testing.AllocsPerRun(100, func() { s.RetiredReason(probe) })
		t.Logf("%d retired: %v and %.0f allocations a token request", n, per, allocs)
	}
}

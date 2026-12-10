package netdev

import (
	"errors"
	"testing"
)

func TestWGSnapshotReadsOnceForAPass(t *testing.T) {
	reads := 0
	s := newWGSnapshot(func() (map[string]WGDevice, error) {
		reads++
		return map[string]WGDevice{"wg0": {}}, nil
	})
	for i := 0; i < 900; i++ {
		if d, err := s.get(); err != nil || len(d) != 1 {
			t.Fatalf("get %d: %v, %v", i, d, err)
		}
	}
	if reads != 1 {
		t.Errorf("%d reads for 900 peers, want 1", reads)
	}
	// An error is the pass's answer too, not 900 more tries against a kernel that just failed.
	fails := 0
	e := newWGSnapshot(func() (map[string]WGDevice, error) { fails++; return nil, errBoom })
	for i := 0; i < 5; i++ {
		if _, err := e.get(); !errors.Is(err, errBoom) {
			t.Errorf("err %v", err)
		}
	}
	if fails != 1 {
		t.Errorf("%d reads after a failure, want 1", fails)
	}
	// A new pass is a new snapshot, so it reads again.
	again := newWGSnapshot(func() (map[string]WGDevice, error) { reads++; return nil, nil })
	again.get()
	if reads != 2 {
		t.Errorf("a second pass did not read: %d", reads)
	}
}

//go:build linux

package netdev

import "testing"

// A run's way-out lookups share one netlink handle, opened with the run and closed at its end.
// Linux only (a route socket); listed for the lab with the move-back measurements.
func TestWayOutSharesOneNetlinkHandle(t *testing.T) {
	w := newWayOut()
	if w.h == nil {
		t.Fatal("no shared handle: every lookup would open a socket of its own")
	}
	w.close()
}

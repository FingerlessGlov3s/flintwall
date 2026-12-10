//go:build linux

package ppp

import (
	"net"
	"testing"
)

// The discovery frame is built from a six-byte hardware address, and an interface with none
// (a tunnel of IP packets) or a short one is refused with an error, not a panic. The control is a
// six-byte address, which is built.
func TestPADIFrameNeedsAnEthernetAddress(t *testing.T) {
	uniq := make([]byte, 8)
	f, err := padiFrame(net.HardwareAddr{0x02, 0, 0, 0, 0, 1}, uniq)
	if err != nil || len(f) != 20+14+8 {
		t.Fatalf("a six-byte address: %d bytes, %v", len(f), err)
	}
	for _, hw := range []net.HardwareAddr{nil, {1, 2, 3, 4}, make(net.HardwareAddr, 8)} {
		if f, err := padiFrame(hw, uniq); err == nil {
			t.Errorf("a %d-byte address built a frame of %d bytes", len(hw), len(f))
		}
	}
}

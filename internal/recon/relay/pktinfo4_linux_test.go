//go:build linux

package relay

import (
	"encoding/binary"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TestPktinfoIndex4 reads the index from a real control message layout: the interface index first,
// then the two addresses. The controls are another message type and a short one.
func TestPktinfoIndex4(t *testing.T) {
	msg := func(level, typ int32, data []byte) []byte {
		b := make([]byte, unix.CmsgSpace(len(data)))
		h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
		h.Level, h.Type = level, typ
		h.SetLen(unix.CmsgLen(len(data)))
		copy(b[unix.CmsgLen(0):], data)
		return b
	}
	pi := make([]byte, unix.SizeofInet4Pktinfo)
	binary.NativeEndian.PutUint32(pi[0:4], 7)
	copy(pi[4:8], []byte{192, 0, 2, 1})
	if got := pktinfoIndex4(msg(unix.IPPROTO_IP, unix.IP_PKTINFO, pi)); got != 7 {
		t.Errorf("index %d, want 7", got)
	}
	if got := pktinfoIndex4(msg(unix.IPPROTO_IPV6, unix.IPV6_PKTINFO, pi)); got != 0 {
		t.Errorf("another family's message gave %d", got)
	}
	if got := pktinfoIndex4(msg(unix.IPPROTO_IP, unix.IP_PKTINFO, pi[:4])); got != 0 {
		t.Errorf("a short message gave %d", got)
	}
	if got := pktinfoIndex4(nil); got != 0 {
		t.Errorf("no message gave %d", got)
	}
}

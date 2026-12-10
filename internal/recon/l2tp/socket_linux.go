//go:build linux

package l2tp

import (
	"encoding/binary"
	"net/netip"
	"os"
	"unsafe"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/recon/kroute"
)

const (
	afPPPoX      = 24 // AF_PPPOX
	pxProtoOL2TP = 1  // PX_PROTO_OL2TP
	// SOL_PPPOL2TP and its options, linux/if_pppol2tp.h.
	solPPPoL2TP     = 273
	pppol2tpRecvSeq = 2
	pppol2tpSendSeq = 3
)

// pppol2tpSocket makes the PPPoL2TP socket pppd's plugin takes, connected to a session the
// kernel already has: struct sockaddr_pppol2tp, packed, with no pid and no fd, as the tunnel's
// socket is the kernel's own (linux/if_pppox.h). It's built by hand, as the build has no cgo.
func pppol2tpSocket(tid, sid, ptid, psid uint16, sendSeq, recvSeq bool) (*os.File, error) {
	fd, err := unix.Socket(afPPPoX, unix.SOCK_DGRAM, pxProtoOL2TP)
	if err != nil {
		return nil, err
	}
	var sa [38]byte
	binary.NativeEndian.PutUint16(sa[0:], afPPPoX)
	binary.NativeEndian.PutUint32(sa[2:], pxProtoOL2TP)
	binary.NativeEndian.PutUint32(sa[6:], 0)           // pid
	binary.NativeEndian.PutUint32(sa[10:], 0xffffffff) // fd -1
	// sa[14:30] is struct sockaddr_in, unused with no fd.
	binary.NativeEndian.PutUint16(sa[30:], tid)
	binary.NativeEndian.PutUint16(sa[32:], sid)
	binary.NativeEndian.PutUint16(sa[34:], ptid)
	binary.NativeEndian.PutUint16(sa[36:], psid)
	if _, _, e := unix.Syscall(unix.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&sa[0])), uintptr(len(sa))); e != 0 {
		unix.Close(fd)
		return nil, e
	}
	// Sequencing is the session's, set on this socket, as pppd's plugin only sets it on a socket
	// it makes itself: given one, its options were taken and nothing went on the wire, measured.
	for _, o := range []struct {
		on  bool
		opt int
	}{{sendSeq, pppol2tpSendSeq}, {recvSeq, pppol2tpRecvSeq}} {
		if o.on {
			if err := unix.SetsockoptInt(fd, solPPPoL2TP, o.opt, 1); err != nil {
				unix.Close(fd)
				return nil, err
			}
		}
	}
	return os.NewFile(uintptr(fd), "pppol2tp"), nil
}

func sockaddrAddrPort(sa unix.Sockaddr) (netip.AddrPort, bool) {
	switch s := sa.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(s.Addr), uint16(s.Port)), true
	case *unix.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(s.Addr), uint16(s.Port)), true
	}
	return netip.AddrPort{}, false
}

// HostRoute says whether the kernel has a host route to an address in any table, which is what
// an underlay route is.
func HostRoute(dst netip.Addr) bool {
	fam := unix.AF_INET
	if dst.Is6() {
		fam = unix.AF_INET6
	}
	dst = dst.Unmap()
	if dst.Is6() {
		fam = unix.AF_INET6
	}
	// Only a route to exactly this host is looked at in full: the others are not parsed (ROUTE-DUMPS-1).
	routes, err := kroute.Dump(fam, 0, 0, func(m []byte) bool {
		return int(m[1]) == dst.BitLen() && kroute.Dst(m, fam).Addr() == dst
	})
	return err == nil && len(routes) > 0
}

// UnderlayReady says whether an attempt to dst may dial: its host route is in, and for a strict
// underlay so is the rule `iif lo to dst` that keeps this box's own packets to the server in the
// client's table (A-751). Without the rule, the first packets would follow main's default.
func UnderlayReady(dst netip.Addr, strict bool) bool {
	if !HostRoute(dst) {
		return false
	}
	if !strict {
		return true
	}
	fam := netlink.FAMILY_V4
	if dst.Is6() {
		fam = netlink.FAMILY_V6
	}
	rules, err := netlink.RuleList(fam)
	if err != nil {
		return false
	}
	for _, r := range rules {
		if r.Dst == nil || r.IifName != "lo" {
			continue
		}
		ones, bits := r.Dst.Mask.Size()
		if ones == bits && r.Dst.IP.Equal(dst.AsSlice()) {
			return true
		}
	}
	return false
}

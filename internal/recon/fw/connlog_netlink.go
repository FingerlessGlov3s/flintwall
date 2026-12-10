package fw

import "encoding/binary"

// The connection log's sockets are opened and configured by the core (connlog_linux.go) and read by
// flintwall-connlog (A-765). What the core needs of netlink for that, with no system calls, so it's
// built anywhere.

// Netlink and NFLOG numbers, from linux/netlink.h, nfnetlink.h and nfnetlink_log.h.
const (
	nlmsgHdrLen    = 16
	nfnlSubsysULOG = 4
	nlmsgAlignTo   = 4
	// nflogHeaderNeeds is what the log group copies of a packet: every header a record reads, IPv6
	// extension headers included (A-757).
	nflogHeaderNeeds = 256
)

// netlinkMessages calls fn with each message's type, flags and payload in a datagram, as the kernel
// packs them. It allocates nothing.
func netlinkMessages(b []byte, fn func(typ, flags uint16, payload []byte)) {
	for len(b) >= nlmsgHdrLen {
		l := int(binary.NativeEndian.Uint32(b[0:4]))
		if l < nlmsgHdrLen || l > len(b) {
			return
		}
		fn(binary.NativeEndian.Uint16(b[4:6]), binary.NativeEndian.Uint16(b[6:8]), b[nlmsgHdrLen:l])
		a := (l + nlmsgAlignTo - 1) &^ (nlmsgAlignTo - 1)
		if a >= len(b) {
			return
		}
		b = b[a:]
	}
}

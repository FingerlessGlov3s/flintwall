//go:build linux

package traffic

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The ring: a TPACKET_V3 receive ring of cooked packets (SOCK_DGRAM), so the network header starts every
// packet on any link type. The kernel untags VLANs before taps, so the tag comes from the aux data.
// The layouts are the kernel's (linux/if_packet.h); a block is read only while its status says the
// kernel is done with it, and every offset in it is checked against the block's own length, because
// the kernel fills it but this process is the one that must not trust a number it did not check.
const (
	blockSize = 1 << 20
	blockNr   = 4
	frameSize = 2048
	snapLen   = 128
	retireMS  = 60

	tpStatusUser      = 1
	tpStatusVLANValid = 1 << 4

	solPacket          = 263
	packetVersion      = 10
	packetRxRing       = 5
	packetStatistics   = 6
	packetIgnoreOutgo  = 23 // PACKET_IGNORE_OUTGOING, not used: traffic wants both directions
	tpacketV3          = 2
	packetOutgoing     = 4
	blockHdrSize       = 48
	pktHdrMinSize      = 48
	sockaddrLLOffset   = 48
	sockaddrLLPkttype  = 10
	sockaddrLLProtocol = 2
)

type ringSource struct {
	fd      int
	ring    []byte
	next    int
	dropped atomic.Int64
	closed  bool
}

type tpacketReq3 struct {
	BlockSize, BlockNr, FrameSize, FrameNr, RetireBlkTov, SizeofPriv, FeatureReqWord uint32
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// beforeBind is called between making the socket and binding it, for the test that shows nothing
// from another interface is queued in that time.
var beforeBind func()

// OpenSource opens a ring on the interface.
func OpenSource(sp Spec) (Source, error) {
	ifc, err := net.InterfaceByName(sp.Interface)
	if err != nil {
		return nil, fmt.Errorf("E-TRAFFIC-1: there is no interface %s", sp.Interface)
	}
	// Protocol 0: the socket receives nothing until it is bound, and the bind below gives the protocol,
	// so no packet from another interface is queued before it is on the one asked for.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("a packet socket can't be opened (it needs CAP_NET_RAW): %v", err)
	}
	fail := func(what string, err error) (Source, error) {
		unix.Close(fd)
		return nil, fmt.Errorf("%s: %v", what, err)
	}
	if err := unix.SetsockoptInt(fd, solPacket, packetVersion, tpacketV3); err != nil {
		return fail("TPACKET_V3 isn't available", err)
	}
	req := tpacketReq3{BlockSize: blockSize, BlockNr: blockNr, FrameSize: frameSize, FrameNr: blockSize / frameSize * blockNr, RetireBlkTov: retireMS}
	if _, _, e := unix.Syscall6(unix.SYS_SETSOCKOPT, uintptr(fd), solPacket, packetRxRing, uintptr(unsafe.Pointer(&req)), unsafe.Sizeof(req), 0); e != 0 {
		return fail("the receive ring can't be made", e)
	}
	// Only the first snapLen bytes of each packet are wanted: the headers, never the payload.
	prog := []unix.SockFilter{{Code: 0x06, K: snapLen}}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		return fail("the snap length can't be set", err)
	}
	ring, err := unix.Mmap(fd, 0, blockSize*blockNr, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fail("the ring can't be mapped", err)
	}
	if beforeBind != nil {
		beforeBind()
	}
	sa := &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifc.Index}
	if err := unix.Bind(fd, sa); err != nil {
		unix.Munmap(ring)
		return fail("the socket can't be bound to "+sp.Interface, err)
	}
	return &ringSource{fd: fd, ring: ring}, nil
}

func (r *ringSource) Poll(deliver func(Raw)) error {
	if r.closed {
		return errors.New("the ring is closed")
	}
	block := r.ring[r.next*blockSize : (r.next+1)*blockSize]
	status := (*uint32)(unsafe.Pointer(&block[8]))
	if atomic.LoadUint32(status)&tpStatusUser == 0 {
		fds := []unix.PollFd{{Fd: int32(r.fd), Events: unix.POLLIN}}
		if _, err := unix.Poll(fds, 200); err != nil && err != unix.EINTR {
			return err
		}
		if atomic.LoadUint32(status)&tpStatusUser == 0 {
			r.readStats()
			return nil
		}
	}
	r.readBlock(block, deliver)
	atomic.StoreUint32(status, 0) // back to the kernel
	r.next = (r.next + 1) % blockNr
	r.readStats()
	return nil
}

func (r *ringSource) readBlock(b []byte, deliver func(Raw)) {
	num := int(binary.NativeEndian.Uint32(b[12:16]))
	off := int(binary.NativeEndian.Uint32(b[16:20]))
	blkLen := int(binary.NativeEndian.Uint32(b[20:24]))
	if blkLen > len(b) || blkLen < blockHdrSize {
		return
	}
	for i := 0; i < num; i++ {
		if off < blockHdrSize || off+pktHdrMinSize+16 > blkLen {
			return
		}
		h := b[off:]
		next := int(binary.NativeEndian.Uint32(h[0:4]))
		snap := int(binary.NativeEndian.Uint32(h[12:16]))
		wire := int(binary.NativeEndian.Uint32(h[16:20]))
		st := binary.NativeEndian.Uint32(h[20:24])
		mac := int(binary.NativeEndian.Uint16(h[24:26]))
		vlan := -1
		if st&tpStatusVLANValid != 0 {
			vlan = int(binary.NativeEndian.Uint32(h[32:36]) & 0x0fff)
		}
		pkttype := h[sockaddrLLOffset+sockaddrLLPkttype]
		proto := binary.BigEndian.Uint16(h[sockaddrLLOffset+sockaddrLLProtocol:])
		if mac >= 0 && mac+snap <= len(h) && snap >= 0 {
			dir := DirRX
			if pkttype == packetOutgoing {
				dir = DirTX
			}
			deliver(Raw{Ether: proto, Data: h[mac : mac+snap], VLAN: vlan, WireLen: wire, Dir: dir})
		}
		if next == 0 {
			return
		}
		off += next
	}
}

func (r *ringSource) readStats() {
	var st [3]uint32 // tp_packets, tp_drops, tp_freeze_q_cnt
	l := uint32(unsafe.Sizeof(st))
	if _, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(r.fd), solPacket, packetStatistics, uintptr(unsafe.Pointer(&st)), uintptr(unsafe.Pointer(&l)), 0); e == 0 {
		r.dropped.Add(int64(st[1]))
	}
}

func (r *ringSource) Dropped() int64 { return r.dropped.Swap(0) }

func (r *ringSource) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	unix.Munmap(r.ring)
	return unix.Close(r.fd)
}

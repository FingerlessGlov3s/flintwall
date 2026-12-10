//go:build linux

package netdev

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/mdlayher/netlink"
	"github.com/ti-mo/conntrack"
	"github.com/ti-mo/netfilter"
	"golang.org/x/sys/unix"
)

// The flush reads the kernel's connection table one flow at a time (A-2073): the library's
// dump returns the whole table as one slice, 512 bytes a flow measured, so about half a gigabyte at a
// million flows on a box that is busy failing over. This walker decodes and tests each message as it
// arrives, and the caller keeps only the flows it will end.

// Netlink numbers of the conntrack dump request (nfnetlink_conntrack.h): the message type
// IPCTNL_MSG_CT_GET, and the status filter attributes CTA_STATUS and CTA_STATUS_MASK.
const (
	ctMsgGet      = 1
	ctaStatusAttr = 3
	ctaStatusMask = 19
)

// walkInfo is what a walk of the table saw, which the run's result says when it is not clean.
type walkInfo struct {
	// Seen is the number of flows the kernel sent and the walk decoded.
	Seen int
	// Interrupted is the kernel's flag that the table changed under the dump (NLM_F_DUMP_INTR): the
	// walk may have missed flows or seen one twice.
	Interrupted bool
	// Skipped is the number of flows the walk could not decode, which were left as they are.
	Skipped int
	// SkipErr is the first of them.
	SkipErr error
}

// ctConn is the part of a conntrack connection the flush uses.
type ctConn interface {
	// Walk visits the table's flows, source-NATed ones only when srcNATOnly (a kernel that is older
	// than 5.15 ignores that, and the caller's own test still holds), in the order the kernel sends
	// them, until visit says stop. A flow that cannot be decoded is counted and the walk goes on.
	Walk(srcNATOnly bool, visit func(conntrack.Flow) bool) (walkInfo, error)
	Delete(f conntrack.Flow) error
	// Count is the number of flows the table holds now, or 0 when it can't be read: for progress only.
	Count() int
}

// ctReal is a conntrack connection for deletes, and a netlink socket of its own for each walk, so
// the walk's replies are never mixed with a delete's acknowledgement.
type ctReal struct{ *conntrack.Conn }

func (ctReal) Count() int {
	b, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count")
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

func (ctReal) Walk(srcNATOnly bool, visit func(conntrack.Flow) bool) (walkInfo, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return walkInfo{}, fmt.Errorf("netlink: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return walkInfo{}, fmt.Errorf("netlink: %w", err)
	}
	// A dump that stops coming is an error, not a wait for ever.
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 30}); err != nil {
		return walkInfo{}, fmt.Errorf("netlink: %w", err)
	}
	req, err := dumpRequest(srcNATOnly)
	if err != nil {
		return walkInfo{}, err
	}
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return walkInfo{}, fmt.Errorf("conntrack dump request: %w", err)
	}
	buf := make([]byte, 1<<17)
	return readWalk(func() ([]byte, error) {
		for {
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EAGAIN) {
				return nil, errors.New("no answer from the kernel for 30 seconds")
			}
			if err != nil {
				return nil, err
			}
			return buf[:n], nil
		}
	}, visit)
}

// dumpRequest is the request for a dump of the table, both families, source-NATed flows only when
// asked.
func dumpRequest(srcNATOnly bool) ([]byte, error) {
	var attrs []netfilter.Attribute
	if srcNATOnly {
		st := uint32(conntrack.StatusSrcNAT)
		attrs = []netfilter.Attribute{
			{Type: ctaStatusAttr, Data: netfilter.Uint32Bytes(st), NetByteOrder: true},
			{Type: ctaStatusMask, Data: netfilter.Uint32Bytes(st), NetByteOrder: true},
		}
	}
	m, err := netfilter.MarshalNetlink(netfilter.Header{
		SubsystemID: netfilter.NFSubsysCTNetlink,
		MessageType: ctMsgGet,
		Family:      netfilter.ProtoUnspec, // both IPv4 and IPv6
		Flags:       netlink.Request | netlink.Dump,
	}, attrs)
	if err != nil {
		return nil, err
	}
	m.Header.Length = uint32(16 + len(m.Data))
	m.Header.Sequence = 1
	return m.MarshalBinary()
}

// readWalk visits the flows of a dump as its datagrams arrive from recv, one message at a time, and
// ends at the kernel's done message. The done message carries the kernel's flag that the table changed
// under the dump, which a reader that stops at it without looking would lose.
func readWalk(recv func() ([]byte, error), visit func(conntrack.Flow) bool) (walkInfo, error) {
	var info walkInfo
	for {
		b, err := recv()
		if err != nil {
			if errors.Is(err, unix.ENOBUFS) {
				return info, fmt.Errorf("the kernel dropped messages of the connection table dump, as the reader fell behind (ENOBUFS) after %d flows: %w", info.Seen, err)
			}
			return info, fmt.Errorf("conntrack dump after %d flows: %w", info.Seen, err)
		}
		for len(b) >= 16 {
			n := int(binary.NativeEndian.Uint32(b))
			if n < 16 || n > len(b) {
				return info, fmt.Errorf("conntrack dump after %d flows: a message of length %d in a datagram of %d", info.Seen, n, len(b))
			}
			// The kernel pads each message to four bytes; its length field does not count the padding.
			an := min((n+3)&^3, len(b))
			var m netlink.Message
			if err := m.UnmarshalBinary(b[:an]); err != nil {
				return info, fmt.Errorf("conntrack dump after %d flows: %w", info.Seen, err)
			}
			b = b[an:]
			if m.Header.Flags&netlink.DumpInterrupted != 0 {
				info.Interrupted = true
			}
			switch m.Header.Type {
			case netlink.Done:
				if len(m.Data) >= 4 {
					if e := int32(binary.NativeEndian.Uint32(m.Data)); e < 0 {
						return info, fmt.Errorf("conntrack dump ended after %d flows: %w", info.Seen, unix.Errno(-e))
					}
				}
				return info, nil
			case netlink.Error:
				e := int32(0)
				if len(m.Data) >= 4 {
					e = int32(binary.NativeEndian.Uint32(m.Data))
				}
				return info, fmt.Errorf("conntrack dump after %d flows: %w", info.Seen, unix.Errno(-e))
			}
			var ev conntrack.Event
			if err := ev.Unmarshal(m); err != nil || ev.Flow == nil {
				if err == nil {
					err = errors.New("no flow in the message")
				}
				info.Skipped++
				if info.SkipErr == nil {
					info.SkipErr = err
				}
				continue
			}
			info.Seen++
			if !visit(*ev.Flow) {
				return info, nil
			}
		}
	}
}

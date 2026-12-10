//go:build linux

package fw

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/kaddr"
	"flintwall.org/flintwall/internal/compile/nft"
)

// isolate starts a command in a new, empty network namespace.
func isolate(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
}

func readWorld() (World, error) {
	w := World{MTU: map[string]int{}, Parent: map[string]string{}, Kind: map[string]string{}, Addrs: map[string][]IfAddr{}}
	links, err := netlink.LinkList()
	if err != nil {
		return w, err
	}
	byIndex := map[int]string{}
	for _, l := range links {
		a := l.Attrs()
		w.MTU[a.Name] = a.MTU
		w.Kind[a.Name] = l.Type()
		byIndex[a.Index] = a.Name
	}
	for _, l := range links {
		a := l.Attrs()
		if a.ParentIndex != 0 {
			w.Parent[a.Name] = byIndex[a.ParentIndex]
		}
	}
	if w.Addrs, err = kaddr.ReadAll(); err != nil {
		return w, err
	}
	return w, nil
}

// routeTo asks the kernel which interface reaches an address.
func routeTo(a netip.Addr) string {
	rs, err := netlink.RouteGet(net.IP(a.AsSlice()))
	if err != nil || len(rs) == 0 || rs[0].LinkIndex == 0 {
		return ""
	}
	l, err := netlink.LinkByIndex(rs[0].LinkIndex)
	if err != nil {
		return ""
	}
	return l.Attrs().Name
}

// RouteLookup asks for a route with a mark and an input interface, for the simulator.
func RouteLookup(dst, src netip.Addr, mark uint32, iif string) (dev string, gw netip.Addr, err error) {
	opts := &netlink.RouteGetOptions{Mark: mark, Iif: iif}
	if src.IsValid() && iif != "" {
		opts.SrcAddr = net.IP(src.AsSlice())
	}
	rs, err := netlink.RouteGetWithOptions(net.IP(dst.AsSlice()), opts)
	if err != nil {
		return "", netip.Addr{}, err
	}
	if len(rs) == 0 {
		return "", netip.Addr{}, errors.New("no route")
	}
	if rs[0].LinkIndex != 0 {
		if l, e := netlink.LinkByIndex(rs[0].LinkIndex); e == nil {
			dev = l.Attrs().Name
		}
	}
	if g, ok := netip.AddrFromSlice(rs[0].Gw); ok {
		gw = g.Unmap()
	}
	return dev, gw, nil
}

// RouteTypeLookup is the type the kernel's route lookup gives an address, for the simulator's fib type. The kernel's own
// fib type reads the local table (IPv4), so a route that is a blackhole, unreachable or prohibited reads as unicast
// there; for IPv6 those three are not known to read so, and are left unknown rather than guessed.
func RouteTypeLookup(dst netip.Addr, mark uint32, iif string) string {
	rs, err := netlink.RouteGetWithOptions(net.IP(dst.AsSlice()), &netlink.RouteGetOptions{Mark: mark, Iif: iif})
	if errors.Is(err, unix.ENETUNREACH) && dst.Is4() {
		return "unicast" // no route at all: fib's type is the default, unicast
	}
	if err != nil || len(rs) == 0 {
		return ""
	}
	switch rs[0].Type {
	case unix.RTN_LOCAL:
		return "local"
	case unix.RTN_BROADCAST:
		return "broadcast"
	case unix.RTN_MULTICAST:
		return "multicast"
	case unix.RTN_ANYCAST:
		return "anycast"
	case unix.RTN_UNICAST:
		return "unicast"
	case unix.RTN_BLACKHOLE, unix.RTN_UNREACHABLE, unix.RTN_PROHIBIT, unix.RTN_THROW:
		if dst.Is4() {
			return "unicast"
		}
	}
	return ""
}

const (
	nfnlMsgBatchBegin = 0x10
	nfnlMsgBatchEnd   = 0x11
	nfnlSubsysNFT     = 0x0a
	nftSetElemEnd     = 1
	nfInet            = 1
	// maxPerMessage is the spike's rule 4: an oversized message once said it succeeded and loaded
	// almost nothing.
	maxPerMessage = 1500
)

type batch struct {
	b   []byte
	seq uint32
}

func (r *batch) align() {
	for len(r.b)%4 != 0 {
		r.b = append(r.b, 0)
	}
}

func (r *batch) attrStr(t uint16, s string) {
	r.b = binary.NativeEndian.AppendUint16(r.b, uint16(4+len(s)+1))
	r.b = binary.NativeEndian.AppendUint16(r.b, t)
	r.b = append(r.b, s...)
	r.b = append(r.b, 0)
	r.align()
}

func (r *batch) begin(typ, flags uint16, family uint8, resID uint16) int {
	off := len(r.b)
	r.seq++
	r.b = binary.NativeEndian.AppendUint32(r.b, 0)
	r.b = binary.NativeEndian.AppendUint16(r.b, typ)
	r.b = binary.NativeEndian.AppendUint16(r.b, flags)
	r.b = binary.NativeEndian.AppendUint32(r.b, r.seq)
	r.b = binary.NativeEndian.AppendUint32(r.b, 0)
	r.b = append(r.b, family, 0)
	r.b = binary.BigEndian.AppendUint16(r.b, resID)
	return off
}

func (r *batch) finish(off int) { binary.NativeEndian.PutUint32(r.b[off:], uint32(len(r.b)-off)) }

type elem struct {
	key []byte
	end bool
}

// keyBytes writes an address in its family's width.
func keyBytes(a netip.Addr) []byte {
	if a.Is4() {
		b := a.As4()
		return b[:]
	}
	b := a.As16()
	return b[:]
}

// elems turns ranges into an interval set's elements: a start, and an end one past the last, which
// a range to the top of the address space doesn't have.
func elems(rs []nft.Range) []elem {
	out := make([]elem, 0, len(rs)*2)
	for _, r := range rs {
		out = append(out, elem{key: keyBytes(r.First)})
		if n := r.Last.Next(); n.IsValid() {
			out = append(out, elem{key: keyBytes(n), end: true})
		}
	}
	return out
}

func (r *batch) elemMsg(typ uint16, set string, es []elem) {
	const flags = unix.NLM_F_REQUEST | unix.NLM_F_ACK
	off := r.begin(nfnlSubsysNFT<<8|typ, flags, nfInet, 0)
	r.attrStr(unix.NFTA_SET_ELEM_LIST_TABLE, nft.Table)
	r.attrStr(unix.NFTA_SET_ELEM_LIST_SET, set)
	listOff := len(r.b)
	r.b = append(r.b, 0, 0, 0, 0)
	for i, e := range es {
		itemOff := len(r.b)
		r.b = binary.NativeEndian.AppendUint16(r.b, 0)
		r.b = binary.NativeEndian.AppendUint16(r.b, uint16(i+1)|unix.NLA_F_NESTED)
		if e.end {
			r.b = binary.NativeEndian.AppendUint16(r.b, 8)
			r.b = binary.NativeEndian.AppendUint16(r.b, unix.NFTA_SET_ELEM_FLAGS)
			r.b = binary.BigEndian.AppendUint32(r.b, nftSetElemEnd)
		}
		r.b = binary.NativeEndian.AppendUint16(r.b, uint16(8+len(e.key)))
		r.b = binary.NativeEndian.AppendUint16(r.b, unix.NFTA_SET_ELEM_KEY|unix.NLA_F_NESTED)
		r.b = binary.NativeEndian.AppendUint16(r.b, uint16(4+len(e.key)))
		r.b = binary.NativeEndian.AppendUint16(r.b, unix.NFTA_DATA_VALUE)
		r.b = append(r.b, e.key...)
		r.align()
		binary.NativeEndian.PutUint16(r.b[itemOff:], uint16(len(r.b)-itemOff))
	}
	binary.NativeEndian.PutUint16(r.b[listOff:], uint16(len(r.b)-listOff))
	binary.NativeEndian.PutUint16(r.b[listOff+2:], unix.NFTA_SET_ELEM_LIST_ELEMENTS|unix.NLA_F_NESTED)
	r.finish(off)
}

// sendSets is one transaction over every change, in ascending order, split across messages.
func (s *Firewall) sendSets(changes []setChange) error {
	if len(changes) == 0 {
		return nil
	}
	r := &batch{b: make([]byte, 0, 1<<16)}
	off := r.begin(nfnlMsgBatchBegin, unix.NLM_F_REQUEST, 0, nfnlSubsysNFT)
	r.finish(off)
	for _, c := range changes {
		if c.Flush {
			// A delete of set elements with no list flushes the set.
			off := r.begin(nfnlSubsysNFT<<8|unix.NFT_MSG_DELSETELEM, unix.NLM_F_REQUEST|unix.NLM_F_ACK, nfInet, 0)
			r.attrStr(unix.NFTA_SET_ELEM_LIST_TABLE, nft.Table)
			r.attrStr(unix.NFTA_SET_ELEM_LIST_SET, c.Set)
			r.finish(off)
		}
		push := func(typ uint16, es []elem) {
			for len(es) > 0 {
				n := min(maxPerMessage, len(es))
				// Never split a start from its end, or nft's listing of a half-sent range would be
				// one thing and the kernel another, if the message after it failed.
				if n < len(es) && es[n].end {
					n--
				}
				r.elemMsg(typ, c.Set, es[:n])
				es = es[n:]
			}
		}
		push(unix.NFT_MSG_DELSETELEM, elems(c.Del))
		push(unix.NFT_MSG_NEWSETELEM, elems(c.Add))
	}
	end := r.begin(nfnlMsgBatchEnd, unix.NLM_F_REQUEST, 0, nfnlSubsysNFT)
	r.finish(end)

	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, len(r.b)+1<<20); err != nil {
		return err
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 1<<24); err != nil {
		return err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	if err := unix.Sendto(fd, r.b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("sendto: %w", err)
	}
	// One ack per message, except the batch markers. The first failure is the answer.
	tv := unix.NsecToTimeval(int64(30 * time.Second))
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	want := int(r.seq) - 2
	buf := make([]byte, 1<<16)
	for want > 0 {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return fmt.Errorf("recv: %w", err)
		}
		p := buf[:n]
		for len(p) >= 16 {
			l := int(binary.NativeEndian.Uint32(p))
			if l < 16 || l > len(p) {
				break
			}
			if binary.NativeEndian.Uint16(p[4:]) == unix.NLMSG_ERROR {
				if e := int32(binary.NativeEndian.Uint32(p[16:])); e != 0 {
					return unix.Errno(-e)
				}
				want--
			}
			p = p[min((l+3)&^3, len(p)):]
		}
	}
	return nil
}

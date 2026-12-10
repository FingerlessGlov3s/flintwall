//go:build linux

package netdev

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// Addresses are written in rtnetlink's own form, as the netlink library has no prefix route
// metric and no protocol, and reads neither back (A-195). What it did write is written the same.

const (
	ifaRtPriority = 9
	ifaProto      = 11
)

// sendAddr adds or replaces one address. A lifetime of forever is no cache info at all, as the
// library sent it, which the kernel takes as forever.
func sendAddr(flags int, d *AddrSpec, index int) error {
	p, err := netip.ParsePrefix(d.Addr)
	if err != nil {
		return err
	}
	fam := unix.AF_INET
	if p.Addr().Is6() {
		fam = unix.AF_INET6
	}
	req := nl.NewNetlinkRequest(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_ACK|flags)
	msg := nl.NewIfAddrmsg(fam)
	msg.Index = uint32(index)
	msg.Prefixlen = uint8(p.Bits())
	if d.PeerLen != 0 && d.Peer != "" {
		msg.Prefixlen = uint8(d.PeerLen) // with a peer, the length is the peer's
	}
	msg.Scope = uint8(d.Scope)
	req.AddData(msg)
	local := addrBytes(p.Addr())
	peer := local
	if a, err := netip.ParseAddr(d.Peer); err == nil {
		peer = addrBytes(a)
	}
	req.AddData(nl.NewRtAttr(unix.IFA_LOCAL, local))
	req.AddData(nl.NewRtAttr(unix.IFA_ADDRESS, peer))
	if fam == unix.AF_INET {
		bc := d.Broadcast
		if bc == "auto" {
			bc = autoBroadcast(d)
		}
		if a, err := netip.ParseAddr(bc); err == nil {
			req.AddData(nl.NewRtAttr(unix.IFA_BROADCAST, addrBytes(a)))
		}
		if d.Label != "" {
			req.AddData(nl.NewRtAttr(unix.IFA_LABEL, nl.ZeroTerminated(d.Label)))
		}
	}
	var fl uint32
	for _, f := range []struct {
		on  bool
		bit uint32
	}{{d.NoPrefixRoute, ifaNoPrefixRoute}, {d.NoDAD, ifaNoDAD}, {d.Optimistic, ifaOptimistic}, {d.Home, ifaHome}, {d.MngTmp, ifaMngTmpAddr}, {d.AutoJn, ifaMcAutoJoin}} {
		if f.on {
			fl |= f.bit
		}
	}
	msg.Flags = uint8(fl & 0xff)
	req.AddData(nl.NewRtAttr(unix.IFA_FLAGS, u32(int64(fl))))
	if d.Preferred >= 0 || d.Valid >= 0 {
		life := func(v int64) uint32 {
			if v < 0 {
				return 0xffffffff
			}
			return uint32(v)
		}
		ci := make([]byte, 16)
		binary.NativeEndian.PutUint32(ci[0:], life(d.Preferred))
		binary.NativeEndian.PutUint32(ci[4:], life(d.Valid))
		req.AddData(nl.NewRtAttr(unix.IFA_CACHEINFO, ci))
	}
	if d.Metric != 0 {
		req.AddData(nl.NewRtAttr(ifaRtPriority, u32(int64(d.Metric))))
	}
	if d.Proto != 0 {
		req.AddData(nl.NewRtAttr(ifaProto, []byte{d.Proto}))
	}
	_, err = req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// ifaProtoKernelLL is IFAPROT_KERNEL_LL, the protocol of a link-local address the kernel made.
const ifaProtoKernelLL = 3 // IFAPROT_KERNEL_LL, from if_addr.h: 1 is loopback and 2 a router advertisement

type addrExtra struct {
	metric uint32
	proto  uint8
}

// readAddrExtras reads what the library leaves out of each address, by its key.
func readAddrExtras(links map[string]LinkInfo) (map[string]addrExtra, error) {
	byIndex := map[uint32]string{}
	for n, l := range links {
		byIndex[uint32(l.Index)] = n
	}
	var msgs [][]byte
	var err error
	for try := 0; try < 5; try++ {
		req := nl.NewNetlinkRequest(unix.RTM_GETADDR, unix.NLM_F_DUMP)
		req.AddData(nl.NewIfAddrmsg(unix.AF_UNSPEC))
		msgs, err = req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWADDR)
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("reading addresses: %w", err)
	}
	out := map[string]addrExtra{}
	for _, m := range msgs {
		if len(m) < 8 {
			continue
		}
		plen := int(m[1])
		name, ok := byIndex[binary.NativeEndian.Uint32(m[4:8])]
		if !ok {
			continue
		}
		attrs, err := nl.ParseRouteAttr(m[8:])
		if err != nil {
			continue
		}
		var local, addr netip.Addr
		var x addrExtra
		for _, a := range attrs {
			switch a.Attr.Type {
			case unix.IFA_LOCAL:
				local, _ = netip.AddrFromSlice(a.Value)
			case unix.IFA_ADDRESS:
				addr, _ = netip.AddrFromSlice(a.Value)
			case ifaRtPriority:
				x.metric = nativeU32(a.Value)
			case ifaProto:
				if len(a.Value) > 0 {
					x.proto = a.Value[0]
				}
			}
		}
		plen = extraPrefixLen(local, addr, plen)
		if !local.IsValid() {
			local = addr
		}
		if local.IsValid() {
			out[addrKey(netip.PrefixFrom(local, plen).String(), name)] = x
		}
	}
	return out, nil
}

//go:build linux

package netdev

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/recon/ifcache"
	"flintwall.org/flintwall/internal/state"
)

// raSolicitEvery is how often an interface that wants a router and has none asks for one.
var raSolicitEvery = 10 * time.Second

// listenRA hears every router advertisement the box receives, as the kernel's own processing does,
// whatever accept_ra_defrtr says, and tells send when the default one gives changes or runs out
// (A-1750). Only advertisements with a hop limit of 255 from a link-local source are taken, as RFC 4861
// requires, so nothing routed in counts.
//
// The socket is opened again, with a growing wait, until it opens, and an option that does not take is a
// failed open: with no receive timeout the loop would only see an expired lifetime when another
// advertisement arrived.
func (k *Kernel) listenRA(ctx context.Context, send func(state.Change)) {
	k.keepListening(ctx, send, sleepCtx, k.serveRA)
}

// sleepCtx waits d, and says whether ctx is still live.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// openRASocket is the raw ICMPv6 socket the listener reads, with every option it relies on set.
func openRASocket() (int, error) {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMPV6)
	if err != nil {
		return -1, err
	}
	var filt unix.ICMPv6Filter
	for i := range filt.Data {
		filt.Data[i] = 0xffffffff
	}
	filt.Data[134>>5] &^= 1 << (134 & 31)
	for what, set := range map[string]func() error{
		"the ICMPv6 filter":     func() error { return unix.SetsockoptICMPv6Filter(fd, unix.SOL_ICMPV6, unix.ICMPV6_FILTER, &filt) },
		"packet info":           func() error { return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1) },
		"the hop limit":         func() error { return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVHOPLIMIT, 1) },
		"the receive time-out": func() error { return unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}) },
	} {
		if err := set(); err != nil {
			unix.Close(fd)
			return -1, fmt.Errorf("setting %s: %w", what, err)
		}
	}
	return fd, nil
}

// serveRA opens the socket and reads it until ctx ends. It returns the error of an open that failed.
func (k *Kernel) serveRA(ctx context.Context, send func(state.Change), up func()) error {
	fd, err := openRASocket()
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	up()
	buf := make([]byte, 2048)
	oob := make([]byte, 256)
	// pending are the interfaces whose change waits for its gate to open, so a flood of new
	// sources asks for one pass a second, and the last change in it is not lost (A-2011).
	pending := map[string]bool{}
	names := ifcache.Cache{}
	for ctx.Err() == nil {
		now := k.now()
		if k.ra.expire(now) {
			send(state.Change{What: "a router advertisement's default lifetime ran out"})
		}
		for iface := range pending {
			if k.ra.gate.Allow(iface, now, raPassEvery) {
				delete(pending, iface)
				send(state.Change{What: "router advertisement on " + iface})
			}
		}
		for _, iface := range k.ra.toSolicit(now, raSolicitEvery) {
			solicitRouter(iface)
		}
		n, oobn, _, from, err := unix.Recvmsg(fd, buf, oob, 0)
		if err != nil {
			continue
		}
		sa, ok := from.(*unix.SockaddrInet6)
		if !ok || n < 16 || buf[0] != 134 || buf[1] != 0 {
			continue
		}
		ifindex, hops := 0, -1
		cms, _ := unix.ParseSocketControlMessage(oob[:oobn])
		for _, cm := range cms {
			if cm.Header.Level != unix.IPPROTO_IPV6 {
				continue
			}
			switch cm.Header.Type {
			case unix.IPV6_PKTINFO:
				if len(cm.Data) >= 20 {
					ifindex = int(binary.NativeEndian.Uint32(cm.Data[16:20]))
				}
			case unix.IPV6_HOPLIMIT:
				if len(cm.Data) >= 4 {
					hops = int(binary.NativeEndian.Uint32(cm.Data[:4]))
				}
			}
		}
		src := netip.AddrFrom16(sa.Addr)
		if hops != 255 || ifindex == 0 || !src.IsLinkLocalUnicast() {
			continue
		}
		// Only an interface that asked for a router is listened on (A-2011): anything else costs
		// a lookup and nothing more.
		name, ok := names.Name(ifindex, now)
		if !ok || !k.ra.isWanted(name) || names.Own(ifindex, src, now) {
			continue
		}
		r := parseRA(buf[:n], src, k.now())
		if k.ra.hear(name, r) {
			if k.ra.gate.Allow(name, now, raPassEvery) {
				send(state.Change{What: "router advertisement on " + name})
			} else {
				pending[name] = true
			}
		}
	}
	return nil
}

// solicitRouter sends one router solicitation on an interface, to all routers, with a hop limit of 255.
// A failure is no matter: the next try, or the router's own advertisements, do as well.
func solicitRouter(iface string) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return
	}
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMPV6)
	if err != nil {
		return
	}
	defer unix.Close(fd)
	unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_HOPS, 255)
	unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_IF, ifi.Index)
	to := &unix.SockaddrInet6{ZoneId: uint32(ifi.Index)}
	copy(to.Addr[:], net.ParseIP("ff02::2").To16())
	// Type 133, code 0, the checksum the kernel fills in, and four reserved bytes.
	_ = unix.Sendto(fd, []byte{133, 0, 0, 0, 0, 0, 0, 0}, 0, to)
}

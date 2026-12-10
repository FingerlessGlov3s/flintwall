//go:build linux

package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/dhcpwire"
	"flintwall.org/flintwall/internal/recon/kroute"
	"flintwall.org/flintwall/internal/recon/linkread"
)

// addrKeeper holds the last read of the links that worked: a failed read is not an empty answer
// (one failed or interrupted dump must not make every relay wait, restart and drop its routes).
var addrKeeper linkread.Keeper[map[string][]netip.Prefix]

func readAddrs() map[string][]netip.Prefix {
	out, _ := addrKeeper.Read("links and addresses", nil, readAddrsDump)
	return out
}

// readAddrsDump is a variable so a test can make the kernel read fail.
var readAddrsDump = readAddrsOnce

// readAddrsOnce reads every link and every address in two whole dumps; any failure of either is
// an error, never a link with no addresses.
func readAddrsOnce() (map[string][]netip.Prefix, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	addrs, err := netlink.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	out := map[string][]netip.Prefix{}
	names := map[int]string{}
	for _, l := range links {
		names[l.Attrs().Index] = l.Attrs().Name
		out[l.Attrs().Name] = nil
	}
	for _, a := range addrs {
		name := names[a.LinkIndex]
		if name == "" || a.IPNet == nil {
			continue
		}
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			ones, _ := a.Mask.Size()
			out[name] = append(out[name], netip.PrefixFrom(ip.Unmap(), ones))
		}
	}
	return out, nil
}

// udpSocket opens a UDP socket bound to an address and port, to a device if one's named, with
// address reuse so it can sit beside Kea's own sockets on other interfaces.
func udpSocket(family int, addr netip.Addr, port int, device string) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		c.Control(func(fd uintptr) {
			unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
			unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1)
			if device != "" {
				serr = unix.BindToDevice(int(fd), device)
			}
			if family == 6 {
				unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
			}
		})
		return serr
	}}
	network := "udp4"
	if family == 6 {
		network = "udp6"
	}
	pc, err := lc.ListenPacket(context.Background(), network, netip.AddrPortFrom(addr, uint16(port)).String())
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

func ifaceAddr4(iface string) netip.Addr {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return netip.Addr{}
	}
	addrs, _ := ifi.Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap().Is4() {
				return ip.Unmap()
			}
		}
	}
	return netip.Addr{}
}

// sourceToward is the address the kernel would send from to reach a. For link-selection, giaddr
// has to be an address the server can reach.
func sourceToward(a netip.Addr) netip.Addr {
	rs, err := netlink.RouteGet(a.AsSlice())
	if err != nil || len(rs) == 0 {
		return netip.Addr{}
	}
	ip, _ := netip.AddrFromSlice(rs[0].Src)
	return ip.Unmap()
}

func run4(ctx context.Context, m Model, c *Counters, log *slog.Logger, ready chan<- error) error {
	ifi, err := net.InterfaceByName(m.Iface)
	if err != nil {
		ready <- err
		return err
	}
	giaddr := m.Local
	if m.LinkSel && len(m.Servers) > 0 {
		if src := sourceToward(m.Servers[0]); src.IsValid() {
			giaddr = src
		}
	}
	// Clients' broadcasts and unicasts on the interface, and replies to them out of it.
	down, err := udpSocket(4, netip.IPv4Unspecified(), dhcpwire.ServerPort4, m.Iface)
	if err != nil {
		ready <- err
		return err
	}
	defer down.Close()
	// Servers' replies come to giaddr, from wherever they are.
	up, err := udpSocket(4, giaddr, dhcpwire.ServerPort4, "")
	if err != nil {
		ready <- err
		return err
	}
	defer up.Close()
	// Where each reply came in, which a source address can't be trusted to say (A-825). Without
	// it no reply could be checked, so the relay doesn't start.
	upRaw, err := up.SyscallConn()
	if err == nil {
		upRaw.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1) })
	}
	if err != nil {
		ready <- err
		return err
	}
	raw, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		ready <- err
		return err
	}
	defer unix.Close(raw)
	c.mu.Lock()
	c.Listening = []string{"0.0.0.0:67 on " + m.Iface, giaddr.String() + ":67"}
	c.mu.Unlock()
	ready <- nil
	go func() {
		<-ctx.Done()
		down.Close()
		up.Close()
	}()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		oob := make([]byte, 256)
		for ctx.Err() == nil {
			n, oobn, _, src, err := up.ReadMsgUDPAddrPort(buf, oob)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			in := pktinfoIndex4(oob[:oobn])
			if clientRequest4(buf[:n], in, ifi.Index) {
				guard(c, log, m.Name, func() { request4(m, c, giaddr, buf[:n], up) })
				continue
			}
			guard(c, log, m.Name, func() { reply4(m, c, log, giaddr, buf[:n], src, in, down, raw, ifi) })
		}
	}()
	buf := make([]byte, 4096)
	for ctx.Err() == nil {
		n, _, err := down.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			continue
		}
		guard(c, log, m.Name, func() { request4(m, c, giaddr, buf[:n], up) })
	}
	wg.Wait()
	return nil
}

// agentInfo is this relay's option 82.
func agentInfo(m Model, giaddr netip.Addr) ([]byte, error) {
	var subs []dhcpwire.Sub
	if m.CircuitID != nil {
		subs = append(subs, dhcpwire.Sub{Code: 1, Data: m.CircuitID})
	}
	if m.RemoteID != nil {
		subs = append(subs, dhcpwire.Sub{Code: 2, Data: m.RemoteID})
	}
	if m.LinkSel {
		a := m.Local.As4()
		subs = append(subs, dhcpwire.Sub{Code: 5, Data: a[:]})
	}
	if m.ServerID {
		a := giaddr.As4()
		if m.LinkSel {
			a = m.Local.As4()
		}
		subs = append(subs, dhcpwire.Sub{Code: 11, Data: a[:]})
	}
	return dhcpwire.AgentInfo(subs)
}

func request4(m Model, c *Counters, giaddr netip.Addr, b []byte, up *net.UDPConn) {
	msg, err := dhcpwire.Parse(b)
	if err != nil || msg.Op != 1 {
		c.Malformed.Add(1)
		return
	}
	if int(msg.Hops) >= m.MaxHops {
		c.Hops.Add(1)
		return
	}
	// A request that names a giaddr is a relay's, and a client can say any address there; the server
	// would answer it. Only a segment said to have relays below gets it through.
	if msg.GIAddr.IsValid() && !msg.GIAddr.IsUnspecified() && !m.AllowDownstream {
		c.Downstream.Add(1)
		return
	}
	msg.Hops++
	_, had := msg.Get(82)
	add := m.AddInfo
	if had && msg.Cookie {
		switch m.Policy {
		case "drop":
			c.AgentInfo.Add(1)
			return
		case "keep":
			add = false
		case "replace":
			msg.Remove(82)
		}
	}
	if !msg.GIAddr.IsValid() || msg.GIAddr.IsUnspecified() {
		msg.GIAddr = giaddr
	}
	if add && msg.Cookie {
		info, err := agentInfo(m, giaddr)
		if err != nil {
			// Forwarding without it would skip the policy the relay is set to apply.
			c.AgentInfo.Add(1)
			return
		}
		if len(info) > 0 {
			msg.Add(82, info)
		}
	}
	out := msg.Marshal()
	sent := false
	for _, srv := range m.Servers {
		if _, err := up.WriteToUDPAddrPort(out, netip.AddrPortFrom(srv, dhcpwire.ServerPort4)); err != nil {
			c.Send.Add(1)
			continue
		}
		sent = true
	}
	if sent {
		c.Requests.Add(1)
		c.note(true, "")
	}
}

func reply4(m Model, c *Counters, log *slog.Logger, giaddr netip.Addr, b []byte, src netip.AddrPort, in int, down *net.UDPConn, raw int, ifi *net.Interface) {
	from := src.Addr().Unmap()
	known := false
	for _, s := range m.Servers {
		if s == from {
			known = true
		}
	}
	if !known {
		c.Unknown.Add(1)
		return
	}
	// A server's address is only believed on the interface the kernel's route to it leaves by
	// (A-825): anywhere else it is forged, or a routing mistake, and the operator hears of it.
	if want := routeIndex(from); wrongInterface4(in, want) {
		c.WrongIface.Add(1)
		c.raise(log, "refused-reply", "a DHCP relay refused a reply that came in where no server of it is",
			"relay", m.Name, "from", from.String(), "came-in-on", in, "route-to-it-leaves-by", want)
		return
	}
	msg, err := dhcpwire.Parse(b)
	if err != nil || msg.Op != 2 {
		c.Malformed.Add(1)
		return
	}
	if msg.GIAddr != giaddr {
		// For another relay of this box, or a stale one: not ours to deliver.
		c.Malformed.Add(1)
		return
	}
	if info, ok := msg.Get(82); ok && m.AddInfo {
		subs, err := dhcpwire.ParseAgentInfo(info)
		if err != nil && m.CircuitID != nil {
			// The check can't be made, so the reply is not this relay's to deliver.
			c.AgentInfo.Add(1)
			return
		}
		if err == nil && m.CircuitID != nil {
			match := false
			for _, s := range subs {
				if s.Code == 1 && bytes.Equal(s.Data, m.CircuitID) {
					match = true
				}
			}
			if !match {
				c.AgentInfo.Add(1)
				return
			}
		}
	}
	// RFC 3046: the relay takes its option off before the client sees the reply.
	msg.Remove(82)
	out := msg.Marshal()
	bcast := netip.AddrFrom4([4]byte{255, 255, 255, 255})
	var dst netip.Addr
	switch {
	case msg.Type() == 6: // a NAK is always broadcast, as the client may have no address
		dst = bcast
	case msg.CIAddr.IsValid() && !msg.CIAddr.IsUnspecified():
		dst = msg.CIAddr
	case msg.Broadcast() || !msg.YIAddr.IsValid() || msg.YIAddr.IsUnspecified():
		dst = bcast
	}
	if dst.IsValid() {
		if _, err := down.WriteToUDPAddrPort(out, netip.AddrPortFrom(dst, dhcpwire.ClientPort4)); err != nil {
			c.Send.Add(1)
			return
		}
	} else {
		// No address to send to yet: the frame goes to the client's MAC, to the address it's
		// being given, as RFC 2131 asks.
		var mac [8]byte
		copy(mac[:], msg.CHAddr[:6])
		// The frame's source is the interface's own address. With none, as on an interface whose
		// giaddr is set by hand to an address elsewhere, or one that lost its address while the relay
		// ran, there's no source to send from: the reply is dropped, counted and raised, and the
		// client asks again (A-804).
		src := ifaceAddr4(m.Iface)
		pkt, err := dhcpwire.IPv4UDP(src, msg.YIAddr, dhcpwire.ServerPort4, dhcpwire.ClientPort4, out)
		if err != nil {
			c.NoAddr.Add(1)
			c.raise(log, "no-address", "a DHCP relay dropped a reply: its interface has no IPv4 address to send it to the client from",
				"relay", m.Name, "interface", m.Iface, "client", net.HardwareAddr(msg.CHAddr[:6]).String(), "offered", msg.YIAddr.String())
			return
		}
		to := &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_IP), Ifindex: ifi.Index, Halen: 6, Addr: mac}
		if err := unix.Sendto(raw, pkt, 0, to); err != nil {
			c.Send.Add(1)
			return
		}
	}
	c.Replies.Add(1)
	c.note(false, from.String())
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

var allRelays = netip.MustParseAddr("ff02::1:2")

func run6(ctx context.Context, m Model, c *Counters, log *slog.Logger, rt *routes, ready chan<- error) error {
	ifi, err := net.InterfaceByName(m.Iface)
	if err != nil {
		ready <- err
		return err
	}
	down, err := udpSocket(6, netip.IPv6Unspecified(), dhcpwire.ServerPort6, m.Iface)
	if err != nil {
		ready <- err
		return err
	}
	defer down.Close()
	if err := joinGroup(down, ifi.Index); err != nil {
		ready <- err
		return err
	}
	// The source the servers reply to: the address toward the first server, when it is one a
	// socket with no device can bind.
	upAddr := upSource6(m.Servers, sourceToward)
	up, err := udpSocket(6, upAddr, dhcpwire.ServerPort6, "")
	if err != nil && upAddr.IsValid() && !upAddr.IsUnspecified() && errors.Is(err, syscall.EADDRNOTAVAIL) {
		// The address was picked and went (or is still tentative): the relay does not fail the
		// apply for an address that is not there yet; the kernel picks the source when it sends.
		log.Warn("the source toward the server can't be bound yet, binding the wildcard", "address", upAddr, "err", err)
		up, err = udpSocket(6, netip.IPv6Unspecified(), dhcpwire.ServerPort6, "")
	}
	if err != nil {
		ready <- err
		return err
	}
	defer up.Close()
	// Not a member of the clients' group, so not delivered its messages (the kernel hands a socket the
	// groups the host joined on the interface unless this is off).
	if raw, err := up.SyscallConn(); err == nil {
		raw.Control(func(fd uintptr) { unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_ALL, 0) })
	}
	var upIdx int
	if m.Upstream != "" {
		if u, err := net.InterfaceByName(m.Upstream); err == nil {
			upIdx = u.Index
		}
	}
	if upIdx > 0 {
		// A multicast server beyond link scope goes out of the upstream interface, which only the
		// socket's multicast interface says: the kernel ignores a scope id there.
		if raw, err := up.SyscallConn(); err == nil {
			raw.Control(func(fd uintptr) { unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_IF, upIdx) })
		}
	}
	// Where each reply came in, which a source address can't be trusted to say (A-804). Without it
	// no reply could be checked, so the relay doesn't start.
	upRaw, err := up.SyscallConn()
	if err == nil {
		upRaw.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1) })
	}
	if err != nil {
		ready <- err
		return err
	}
	macs := newMACCache()
	var waiters atomic.Int64
	if m.ClientLL {
		go macs.watch(ctx, ifi.Index, log)
	}
	c.mu.Lock()
	c.Listening = []string{"[::]:547 on " + m.Iface + ", with ff02::1:2", "[" + upAddr.String() + "]:547"}
	c.mu.Unlock()
	ready <- nil
	go func() {
		<-ctx.Done()
		down.Close()
		up.Close()
	}()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 65536)
		oob := make([]byte, 256)
		for ctx.Err() == nil {
			n, oobn, _, src, err := up.ReadMsgUDPAddrPort(buf, oob)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			a := arrival{From: src.Addr().Unmap().WithZone(""), Ifindex: pktinfoIndex(oob[:oobn])}
			if clientMessage6(buf[:n], a, ifi.Index) {
				continue
			}
			guard(c, log, m.Name, func() { reply6(m, c, log, buf[:n], a, upIdx, down, ifi, rt) })
		}
	}()
	buf := make([]byte, 65536)
	for ctx.Err() == nil {
		n, src, err := down.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			continue
		}
		// A client whose MAC isn't known yet is given a few milliseconds for it to be learned, in a
		// goroutine of its own and a bounded number of them, so a flood of requests the packet filter
		// cannot see cannot hold up the loop. Past the bound the request goes at once, with
		// no option 79.
		if m.ClientLL && n > 0 && buf[0] != dhcpwire.RelayForw6 {
			if _, known := macs.get(src.Addr(), xidOf(buf[:n])); !known && waiters.Add(1) <= maxMACWaiters {
				pkt := append([]byte(nil), buf[:n]...)
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer waiters.Add(-1)
					macs.await(src.Addr(), xidOf(pkt))
					guard(c, log, m.Name, func() { request6(m, c, pkt, src, up, upIdx, macs) })
				}()
				continue
			} else if !known {
				waiters.Add(-1)
			}
		}
		guard(c, log, m.Name, func() { request6(m, c, buf[:n], src, up, upIdx, macs) })
	}
	wg.Wait()
	return nil
}

func joinGroup(conn *net.UDPConn, ifindex int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	raw.Control(func(fd uintptr) {
		mreq := &unix.IPv6Mreq{Interface: uint32(ifindex)}
		copy(mreq.Multiaddr[:], allRelays.AsSlice())
		serr = unix.SetsockoptIPv6Mreq(int(fd), unix.IPPROTO_IPV6, unix.IPV6_JOIN_GROUP, mreq)
		unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_LOOP, 0)
	})
	return serr
}

func request6(m Model, c *Counters, b []byte, src netip.AddrPort, up *net.UDPConn, upIdx int, macs *macCache) {
	if len(b) < 4 {
		c.Malformed.Add(1)
		return
	}
	hops := byte(0)
	switch b[0] {
	case dhcpwire.Advertise6, dhcpwire.Reply6, dhcpwire.Reconfigure6, dhcpwire.RelayRepl6:
		// Only servers send these: not a client's to relay.
		c.Malformed.Add(1)
		return
	case dhcpwire.RelayForw6:
		// A Relay-Forward on the clients' interface is a relay's, and a client can write one with any link
		// address, so the server would pick its subnet from it (A-3045). Only a segment said to have
		// relays below gets it through.
		if !m.AllowDownstream {
			c.Downstream.Add(1)
			return
		}
		in, err := dhcpwire.ParseRelay6(b)
		if err != nil {
			c.Malformed.Add(1)
			return
		}
		// Compared before it is stored: the count is a byte, and 255 plus one is 0.
		if n := int(in.Hops) + 1; n >= m.MaxHops || n > 255 {
			c.Hops.Add(1)
			return
		}
		hops = in.Hops + 1
	}
	if int(hops) >= m.MaxHops {
		c.Hops.Add(1)
		return
	}
	peer := src.Addr()
	fw := &dhcpwire.Relay6{Type: dhcpwire.RelayForw6, Hops: hops, LinkAddr: m.Local, PeerAddr: peer.WithZone("")}
	if b[0] == dhcpwire.RelayForw6 {
		// RFC 8415 18.3.1: a relay below set the link address; this one's is unspecified unless
		// it has one of its own on the link.
		fw.LinkAddr = m.Local
	}
	fw.Options = append(fw.Options, dhcpwire.Opt6{Code: dhcpwire.OptRelayMsg, Data: append([]byte(nil), b...)})
	if m.InterfaceID != nil {
		fw.Options = append(fw.Options, dhcpwire.Opt6{Code: dhcpwire.OptInterfaceID, Data: m.InterfaceID})
	}
	if m.RemoteID != nil {
		d := binary.BigEndian.AppendUint32(nil, m.RemoteEnt)
		fw.Options = append(fw.Options, dhcpwire.Opt6{Code: dhcpwire.OptRemoteID, Data: append(d, m.RemoteID...)})
	}
	if m.Subscriber != nil {
		fw.Options = append(fw.Options, dhcpwire.Opt6{Code: dhcpwire.OptSubscriber, Data: m.Subscriber})
	}
	if m.ClientLL && b[0] != dhcpwire.RelayForw6 {
		if mac, ok := macs.get(peer, xidOf(b)); ok {
			fw.Options = append(fw.Options, dhcpwire.Opt6{Code: dhcpwire.OptClientLL, Data: append([]byte{0, 1}, mac...)})
		}
	}
	out := fw.Marshal()
	sent := false
	for _, srv := range m.Servers {
		dst := netip.AddrPortFrom(srv, dhcpwire.ServerPort6)
		if (srv.IsMulticast() || srv.IsLinkLocalUnicast()) && upIdx > 0 {
			dst = netip.AddrPortFrom(srv.WithZone(fmt.Sprint(upIdx)), dhcpwire.ServerPort6)
		}
		if _, err := up.WriteToUDPAddrPort(out, dst); err != nil {
			c.Send.Add(1)
			continue
		}
		sent = true
	}
	if sent {
		c.Requests.Add(1)
		c.note(true, "")
	}
}

func reply6(m Model, c *Counters, log *slog.Logger, b []byte, a arrival, upIdx int, down *net.UDPConn, ifi *net.Interface, rt *routes) {
	env := replyEnv{Expect: routeIndex, Upstream: upIdx, Link: ifacePrefixes(m.Iface)}
	out, v, why := checkReply6(m, b, a, env)
	switch v {
	case accepted:
	case dropUnknown:
		c.Unknown.Add(1)
		return
	case dropWrongIface:
		// A server's address where no server is can only be forged, or a routing mistake: either
		// way the operator hears of it.
		c.WrongIface.Add(1)
		c.raise(log, "refused-reply", "a DHCPv6 relay refused a Relay-Reply that came in where no server of it is", "relay", m.Name, "why", why)
		return
	case dropHops:
		c.Hops.Add(1)
		return
	default:
		c.Malformed.Add(1)
		return
	}
	dst := netip.AddrPortFrom(out.Peer.WithZone(fmt.Sprint(ifi.Index)), out.Port)
	if _, err := down.WriteToUDPAddrPort(out.Inner, dst); err != nil {
		c.Send.Add(1)
		return
	}
	if m.RoutePD && out.Inner[0] == dhcpwire.Reply6 && len(dhcpwire.Delegations(out.Inner)) > 0 {
		var own []netip.Prefix
		for _, ps := range readAddrs() {
			own = append(own, ps...)
		}
		applyDelegations(m, c, log, out.Inner, out.Peer, own, rt)
	}
	c.Replies.Add(1)
	c.note(false, a.From.String())
}

// pktinfoIndex is the interface a datagram came in on, from its IPV6_PKTINFO: 0 if it has none.
func pktinfoIndex(oob []byte) int {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return 0
	}
	for _, cm := range msgs {
		if cm.Header.Level == unix.IPPROTO_IPV6 && cm.Header.Type == unix.IPV6_PKTINFO && len(cm.Data) >= unix.SizeofInet6Pktinfo {
			return int(binary.NativeEndian.Uint32(cm.Data[16:20]))
		}
	}
	return 0
}

// pktinfoIndex4 is the interface a datagram came in on, from its IP_PKTINFO (struct in_pktinfo,
// whose first field is the index): 0 if it has none.
func pktinfoIndex4(oob []byte) int {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return 0
	}
	for _, cm := range msgs {
		if cm.Header.Level == unix.IPPROTO_IP && cm.Header.Type == unix.IP_PKTINFO && len(cm.Data) >= unix.SizeofInet4Pktinfo {
			return int(binary.NativeEndian.Uint32(cm.Data[0:4]))
		}
	}
	return 0
}

// routeIndex is the interface the kernel's route to a leaves by: 0 if there's none.
func routeIndex(a netip.Addr) int {
	rs, err := netlink.RouteGet(a.AsSlice())
	if err != nil || len(rs) == 0 {
		return 0
	}
	return rs[0].LinkIndex
}

// ifacePrefixes is an interface's addresses now.
func ifacePrefixes(iface string) []netip.Prefix {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil
	}
	addrs, _ := ifi.Addrs()
	var out []netip.Prefix
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				ones, _ := n.Mask.Size()
				out = append(out, netip.PrefixFrom(ip.Unmap(), ones))
			}
		}
	}
	return out
}

// maxMACWaiters is how many requests wait for a client's MAC at once.
const maxMACWaiters = 64

// macCache learns clients' MACs from the frames they send to port 547, for option 79: a UDP
// socket doesn't see the link layer. A MAC is kept for the frame's own transaction, the source
// address and the 24-bit transaction id together, so a frame is matched to the request it carried
// and a MAC seen for an earlier message of that address is never believed for a later one.
type macCache struct {
	mu sync.Mutex
	m  map[macKey]macEntry
}

// macKey is a client message: its source address and its transaction id.
type macKey struct {
	addr netip.Addr
	xid  [3]byte
}

// macEntry is what was seen for a message. Two different MACs for one message make it disputed for
// good: a device on the link can send a frame with another client's source address, and its MAC
// must not go into that client's request as option 79. A disputed message gets no option
// 79, which a server treats as a client of unknown link-layer address. A dispute never ends by a
// later frame, and a forged frame for an earlier message has another transaction id, so it is
// never what a later request is given.
type macEntry struct {
	mac      []byte
	at       time.Time
	disputed bool
}

// macCacheMax bounds the table, and the oldest entry goes for a new one beyond it.
const macCacheMax = 4096

func newMACCache() *macCache { return &macCache{m: map[macKey]macEntry{}} }

// learn records the MAC of a frame from src carrying the transaction id xid. The same message from
// a second MAC disputes it.
func (c *macCache) learn(src netip.Addr, xid [3]byte, mac []byte, now time.Time) {
	k := macKey{src.WithZone(""), xid}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[k]
	switch {
	case ok && !bytes.Equal(e.mac, mac):
		e.disputed = true
		e.at = now
	case ok:
		e.at = now
	default:
		if len(c.m) >= macCacheMax {
			var oldest macKey
			var at time.Time
			found := false
			for a, x := range c.m {
				if !found || x.at.Before(at) {
					oldest, at, found = a, x.at, true
				}
			}
			delete(c.m, oldest)
		}
		e = macEntry{mac: append([]byte(nil), mac...), at: now}
	}
	c.m[k] = e
}

// get is a look at what is known now. It never waits: the receive loop calls it. A disputed
// message has no answer.
func (c *macCache) get(a netip.Addr, xid [3]byte) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[macKey{a.WithZone(""), xid}]
	if !ok || e.disputed {
		return nil, false
	}
	return e.mac, true
}

// xidOf is a client message's transaction id: bytes 1 to 3.
func xidOf(b []byte) (x [3]byte) {
	if len(b) >= 4 {
		copy(x[:], b[1:4])
	}
	return x
}

// macWait is how long a request waits for the frame that shows its client's MAC, which the packet
// socket may deliver a moment after the UDP socket delivers the request.
const macWait = 10 * time.Millisecond

// await is get that waits up to macWait for the address to be learned. It is for a goroutine of
// its own, never the receive loop.
func (c *macCache) await(a netip.Addr, xid [3]byte) ([]byte, bool) {
	for i := 0; i < 5; i++ {
		if mac, ok := c.get(a, xid); ok {
			return mac, true
		}
		time.Sleep(macWait / 5)
	}
	return c.get(a, xid)
}

// filter6 passes IPv6 UDP to port 547 with no extension headers.
var filter6 = []unix.SockFilter{
	{Code: 0x30, K: 6},                // ldb [6]
	{Code: 0x15, Jt: 0, Jf: 3, K: 17}, // jeq #17
	{Code: 0x28, K: 42},               // ldh [42]
	{Code: 0x15, Jt: 0, Jf: 1, K: 547},
	{Code: 0x06, K: 0xffff},
	{Code: 0x06, K: 0},
}

func (c *macCache) watch(ctx context.Context, ifindex int, log *slog.Logger) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_IPV6)))
	if err != nil {
		log.Warn("the DHCPv6 relay can't see clients' MACs, so sends no option 79", "error", err)
		return
	}
	defer unix.Close(fd)
	prog := unix.SockFprog{Len: uint16(len(filter6)), Filter: &filter6[0]}
	unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog)
	unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_IPV6), Ifindex: ifindex})
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1})
	buf := make([]byte, 128)
	for ctx.Err() == nil {
		n, from, err := unix.Recvfrom(fd, buf, unix.MSG_TRUNC)
		if err != nil || n < 52 {
			continue
		}
		if buf[48] == dhcpwire.RelayForw6 {
			continue // a relay's message carries no client's transaction
		}
		ll, ok := from.(*unix.SockaddrLinklayer)
		if !ok || ll.Halen != 6 {
			continue
		}
		src := netip.AddrFrom16([16]byte(buf[8:24]))
		c.learn(src, xidOf(buf[48:52]), ll.Addr[:6], time.Now())
	}
}

// rtprotDHCP is the kernel's protocol number for routes from DHCP.
const rtprotDHCP = 16

// kernelInstall adds or takes away a delegated prefix's route, with the kernel's dhcp protocol. It
// refuses anything that isn't a prefix, which would otherwise be a route with no destination: the
// default route.
func kernelInstall(p netip.Prefix, via netip.Addr, iface string, add bool) error {
	if !p.IsValid() || !p.Addr().Is6() || p.Bits() == 0 {
		return fmt.Errorf("%v isn't a prefix a delegation can have", p)
	}
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return err
	}
	rt := &netlink.Route{LinkIndex: link.Attrs().Index, Dst: &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), 128)},
		Gw: via.WithZone("").AsSlice(), Protocol: rtprotDHCP, Family: unix.AF_INET6}
	if add {
		return netlink.RouteReplace(rt)
	}
	return netlink.RouteDel(rt)
}

// kernelConflict says why a delegated prefix can't have a route: the main table already has one to
// it of another protocol, which a replace would overwrite.
func kernelConflict(p netip.Prefix) error {
	p = p.Masked()
	rs, err := kroute.Dump(unix.AF_INET6, unix.RT_TABLE_MAIN, 0, func(m []byte) bool {
		return int(m[1]) == p.Bits() && kroute.Dst(m, unix.AF_INET6) == p
	})
	if err != nil {
		return err
	}
	for _, m := range rs {
		if int(m[5]) != rtprotDHCP {
			return fmt.Errorf("%s: the main table has a route to it already, of protocol %d", p, m[5])
		}
	}
	return nil
}

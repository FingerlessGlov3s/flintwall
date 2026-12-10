package main

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"flintwall.org/flintwall/addons/port-mapping/wire"
)

// server holds a socket on each served address, port 5351, rather than one on the wildcard: a
// request reaches only an address of an interface that's served, so one on the WAN, or on an
// interface no instance serves, is never read (RFC 6886 3.3, RFC 6887 8.2), and an answer leaves
// from the address it was sent to. Linux sends a multicast from a socket bound to an address out
// that address's interface, so announcements go where they belong without IP_MULTICAST_IF.
type server struct {
	mu     sync.Mutex
	port   uint16
	conns  map[netip.AddrPort]*net.UDPConn
	owner  map[netip.AddrPort]string // the instance's id
	handle func(inst string, pkt []byte, src netip.Addr) []byte
	// Errors is told of a socket that couldn't be opened.
	errors func(error)
}

func newServer(port uint16, handle func(string, []byte, netip.Addr) []byte) *server {
	return &server{port: port, conns: map[netip.AddrPort]*net.UDPConn{}, owner: map[netip.AddrPort]string{}, handle: handle}
}

// sync opens a socket on each address wanted (by instance) and closes the rest.
func (s *server) sync(want map[netip.Addr]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := map[netip.AddrPort]bool{}
	for a, inst := range want {
		ap := netip.AddrPortFrom(a, s.port)
		keep[ap] = true
		if s.conns[ap] != nil {
			s.owner[ap] = inst
			continue
		}
		c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(ap))
		if err != nil {
			if s.errors != nil {
				s.errors(err)
			}
			continue
		}
		s.conns[ap], s.owner[ap] = c, inst
		go s.serve(ap, c)
	}
	for ap, c := range s.conns {
		if !keep[ap] {
			c.Close()
			delete(s.conns, ap)
			delete(s.owner, ap)
		}
	}
}

func (s *server) serve(ap netip.AddrPort, c *net.UDPConn) {
	buf := make([]byte, 1500)
	for {
		n, src, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		s.mu.Lock()
		inst := s.owner[ap]
		s.mu.Unlock()
		if reply := s.handle(inst, append([]byte{}, buf[:n]...), src.Addr()); reply != nil {
			c.WriteToUDPAddrPort(reply, src)
		}
	}
}

// close closes every socket.
func (s *server) close() { s.sync(nil) }

// announce sends each message from an instance's sockets to the all-nodes groups on the client
// port, ten times from 250 ms doubling (RFC 6886 3.2.1, RFC 6887 14.1.3): IPv4 sockets send them all
// to 224.0.0.1, link-local IPv6 sockets the PCP one to ff02::1 on their own link.
func (s *server) announce(inst string, natpmp, pcp []byte) {
	go func() {
		wait := 250 * time.Millisecond
		for i := 0; i < 10; i++ {
			s.mu.Lock()
			for ap, c := range s.conns {
				if s.owner[ap] != inst {
					continue
				}
				a := ap.Addr()
				switch {
				case a.Is4():
					to := netip.AddrPortFrom(netip.MustParseAddr("224.0.0.1"), wire.ClientPort)
					if natpmp != nil {
						c.WriteToUDPAddrPort(natpmp, to)
					}
					if pcp != nil {
						c.WriteToUDPAddrPort(pcp, to)
					}
				case a.IsLinkLocalUnicast() && pcp != nil:
					c.WriteToUDPAddrPort(pcp, netip.AddrPortFrom(netip.MustParseAddr("ff02::1").WithZone(a.Zone()), wire.ClientPort))
				}
			}
			s.mu.Unlock()
			time.Sleep(wait)
			wait *= 2
		}
	}()
}

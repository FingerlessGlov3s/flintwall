//go:build linux

package nettest

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/addons/port-mapping/table"
	"flintwall.org/flintwall/addons/port-mapping/wire"
)

// pairMapper is the instance as wire.Handle sees it, over a table, for the pair test.
type pairMapper struct{ *table.Table }

func (m pairMapper) Map(r table.Request) (table.Mapping, table.Code) {
	return m.Table.Map(r, time.Now())
}
func (m pairMapper) DeleteAll(d netip.Addr, p, n string) { m.Table.DeleteAll(d, p, n) }
func (m pairMapper) External() (netip.Addr, table.Code) {
	return netip.MustParseAddr("203.0.113.1"), table.OK
}
func (m pairMapper) Epoch() uint32  { return 1 }
func (m pairMapper) Now() time.Time { return time.Now() }

// forge sends one UDP datagram with a source address and port of the sender's choosing, as a device on
// the LAN can: a raw IPv4 packet with its own header.
func forge(t *testing.T, src, dst netip.AddrPort, payload []byte) {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		t.Fatalf("raw socket: %v", err)
	}
	defer syscall.Close(fd)
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:], src.Port())
	binary.BigEndian.PutUint16(udp[2:], dst.Port())
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], payload) // checksum 0: none, which IPv4 allows
	ip := make([]byte, 20, 20+len(udp))
	ip[0], ip[8], ip[9] = 0x45, 64, syscall.IPPROTO_UDP
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(udp)))
	s4, d4 := src.Addr().As4(), dst.Addr().As4()
	copy(ip[12:], s4[:])
	copy(ip[16:], d4[:])
	pkt := append(ip, udp...)
	var to syscall.SockaddrInet4
	copy(to.Addr[:], d4[:])
	if err := syscall.Sendto(fd, pkt, 0, &to); err != nil {
		t.Fatalf("sending the forged packet: %v", err)
	}
}

// TestNATPMPRespondersDoNotAnswerEachOther runs two NAT-PMP responders on real sockets, each on its own
// address on one host as two boxes serving one LAN are, with the product's wire handler, and sends one
// 2-byte packet whose opcode is a response (0x80) to the first with the second's address and port as its
// source. Counted over three seconds, the pair must exchange nothing past the forged packet itself: a
// response is dropped, never answered. The control is an ordinary request from a third
// address, which each answers. IPv4 alone: NAT-PMP has no IPv6.
func TestNATPMPRespondersDoNotAnswerEachOther(t *testing.T) {
	needRoot(t, "it sends a forged datagram on a raw socket")
	a, b, client := netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.3"), netip.MustParseAddr("127.0.0.9")
	var seen atomic.Int64
	serve := func(addr netip.Addr, port int) *net.UDPConn {
		c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, uint16(port))))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		tb := table.New(table.Defaults())
		go func() {
			buf := make([]byte, 1500)
			for {
				n, src, err := c.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				seen.Add(1)
				if reply := wire.Handle(pairMapper{tb}, wire.Enabled{NATPMP: true, PCP: true}, append([]byte{}, buf[:n]...), src.Addr()); reply != nil {
					c.WriteToUDPAddrPort(reply, src)
				}
			}
		}()
		return c
	}
	ca := serve(a, 5351)
	serve(b, 5351)
	// Control first: a request from a third address is answered by the first responder.
	cc, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(client, 0)), net.UDPAddrFromAddrPort(netip.AddrPortFrom(a, 5351)))
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	cc.Write([]byte{0, 0})
	cc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := cc.Read(make([]byte, 64)); err != nil || n != 12 {
		t.Fatalf("control: the request from a third address: %d bytes, %v", n, err)
	}
	_ = ca
	seen.Store(0)
	forge(t, netip.AddrPortFrom(b, 5351), netip.AddrPortFrom(a, 5351), []byte{0, 0x80})
	time.Sleep(3 * time.Second)
	t.Logf("%d datagrams reached the two responders in three seconds", seen.Load())
	if n := seen.Load(); n > 1 {
		t.Errorf("%d datagrams reached the two responders in three seconds from one forged response: they answered each other", n)
	}
	if n := seen.Load(); n < 1 {
		t.Errorf("the forged packet itself never arrived (%d): the test is not sending", n)
	}
}

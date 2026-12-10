package l2tp

// Flintwall patch 11's test: a hello the peer acks is done with. Linux only, as the package is:
// run it there with go test github.com/katalix/go-l2tp/l2tp from Flintwall's module.

import (
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-kit/kit/log"
	"golang.org/x/sys/unix"
)

func TestHelloIsAckedByAZLB(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	port := peer.LocalAddr().(*net.UDPAddr).Port
	cp, err := newL2tpControlPlane(&unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}})
	if err != nil {
		t.Fatal(err)
	}
	if err := cp.bind(); err != nil {
		t.Fatal(err)
	}
	if err := cp.connect(); err != nil {
		t.Fatal(err)
	}
	xport, err := newTransport(log.NewNopLogger(), cp, transportConfig{HelloTimeout: 200 * time.Millisecond, TxWindowSize: 4, MaxRetries: 3,
		RetryTimeout: 100 * time.Millisecond, AckTimeout: 50 * time.Millisecond, Version: ProtocolVersion2, PeerControlConnID: 42})
	if err != nil {
		t.Fatal(err)
	}
	defer xport.close()
	// The peer acks each control message with a ZLB, as an LNS does: its own Ns stays 0, its Nr
	// is the message's Ns plus one.
	hellos := make(chan struct{}, 64)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := peer.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 12 || buf[0]&0x80 == 0 || binary.BigEndian.Uint16(buf[2:4]) <= 12 {
				continue // data, or a ZLB of the transport's own
			}
			ns := binary.BigEndian.Uint16(buf[8:10])
			zlb := []byte{0xc8, 0x02, 0, 12, 0, 42, 0, 0, 0, 0, 0, 0}
			binary.BigEndian.PutUint16(zlb[10:12], ns+1)
			peer.WriteToUDP(zlb, from)
			select {
			case hellos <- struct{}{}:
			default:
			}
		}
	}()
	time.Sleep(1500 * time.Millisecond)
	if len(hellos) < 3 {
		t.Fatalf("%d hellos in 1.5 s at a 200 ms hello timeout", len(hellos))
	}
	if n := atomic.LoadUint64(&xport.retransmits); n != 0 {
		t.Errorf("%d retransmits of hellos the peer acked", n)
	}
}

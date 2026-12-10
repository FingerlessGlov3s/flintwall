package l2tp

// Flintwall patch 12's tests: a control packet from the peer, however malformed, costs at most
// itself or its tunnel. Linux only, as the package is: run with go test
// github.com/katalix/go-l2tp/l2tp from Flintwall's module (GOOS=linux, test binary on a lab VM).

import (
	"encoding/binary"
	"math/rand"
	"net"
	"testing"
	"time"

	"github.com/go-kit/kit/log"
	"golang.org/x/sys/unix"
)

// avpBytes builds an AVP by hand, from the RFC's layout and not from the library's encoder, so
// the expected bytes are independent of the code under test.
func avpBytes(mandatory bool, length int, vendor, typ uint16, payload ...byte) []byte {
	fl := uint16(length & 0x3ff)
	if mandatory {
		fl |= 0x8000
	}
	b := make([]byte, 6, 6+len(payload))
	binary.BigEndian.PutUint16(b[0:], fl)
	binary.BigEndian.PutUint16(b[2:], vendor)
	binary.BigEndian.PutUint16(b[4:], typ)
	return append(b, payload...)
}

// v2Frame wraps AVPs in an L2TPv2 control header (RFC 2661 3.1) for tunnel 42.
func v2Frame(avps ...[]byte) []byte {
	var body []byte
	for _, a := range avps {
		body = append(body, a...)
	}
	h := make([]byte, 12)
	binary.BigEndian.PutUint16(h[0:], 0xc802)
	binary.BigEndian.PutUint16(h[2:], uint16(12+len(body)))
	binary.BigEndian.PutUint16(h[4:], 42)
	return append(h, body...)
}

// sccrqType is a Message Type AVP (type 0) carrying SCCRQ (1).
func sccrqType() []byte { return avpBytes(true, 8, 0, 0, 0, 1) }

func parseNoPanic(t *testing.T, name string, b []byte) (msgs []controlMessage, err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s: parser panicked: %v (input % x)", name, r, b)
		}
	}()
	return parseMessageBuffer(b)
}

func TestAVPLengthUnderHeaderIsRefused(t *testing.T) {
	for n := 0; n < avpHeaderLen; n++ {
		for _, mandatory := range []bool{true, false} {
			// A recognised type (hello's Message Type) and an unrecognised one.
			for _, typ := range []uint16{0, 999} {
				b := v2Frame(avpBytes(mandatory, n, 0, typ, 0, 1, 0, 0))
				msgs, err := parseNoPanic(t, "length under header", b)
				if err == nil || len(msgs) != 0 {
					t.Errorf("AVP length %d mandatory=%v type=%d: got %d messages, err %v; want an error", n, mandatory, typ, len(msgs), err)
				}
			}
		}
	}
	// The same bytes direct to the AVP parser, the one the report named.
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("parseAVPBuffer panicked: %v", r)
			}
		}()
		if _, err := parseAVPBuffer([]byte{0x80, 0x00, 0, 0, 0, 0, 0, 2}); err == nil {
			t.Error("parseAVPBuffer accepted an AVP of length 0")
		}
	}()
}

// The positive control: the same frames with an honest length parse.
func TestWellFormedFramesParse(t *testing.T) {
	msgs, err := parseNoPanic(t, "control", v2Frame(sccrqType()))
	if err != nil || len(msgs) != 1 {
		t.Fatalf("a well-formed SCCRQ: %d messages, err %v", len(msgs), err)
	}
	if got := msgs[0].getType(); got != avpMsgTypeSccrq {
		t.Errorf("message type %v, want SCCRQ", got)
	}
	// An AVP of exactly the header length (no payload) is legal and not refused as short.
	if _, err := parseAVPBuffer(avpBytes(false, 6, 0, 999)); err != nil && err.Error() == "malformed AVP buffer: AVP length is shorter than the AVP header" {
		t.Error("an AVP of exactly 6 bytes was refused as too short")
	}
}

// An unrecognised AVP without the mandatory bit is ignored whole: its payload must not be read as
// the next AVP headers.
func TestUnknownOptionalAVPIsSkippedWhole(t *testing.T) {
	// Payload shaped like a Message Type AVP for STOPCCN (4): read as headers it would be found.
	trap := avpBytes(false, 6+8, 0, 999, 0x80, 0x08, 0, 0, 0, 0, 0, 4)
	frame := v2Frame(sccrqType(), trap)
	msgs, err := parseNoPanic(t, "skip", frame)
	if err != nil {
		t.Fatalf("unknown optional AVP: %v", err)
	}
	if len(msgs) != 1 || len(msgs[0].getAvps()) != 1 {
		n := 0
		if len(msgs) > 0 {
			n = len(msgs[0].getAvps())
		}
		t.Fatalf("%d messages with %d known AVPs, want 1 with 1 (the payload was read as AVPs)", len(msgs), n)
	}
	// And one that claims more than is left is malformed.
	bad := v2Frame(sccrqType(), avpBytes(false, 6+40, 0, 999, 1, 2))
	if _, err := parseNoPanic(t, "overlong", bad); err == nil {
		t.Error("an unknown AVP longer than the frame was accepted")
	}
}

// Fuzzing: random and mutated frames, in both protocol versions, never panic. Seeded, so a failure
// repeats. FuzzParseMessageBuffer runs the same under go test -fuzz.
func TestParseMessageBufferNeverPanics(t *testing.T) {
	rng := rand.New(rand.NewSource(20261118))
	seeds := [][]byte{
		v2Frame(sccrqType()),
		v2Frame(sccrqType(), avpBytes(true, 8, 0, 9, 0, 7), avpBytes(false, 10, 0, 999, 1, 2, 3, 4)),
		v2Frame(),
	}
	v3 := v2Frame(sccrqType())
	v3[1] = 0x03
	seeds = append(seeds, v3)
	for i := 0; i < 300000; i++ {
		var b []byte
		if i%3 == 0 {
			b = make([]byte, rng.Intn(80))
			rng.Read(b)
			if len(b) > 1 && i%2 == 0 {
				b[0] |= 0x80
				b[1] = byte(2 + rng.Intn(2))
			}
		} else {
			b = append([]byte(nil), seeds[rng.Intn(len(seeds))]...)
			for k := rng.Intn(4); k >= 0; k-- {
				b[rng.Intn(len(b))] = byte(rng.Intn(256))
			}
			if rng.Intn(4) == 0 {
				b = b[:rng.Intn(len(b)+1)]
			}
		}
		parseNoPanic(t, "random", b)
		if t.Failed() {
			return
		}
	}
}

func FuzzParseMessageBuffer(f *testing.F) {
	f.Add(v2Frame(sccrqType()))
	f.Add(v2Frame(avpBytes(true, 0, 0, 0)))
	f.Fuzz(func(t *testing.T, b []byte) { parseNoPanic(t, "fuzz", b) })
}

// A live transport: one malformed control packet from the peer is dropped and the transport keeps
// answering, then a valid one is still received (the positive control).
func transportWithPeer(t *testing.T) (*transport, *net.UDPConn, *net.UDPAddr) {
	t.Helper()
	return transportWithPeerID(t, 0)
}

// transportWithPeerID is transportWithPeer with this end's own tunnel id set (patch 13), 0 for none.
func transportWithPeerID(t *testing.T, local ControlConnID) (*transport, *net.UDPConn, *net.UDPAddr) {
	t.Helper()
	var peer *net.UDPConn
	var err error
	var lsa, rsa unix.Sockaddr
	var to *net.UDPAddr
	if testIPv6 {
		lo := net.IPv6loopback
		if peer, err = net.ListenUDP("udp6", &net.UDPAddr{IP: lo}); err != nil {
			t.Skipf("no IPv6 loopback here: %v", err)
		}
		lsa = &unix.SockaddrInet6{Addr: [16]byte{15: 1}}
		rsa = &unix.SockaddrInet6{Port: peer.LocalAddr().(*net.UDPAddr).Port, Addr: [16]byte{15: 1}}
	} else {
		if peer, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
			t.Fatal(err)
		}
		lsa = &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}
		rsa = &unix.SockaddrInet4{Port: peer.LocalAddr().(*net.UDPAddr).Port, Addr: [4]byte{127, 0, 0, 1}}
	}
	cp, err := newL2tpControlPlane(lsa, rsa)
	if err != nil {
		t.Fatal(err)
	}
	if err := cp.bind(); err != nil {
		t.Fatal(err)
	}
	if err := cp.connect(); err != nil {
		t.Fatal(err)
	}
	sa, err := unix.Getsockname(cp.fd)
	if err != nil {
		t.Fatal(err)
	}
	if testIPv6 {
		to = &net.UDPAddr{IP: net.IPv6loopback, Port: sa.(*unix.SockaddrInet6).Port}
	} else {
		to = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: sa.(*unix.SockaddrInet4).Port}
	}
	xport, err := newTransport(log.NewNopLogger(), cp, transportConfig{TxWindowSize: 4, MaxRetries: 3,
		RetryTimeout: 100 * time.Millisecond, AckTimeout: 50 * time.Millisecond, Version: ProtocolVersion2, PeerControlConnID: 42, LocalControlConnID: local})
	if err != nil {
		t.Fatal(err)
	}
	return xport, peer, to
}

// testIPv6 makes transportWithPeerID use ::1 and an IPv6 socket. Only bothFamilies sets it.
var testIPv6 bool

// bothFamilies runs a live-transport test over IPv4 loopback and then IPv6 loopback. The IPv6 run
// is skipped, and says so, where the box has no ::1.
func bothFamilies(t *testing.T, f func(t *testing.T)) {
	for _, v6 := range []bool{false, true} {
		name := "ipv4"
		if v6 {
			name = "ipv6"
		}
		t.Run(name, func(t *testing.T) {
			testIPv6 = v6
			defer func() { testIPv6 = false }()
			f(t)
		})
	}
}

func TestTransportSurvivesMalformedAVP(t *testing.T) {
	xport, peer, to := transportWithPeer(t)
	defer peer.Close()
	defer xport.close()
	// Every length from 0 to 5, then a valid SCCRQ with Ns 0.
	for n := 0; n < avpHeaderLen; n++ {
		peer.WriteToUDP(v2Frame(avpBytes(true, n, 0, 0, 0, 1)), to)
	}
	peer.WriteToUDP(v2Frame(sccrqType()), to)
	select {
	case m, ok := <-xport.recvChan:
		if !ok {
			t.Fatal("the transport failed on a malformed AVP")
		}
		if m.msg.getType() != avpMsgTypeSccrq {
			t.Errorf("got %v, want the SCCRQ sent after the bad ones", m.msg.getType())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the valid SCCRQ after the malformed packets never arrived")
	}
}

func TestParserPanicDropsTheFrameOnly(t *testing.T) {
	defer func(f func([]byte) ([]controlMessage, error)) { parseFrame = f }(parseFrame)
	calls := 0
	parseFrame = func(b []byte) ([]controlMessage, error) {
		calls++
		if calls == 1 {
			panic("injected")
		}
		return parseMessageBuffer(b)
	}
	xport, peer, to := transportWithPeer(t)
	defer peer.Close()
	defer xport.close()
	peer.WriteToUDP(v2Frame(sccrqType()), to)
	time.Sleep(200 * time.Millisecond)
	peer.WriteToUDP(v2Frame(sccrqType()), to)
	select {
	case _, ok := <-xport.recvChan:
		if !ok {
			t.Fatal("a parser panic failed the transport; want one frame dropped")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the frame after the panicking one never arrived")
	}
}

func TestReceiverPanicFailsTheTransportNotTheProcess(t *testing.T) {
	defer func() { receiverTestHook = nil }()
	receiverTestHook = func() { panic("injected") }
	xport, peer, to := transportWithPeer(t)
	defer peer.Close()
	defer xport.close()
	peer.WriteToUDP(v2Frame(sccrqType()), to)
	select {
	case _, ok := <-xport.recvChan:
		if ok {
			t.Fatal("a message was delivered from a panicked receiver")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the transport was not failed after the receiver panicked")
	}
	// The sender goes down with the receiver, as it does when the socket's read fails.
	done := make(chan struct{})
	go func() { xport.senderWg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the sender was left running after the receiver panicked")
	}
}

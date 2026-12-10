package l2tp

// Flintwall patch 13's tests: hostile raw control frames. Linux only, run as for patch 11 and 12.
// Frames are built by hand from the RFC's layout (avpBytes, v2Frame), not with the library's
// encoder, and every deny case has a control that is accepted.

import (
	"encoding/binary"
	"errors"
	"math/rand"
	"sync/atomic"
	"testing"
	"time"
)

// v2FrameFor is v2Frame with the tunnel id, Ns and Nr chosen.
func v2FrameFor(tid, ns, nr uint16, avps ...[]byte) []byte {
	b := v2Frame(avps...)
	binary.BigEndian.PutUint16(b[4:], tid)
	binary.BigEndian.PutUint16(b[8:], ns)
	binary.BigEndian.PutUint16(b[10:], nr)
	return b
}

// v3FrameFor builds an L2TPv3 control frame (RFC 3931 3.2.1): flags and version, length, control
// connection id, Ns, Nr.
func v3FrameFor(ccid uint32, ns, nr uint16, avps ...[]byte) []byte {
	var body []byte
	for _, a := range avps {
		body = append(body, a...)
	}
	h := make([]byte, 12)
	binary.BigEndian.PutUint16(h[0:], 0xc803)
	binary.BigEndian.PutUint16(h[2:], uint16(12+len(body)))
	binary.BigEndian.PutUint32(h[4:], ccid)
	binary.BigEndian.PutUint16(h[8:], ns)
	binary.BigEndian.PutUint16(h[10:], nr)
	return append(h, body...)
}

func helloType() []byte { return avpBytes(true, 8, 0, 0, 0, 6) }

// parseThenType parses a frame and asks every message for its type, as the receiver does, without
// letting a panic through.
func parseThenType(b []byte) (msgs []controlMessage, err error, panicked interface{}) {
	defer func() { panicked = recover() }()
	msgs, err = parseMessageBuffer(b)
	for _, m := range msgs {
		m.getType()
	}
	return
}

// P3-04-3: a Message Type AVP that does not decode, or a message with none, is refused by the
// parser, so getType is never called on it.
func TestBadMessageTypeAVPIsRefusedByTheParser(t *testing.T) {
	frames := map[string][][]byte{}
	for _, n := range []int{6, 7, 9, 10, 11} { // payload 0, 1, 3, 4 and 5 bytes, not 2
		payload := make([]byte, n-6)
		frames[("v2 payload " + string(rune('0'+n-6)))] = [][]byte{
			v2FrameFor(42, 0, 0, avpBytes(true, n, 0, 0, payload...)),
			v3FrameFor(42, 0, 0, avpBytes(true, n, 0, 0, payload...)),
		}
	}
	// A body of one ignored optional AVP: a length past the header, and no first AVP at all.
	frames["only ignored AVP"] = [][]byte{
		v2FrameFor(42, 0, 0, avpBytes(false, 8, 0, 999, 1, 2)),
		v3FrameFor(42, 0, 0, avpBytes(false, 8, 0, 999, 1, 2)),
	}
	// An L2TPv3 length under its 12-byte header.
	short := v3FrameFor(42, 0, 0)
	binary.BigEndian.PutUint16(short[2:], 8)
	frames["v3 length under header"] = [][]byte{short}
	// The first AVP is some other type.
	frames["first AVP not message type"] = [][]byte{
		v2FrameFor(42, 0, 0, avpBytes(true, 8, 0, 9, 0, 7)),
	}
	for name, list := range frames {
		for i, b := range list {
			msgs, err, pan := parseThenType(b)
			if pan != nil {
				t.Errorf("%s [%d]: panicked: %v (input % x)", name, i, pan, b)
				continue
			}
			if err == nil || len(msgs) != 0 {
				t.Errorf("%s [%d]: %d messages, err %v; want a refusal (input % x)", name, i, len(msgs), err, b)
			}
		}
	}
	// The control: the same frames with a 2-byte Message Type AVP parse in both versions.
	for i, b := range [][]byte{v2FrameFor(42, 0, 0, helloType()), v3FrameFor(42, 0, 0, helloType())} {
		msgs, err, pan := parseThenType(b)
		if pan != nil || err != nil || len(msgs) != 1 || msgs[0].getType() != avpMsgTypeHello {
			t.Errorf("control [%d]: msgs %d err %v panic %v", i, len(msgs), err, pan)
		}
	}
}

// Seeded random and mutated frames, with the message type read after the parse. The existing
// parser test stopped at the parse, so it could not see a panic after it.
func TestParseThenGetTypeNeverPanics(t *testing.T) {
	rng := rand.New(rand.NewSource(20261119))
	seeds := [][]byte{
		v2FrameFor(42, 1, 2, helloType()),
		v3FrameFor(42, 1, 2, helloType()),
		v2FrameFor(42, 1, 2, helloType(), avpBytes(false, 9, 0, 999, 1, 2, 3)),
		v2FrameFor(42, 0, 0, avpBytes(true, 9, 0, 0, 0, 1, 2)),
		v3FrameFor(42, 0, 0),
	}
	for i := 0; i < 300000; i++ {
		b := append([]byte(nil), seeds[rng.Intn(len(seeds))]...)
		for k := rng.Intn(4); k >= 0; k-- {
			b[rng.Intn(len(b))] = byte(rng.Intn(256))
		}
		if rng.Intn(4) == 0 {
			b = b[:rng.Intn(len(b)+1)]
		}
		if _, _, pan := parseThenType(b); pan != nil {
			t.Fatalf("panicked: %v (input % x)", pan, b)
		}
	}
}

func FuzzParseThenGetType(f *testing.F) {
	f.Add(v2FrameFor(42, 0, 0, helloType()))
	f.Add(v3FrameFor(42, 0, 0, avpBytes(true, 9, 0, 0, 0, 1, 2)))
	f.Fuzz(func(t *testing.T, b []byte) {
		if _, _, pan := parseThenType(b); pan != nil {
			t.Fatalf("panicked: %v", pan)
		}
	})
}

// P3-04-4: the parser's result for an unknown mandatory AVP is a typed error carrying the frame's
// header, and an unknown optional AVP is not an error.
func TestUnknownMandatoryAVPIsATypedError(t *testing.T) {
	b := v2FrameFor(42, 3, 1, helloType(), avpBytes(true, 8, 0, 999, 1, 2))
	_, err := parseMessageBuffer(b)
	var mf *unknownMandatoryAVPError
	if !errors.As(err, &mf) {
		t.Fatalf("got %v, want an unknownMandatoryAVPError", err)
	}
	if !mf.haveHeader || mf.v3 || mf.tid != 42 || mf.ns != 3 || mf.nr != 1 {
		t.Errorf("header not carried: %+v", mf)
	}
	b3 := v3FrameFor(77, 4, 5, helloType(), avpBytes(true, 8, 0, 999, 1, 2))
	_, err = parseMessageBuffer(b3)
	if !errors.As(err, &mf) || !mf.v3 || mf.tid != 77 || mf.ns != 4 || mf.nr != 5 {
		t.Errorf("v3: got %v %+v", err, mf)
	}
	// Control: the same AVP without the mandatory bit parses.
	if _, err := parseMessageBuffer(v2FrameFor(42, 3, 1, helloType(), avpBytes(false, 8, 0, 999, 1, 2))); err != nil {
		t.Errorf("an unknown optional AVP was refused: %v", err)
	}
}

// P3-04-1: the Ns against Nr, from the RFC's modular comparison, written out independently.
func TestRxClassify(t *testing.T) {
	cases := []struct {
		ns, nr, window uint16
		want           rxVerdict
	}{
		{0, 0, 4, rxQueueIt},
		{3, 0, 4, rxQueueIt},
		{4, 0, 4, rxDrop},
		{300, 0, 4, rxDrop},
		{0x7fff, 0, 4, rxDrop},
		{0x8000, 0, 4, rxStale},
		{0xffff, 0, 4, rxStale},
		{0xfffe, 5, 4, rxStale},
		// Nr 0xffff: Ns 0xffff, 0, 1 and 2 are the window, so 3 is the first one past it.
		{0xffff, 0xffff, 4, rxQueueIt},
		{0, 0xffff, 4, rxQueueIt},
		{1, 0xffff, 4, rxQueueIt},
		{2, 0xffff, 4, rxQueueIt},
		{3, 0xffff, 4, rxDrop},
		{0xfffe, 0xffff, 4, rxStale},
		// A window of 0 is read as 1.
		{0, 7, 0, rxStale},
		{7, 7, 0, rxQueueIt},
		{8, 7, 0, rxDrop},
	}
	for _, c := range cases {
		if got := rxClassify(c.ns, c.nr, c.window); got != c.want {
			t.Errorf("ns %d nr %d window %d: %v, want %v", c.ns, c.nr, c.window, got, c.want)
		}
	}
}

func recvTypes(t *testing.T, xport *transport, want int, wait time.Duration) []uint16 {
	t.Helper()
	var got []uint16
	deadline := time.After(wait)
	for len(got) < want {
		select {
		case m, ok := <-xport.recvChan:
			if !ok {
				t.Fatalf("the transport failed after %d messages", len(got))
			}
			got = append(got, m.msg.ns())
		case <-deadline:
			return got
		}
	}
	return got
}

// P3-04-1: a frame ahead of the expected one used to sit at the head of the queue for good. Now the
// ones behind it are delivered in order when the gap fills.
func TestAheadFrameDoesNotBlockTheQueue(t *testing.T) {
	bothFamilies(t, testAheadFrameDoesNotBlockTheQueue)
}

func testAheadFrameDoesNotBlockTheQueue(t *testing.T) {
	xport, peer, to := transportWithPeer(t) // window 4
	defer peer.Close()
	defer xport.close()
	peer.WriteToUDP(v2FrameFor(42, 2, 0, helloType()), to)
	peer.WriteToUDP(v2FrameFor(42, 0, 0, helloType()), to)
	peer.WriteToUDP(v2FrameFor(42, 1, 0, helloType()), to)
	got := recvTypes(t, xport, 3, 3*time.Second)
	if len(got) != 3 || got[0] != 0 || got[1] != 1 || got[2] != 2 {
		t.Fatalf("delivered Ns %v, want [0 1 2]", got)
	}
}

// P3-04-1: a flood of frames ahead of the window is dropped and counted, nothing is kept, and the
// in-sequence message and those inside the window still come out. A frame repeated is kept once.
func TestFloodAheadIsBoundedAndCounted(t *testing.T) {
	bothFamilies(t, testFloodAheadIsBoundedAndCounted)
}

func testFloodAheadIsBoundedAndCounted(t *testing.T) {
	xport, peer, to := transportWithPeer(t) // window 4: Ns 0 to 3
	defer peer.Close()
	defer xport.close()
	const flood = 2000
	// Ns 3 and 2 first: with the old queue the first of them blocked everything behind it. The
	// flood is paced so loopback does not lose the frames that matter.
	peer.WriteToUDP(v2FrameFor(42, 3, 0, helloType()), to)
	peer.WriteToUDP(v2FrameFor(42, 2, 0, helloType()), to)
	for ns := 4; ns <= flood; ns++ {
		peer.WriteToUDP(v2FrameFor(42, uint16(ns), 0, helloType()), to)
		if ns%50 == 0 {
			time.Sleep(2 * time.Millisecond)
		}
	}
	// Repeat Ns 2, which is inside the window: held once. Then the gap fills.
	peer.WriteToUDP(v2FrameFor(42, 2, 0, helloType()), to)
	peer.WriteToUDP(v2FrameFor(42, 1, 0, helloType()), to)
	peer.WriteToUDP(v2FrameFor(42, 0, 0, helloType()), to)
	got := recvTypes(t, xport, 100, time.Second) // more than the window could ever give
	if len(got) != 4 || got[0] != 0 || got[1] != 1 || got[2] != 2 || got[3] != 3 {
		t.Fatalf("delivered Ns %v, want [0 1 2 3] and nothing else", got)
	}
	// UDP on loopback can lose a packet in a flood, so the count is a floor, not the exact figure.
	if n := atomic.LoadUint64(&xport.rxDropped); n < flood/2 {
		t.Errorf("only %d frames counted as dropped of %d sent", n, flood-3)
	}
}

// P3-04-4 with A-2265 (end the tunnel on an unknown mandatory AVP, after the checks): in order and
// for this tunnel it fails the transport, and each way of failing the checks is dropped and counted
// with the transport still running, shown by a valid frame arriving after.
func TestUnknownMandatoryAVPEndsTheTunnelOnlyAfterTheChecks(t *testing.T) {
	bothFamilies(t, testUnknownMandatoryAVPEndsTheTunnelOnlyAfterTheChecks)
}

func testUnknownMandatoryAVPEndsTheTunnelOnlyAfterTheChecks(t *testing.T) {
	bad := func(tid, ns, nr uint16, mandatory bool) []byte {
		return v2FrameFor(tid, ns, nr, helloType(), avpBytes(mandatory, 8, 0, 999, 1, 2))
	}
	cases := []struct {
		name          string
		frame         []byte
		ends, dropped bool
	}{
		{"in order, this tunnel, mandatory", bad(42, 0, 0, true), true, false},
		{"wrong tunnel id", bad(7, 0, 0, true), false, true},
		{"ahead of the expected Ns", bad(42, 3, 0, true), false, true},
		{"behind the expected Ns", bad(42, 0xffff, 0, true), false, true},
		{"Nr ahead of what was sent", bad(42, 0, 9, true), false, true},
		{"optional, the control", bad(42, 0, 0, false), false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			xport, peer, to := transportWithPeerID(t, 42)
			defer peer.Close()
			defer xport.close()
			peer.WriteToUDP(c.frame, to)
			if c.ends {
				select {
				case _, ok := <-xport.recvChan:
					if ok {
						t.Fatal("a message was delivered, want the transport failed")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("the transport was not failed by an unknown mandatory AVP")
				}
				return
			}
			// Not ended. The control (optional AVP) delivers the frame itself and nothing is
			// counted; each other frame is dropped and counted. A valid frame in order follows
			// either way, and arrives.
			next := uint16(0)
			if !c.dropped {
				if got := recvTypes(t, xport, 1, 3*time.Second); len(got) != 1 {
					t.Fatal("the frame with an optional unknown AVP was not delivered")
				}
				next = 1
			}
			peer.WriteToUDP(v2FrameFor(42, next, 0, helloType()), to)
			if got := recvTypes(t, xport, 1, 3*time.Second); len(got) != 1 {
				t.Fatalf("the transport did not go on after %q", c.name)
			}
			n := atomic.LoadUint64(&xport.rxDropped)
			if c.dropped && n != 1 {
				t.Errorf("dropped count %d, want 1", n)
			}
			if !c.dropped && n != 0 {
				t.Errorf("dropped count %d for a frame that was delivered", n)
			}
		})
	}
}

// P3-04-3 live: the frame that used to panic the receiver (no tunnel id or Ns needed) is dropped,
// and a valid one after it is delivered.
func TestBadMessageTypeAVPDoesNotFailTheTransport(t *testing.T) {
	bothFamilies(t, testBadMessageTypeAVPDoesNotFailTheTransport)
}

func testBadMessageTypeAVPDoesNotFailTheTransport(t *testing.T) {
	xport, peer, to := transportWithPeerID(t, 42)
	defer peer.Close()
	defer xport.close()
	for _, n := range []int{6, 7, 9} {
		peer.WriteToUDP(v2FrameFor(9, 500, 0, avpBytes(true, n, 0, 0, make([]byte, n-6)...)), to)
	}
	peer.WriteToUDP(v2FrameFor(42, 0, 0, helloType()), to)
	if got := recvTypes(t, xport, 1, 3*time.Second); len(got) != 1 {
		t.Fatal("the transport did not survive a Message Type AVP of the wrong size")
	}
}

// A frame for another tunnel is dropped and counted before it is queued, and a frame for this one
// is delivered (the control).
func TestFrameForAnotherTunnelIsDropped(t *testing.T) {
	bothFamilies(t, testFrameForAnotherTunnelIsDropped)
}

func testFrameForAnotherTunnelIsDropped(t *testing.T) {
	xport, peer, to := transportWithPeerID(t, 42)
	defer peer.Close()
	defer xport.close()
	peer.WriteToUDP(v2FrameFor(7, 0, 0, helloType()), to)
	if got := recvTypes(t, xport, 1, 500*time.Millisecond); len(got) != 0 {
		t.Fatalf("a frame for tunnel 7 was delivered to tunnel 42")
	}
	if n := atomic.LoadUint64(&xport.rxDropped); n != 1 {
		t.Errorf("dropped count %d, want 1", n)
	}
	peer.WriteToUDP(v2FrameFor(42, 0, 0, helloType()), to)
	if got := recvTypes(t, xport, 1, 3*time.Second); len(got) != 1 {
		t.Fatal("a frame for this tunnel was not delivered")
	}
}

// admitRx on its own, with no sockets, reading the queue itself: a repeated Ns is held once, an
// ack is never queued, and a message ahead of the window or behind Nr is not queued. This is what
// watches the queue's own bound, which the live flood cannot see (it only sees what is delivered).
func TestAdmitRxHoldsEachNsOnce(t *testing.T) {
	x := &transport{config: transportConfig{TxWindowSize: 4}}
	parse := func(b []byte) controlMessage {
		msgs, err := parseMessageBuffer(b)
		if err != nil || len(msgs) != 1 {
			t.Fatalf("test frame: %v", err)
		}
		return msgs[0]
	}
	hello := func(ns uint16) controlMessage { return parse(v2FrameFor(42, ns, 0, helloType())) }
	for i := 0; i < 5; i++ {
		x.admitRx([]controlMessage{hello(2)}, nil)
	}
	if len(x.rxQueue) != 1 {
		t.Fatalf("Ns 2 sent five times is held %d times, want 1", len(x.rxQueue))
	}
	// The control: distinct Ns inside the window are all held, and the queue never passes it.
	for ns := uint16(0); ns < 40; ns++ {
		x.admitRx([]controlMessage{hello(ns), hello(ns)}, nil)
	}
	if len(x.rxQueue) != 4 {
		t.Errorf("queue holds %d, want the 4 of the window (Ns 0 to 3)", len(x.rxQueue))
	}
	// An ack (no AVPs, Ns equal to Nr) is counted for its Nr but not queued.
	y := &transport{config: transportConfig{TxWindowSize: 4}}
	rxNr := y.admitRx([]controlMessage{parse(v2FrameFor(42, 0, 0))}, nil)
	if len(y.rxQueue) != 0 || len(rxNr) != 1 {
		t.Errorf("an ack: queue %d, nr indications %d; want 0 and 1", len(y.rxQueue), len(rxNr))
	}
	// Ahead of the window: dropped and counted, not queued.
	z := &transport{config: transportConfig{TxWindowSize: 4}}
	rxNr = z.admitRx([]controlMessage{hello(300)}, nil)
	if len(z.rxQueue) != 0 || len(rxNr) != 0 || atomic.LoadUint64(&z.rxDropped) != 1 {
		t.Errorf("Ns 300: queue %d, indications %d, dropped %d; want 0, 0, 1", len(z.rxQueue), len(rxNr), z.rxDropped)
	}
}

package l2tp

// Flintwall patch 13: what the receive path does with a frame before it is queued or acted on.
// A control frame comes from the network, so each check here costs the sender nothing it could
// not already do, and a frame that fails one is dropped and counted, never queued.

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// unknownMandatoryAVPError is the parser's result for an AVP it does not know that has the
// mandatory bit set. RFC 2661 says the tunnel MUST end for one. The header fields of the frame are
// filled in by the message parser, so the receiver can check the frame is really for this tunnel
// and in sequence before it believes the fault.
type unknownMandatoryAVPError struct {
	avpType  avpType
	vendorID avpVendorID

	// From the frame's header, set by withFrameHeader. tid is the L2TPv2 tunnel id, or the
	// L2TPv3 control connection id.
	haveHeader bool
	v3         bool
	tid        uint32
	ns, nr     uint16
}

func (e *unknownMandatoryAVPError) Error() string {
	return fmt.Sprintf("failed to parse mandatory AVP: unrecognised AVP type %d (vendor %d)", e.avpType, e.vendorID)
}

// withFrameHeader adds the frame's header to an unknown-mandatory-AVP error, and leaves any other
// error alone.
func withFrameHeader(err error, v3 bool, tid uint32, ns, nr uint16) error {
	var e *unknownMandatoryAVPError
	if errors.As(err, &e) {
		e.haveHeader, e.v3, e.tid, e.ns, e.nr = true, v3, tid, ns, nr
	}
	return err
}

// checkFirstAVPIsMessageType refuses a message whose first AVP is missing, is not the Message
// Type AVP or does not decode as one (its payload is not 2 bytes). getType panics on the last.
func checkFirstAVPIsMessageType(avps []avp) error {
	if len(avps) == 0 {
		return errors.New("invalid control message: no Message Type AVP")
	}
	if avps[0].getType() != avpTypeMessage {
		return errors.New("invalid control message: first AVP is not Message Type AVP")
	}
	if _, err := avps[0].decodeMsgType(); err != nil {
		return fmt.Errorf("invalid control message: Message Type AVP: %v", err)
	}
	return nil
}

// rxVerdict is what to do with one received message by its Ns.
type rxVerdict int

const (
	rxQueueIt rxVerdict = iota // in sequence, or ahead within the receive window
	rxStale                    // behind Nr: a retransmission, acked but not delivered
	rxDrop                     // further ahead than the window allows
)

// rxClassify sorts a message's Ns against the next expected one (nr) and the receive window, which
// is the window this end advertised. The window is the most the peer may have outstanding, so a
// message further ahead than it is not from a peer that follows the protocol.
func rxClassify(ns, nr, window uint16) rxVerdict {
	if window == 0 {
		window = 1
	}
	d := ns - nr // modulo 2^16
	switch {
	case d < window:
		return rxQueueIt
	case d >= 0x8000:
		return rxStale
	default:
		return rxDrop
	}
}

// frameForThisTunnel reports whether a frame's tunnel id is ours. A transport with no local id
// set checks nothing, and L2TPv3 control connection ids are not checked here.
func (xport *transport) frameForThisTunnel(v3 bool, tid uint32) bool {
	local := xport.config.LocalControlConnID
	return local == 0 || v3 || tid == uint32(local)
}

// frameFaultTrusted is the check an unknown mandatory AVP has to pass before it ends the tunnel,
// so a spoofed frame cannot: the tunnel id is ours, the Nr is not ahead of what we sent and the Ns
// is the next one expected.
func (xport *transport) frameFaultTrusted(e *unknownMandatoryAVPError) bool {
	if !e.haveHeader || !xport.frameForThisTunnel(e.v3, e.tid) {
		return false
	}
	ns, nr := xport.slowStart.getSequenceNumbers()
	if seqCompare(e.nr, seqIncrement(ns)) > 0 {
		return false
	}
	return e.ns == nr
}

// admitRx takes the messages of one checked frame and queues the ones that belong in the receive
// queue. It returns the Nr values the sender goroutine needs (all messages not dropped, queued or
// not: a stale one still wants an ack). Acks carry no message, so they are not queued. At most one
// message per Ns is held, and no more than the window, so the queue cannot grow past it.
func (xport *transport) admitRx(messages []controlMessage, from unix.Sockaddr) []nrInd {
	rxNr := []nrInd{}
	window := xport.config.TxWindowSize
	for _, msg := range messages {
		_, nr := xport.slowStart.getSequenceNumbers()
		switch rxClassify(msg.ns(), nr, window) {
		case rxDrop:
			xport.countRxDropped()
			continue
		case rxStale:
			rxNr = append(rxNr, nrInd{msgType: msg.getType(), nr: msg.nr()})
			continue
		}
		rxNr = append(rxNr, nrInd{msgType: msg.getType(), nr: msg.nr()})
		if msg.getType() == avpMsgTypeAck {
			continue
		}
		if len(xport.rxQueue) >= int(window) || xport.rxQueued(msg.ns()) {
			xport.countRxDropped()
			continue
		}
		xport.rxQueue = append(xport.rxQueue, &recvMsg{msg: msg, from: from})
	}
	return rxNr
}

func (xport *transport) rxQueued(ns uint16) bool {
	for _, q := range xport.rxQueue {
		if q.msg.ns() == ns {
			return true
		}
	}
	return false
}

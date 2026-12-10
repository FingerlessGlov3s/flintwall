package l2tp

// What Flintwall adds to go-l2tp v0.1.8. Each change is small, and listed in ../PATCHES.md.

import (
	"fmt"
	"sync/atomic"
)

// PeerInfo is what the peer said of itself in its SCCRP (patch 1). A field it didn't send is
// empty, and Has says which it sent.
type PeerInfo struct {
	HostName         string
	VendorName       string
	FirmwareRevision uint16
	FramingCaps      uint32
	BearerCaps       uint32
	RecvWindow       uint16
	ProtocolVersion  string
	Has              map[string]bool
}

// Result is a Result Code AVP, from a StopCCN or CDN (patch 3). Sent says it was ours.
type Result struct {
	Code, Error uint16
	Message     string
	Sent        bool
}

func (r *Result) String() string {
	if r == nil {
		return ""
	}
	s := fmt.Sprintf("result %d, error %d", r.Code, r.Error)
	if r.Message != "" {
		s += ": " + r.Message
	}
	return s
}

func peerInfoOf(avps []avp) PeerInfo {
	p := PeerInfo{Has: map[string]bool{}}
	for i := range avps {
		a := &avps[i]
		if a.vendorID() != vendorIDIetf || a.isHidden() {
			continue
		}
		switch a.getType() {
		case avpTypeHostName:
			if v, err := a.decodeStringData(); err == nil {
				p.HostName, p.Has["host-name"] = v, true
			}
		case avpTypeVendorName:
			if v, err := a.decodeStringData(); err == nil {
				p.VendorName, p.Has["vendor-name"] = v, true
			}
		case avpTypeFirmwareRevision:
			if v, err := a.decodeUint16Data(); err == nil {
				p.FirmwareRevision, p.Has["firmware-revision"] = v, true
			}
		case avpTypeFramingCap:
			if v, err := a.decodeUint32Data(); err == nil {
				p.FramingCaps, p.Has["framing-caps"] = v, true
			}
		case avpTypeBearerCap:
			if v, err := a.decodeUint32Data(); err == nil {
				p.BearerCaps, p.Has["bearer-caps"] = v, true
			}
		case avpTypeRxWindowSize:
			if v, err := a.decodeUint16Data(); err == nil {
				p.RecvWindow, p.Has["receive-window"] = v, true
			}
		case avpTypeProtocolVersion:
			if _, b := a.rawData(); len(b) == 2 {
				p.ProtocolVersion, p.Has["protocol-version"] = fmt.Sprintf("%d.%d", b[0], b[1]), true
			}
		}
	}
	return p
}

func resultOf(avps []avp) *Result {
	for i := range avps {
		a := &avps[i]
		if a.vendorID() == vendorIDIetf && a.getType() == avpTypeResultCode {
			if rc, err := a.decodeResultCode(); err == nil {
				return &Result{Code: uint16(rc.result), Error: uint16(rc.errCode), Message: rc.errMsg}
			}
		}
	}
	return nil
}

// Retransmits counts control messages the tunnel sent again, for want of an ack (patch 2).
func (dt *dynamicTunnel) Retransmits() uint64 {
	if dt == nil || dt.xport == nil {
		return 0
	}
	return atomic.LoadUint64(&dt.xport.retransmits)
}

// RxDropped counts control frames and messages the transport dropped before queueing: another
// tunnel's id, a sequence number outside the window or already seen, a message the checks refuse
// (patch 13).
func (dt *dynamicTunnel) RxDropped() uint64 {
	if dt == nil || dt.xport == nil {
		return 0
	}
	return atomic.LoadUint64(&dt.xport.rxDropped)
}

// Statistics reads the session's kernel counters (patch 4).
func (ds *dynamicSession) Statistics() (*SessionDataPlaneStatistics, error) {
	if ds == nil || ds.dp == nil {
		return nil, fmt.Errorf("the session has no data plane")
	}
	return ds.dp.GetStatistics()
}

// Result is how the session ended, from the CDN, or empty while it's up (patch 3).
func (ds *dynamicSession) Result() string { return ds.result }

// CloseSocket closes the tunnel's control socket without waiting for the tunnel's goroutine
// (patch 14). Close waits for that goroutine, and when it and a session's goroutine are each
// blocked sending to the other it never ends, so it never closes the socket either: the socket
// stays bound to its local port and every later dial of that address fails to bind. Closing the
// file wakes a goroutine blocked in a read or write on it and releases the port; closing it twice
// is harmless.
func (dt *dynamicTunnel) CloseSocket() error {
	if dt == nil || dt.cp == nil || dt.cp.sock == nil {
		return nil
	}
	return dt.cp.sock.Close()
}

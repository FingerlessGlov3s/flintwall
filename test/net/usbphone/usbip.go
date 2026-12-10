// Package usbphone plays a phone's USB tethering function over USB/IP, for the lab (A-3084): the
// kernel's vhci_hcd attaches it as a USB device, and the tether drivers bind it as they would a phone.
// Alpine's linux-lts has no USB gadget stack, and vhci_hcd is a module there.
//
// What it plays is the kernel driver's view of each protocol: an RNDIS device as Android presents
// one, a CDC NCM device, and an iPhone-style device (Apple's vendor id, a first configuration with
// no network function and the ff/fd/01 interface in another). The network side is a TAP device.
package usbphone

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// The USB/IP commands the kernel's vhci_hcd sends and the replies it reads. Every field is big-endian.
const (
	cmdSubmit = 0x00000001
	cmdUnlink = 0x00000002
	retSubmit = 0x00000003
	retUnlink = 0x00000004

	headerLen = 48

	dirOut = 0
	dirIn  = 1

	// Status values a reply carries, as the kernel's negative errnos.
	stOK      = 0
	stStall   = -32  // EPIPE: the endpoint stalled
	stUnlinks = -104 // ECONNRESET: an unlinked request
)

// submit is one CMD_SUBMIT: a USB request block from the kernel.
type submit struct {
	Seq       uint32
	Dir       uint32
	EP        uint32
	Flags     uint32
	Length    int32
	Packets   int32
	Setup     [8]byte
	Data      []byte // OUT only
	Unlinking uint32 // CMD_UNLINK: the request to unlink
	Command   uint32
}

// readCommand reads one command. A CMD_SUBMIT going out carries its data; isochronous packets are
// never used by these devices, and are refused.
func readCommand(r io.Reader) (*submit, error) {
	var h [headerLen]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	be := binary.BigEndian
	s := &submit{Command: be.Uint32(h[0:]), Seq: be.Uint32(h[4:]), Dir: be.Uint32(h[12:]), EP: be.Uint32(h[16:])}
	switch s.Command {
	case cmdSubmit:
		s.Flags = be.Uint32(h[20:])
		s.Length = int32(be.Uint32(h[24:]))
		s.Packets = int32(be.Uint32(h[32:]))
		copy(s.Setup[:], h[40:48])
		if s.Packets > 0 {
			return nil, fmt.Errorf("an isochronous request (%d packets), which no tether function uses", s.Packets)
		}
		if s.Dir == dirOut && s.Length > 0 {
			if s.Length > 1<<20 {
				return nil, fmt.Errorf("an OUT request of %d bytes", s.Length)
			}
			s.Data = make([]byte, s.Length)
			if _, err := io.ReadFull(r, s.Data); err != nil {
				return nil, err
			}
		}
	case cmdUnlink:
		s.Unlinking = be.Uint32(h[20:])
	default:
		return nil, fmt.Errorf("unknown USB/IP command %#x", s.Command)
	}
	return s, nil
}

// retSubmitBytes is the reply to a CMD_SUBMIT, with the data of an IN request.
func retSubmitBytes(seq uint32, status int32, data []byte, outLen int) []byte {
	b := make([]byte, headerLen, headerLen+len(data))
	be := binary.BigEndian
	be.PutUint32(b[0:], retSubmit)
	be.PutUint32(b[4:], seq)
	be.PutUint32(b[20:], uint32(status))
	n := outLen
	if data != nil {
		n = len(data)
	}
	be.PutUint32(b[24:], uint32(n))
	return append(b, data...)
}

// retUnlinkBytes is the reply to a CMD_UNLINK.
func retUnlinkBytes(seq uint32, status int32) []byte {
	b := make([]byte, headerLen)
	be := binary.BigEndian
	be.PutUint32(b[0:], retUnlink)
	be.PutUint32(b[4:], seq)
	be.PutUint32(b[20:], uint32(status))
	return b
}

// setup is a control request's eight bytes.
type setup struct {
	ReqType, Req         byte
	Value, Index, Length uint16
}

func parseSetup(b [8]byte) setup {
	le := binary.LittleEndian
	return setup{ReqType: b[0], Req: b[1], Value: le.Uint16(b[2:]), Index: le.Uint16(b[4:]), Length: le.Uint16(b[6:])}
}

func (s setup) in() bool    { return s.ReqType&0x80 != 0 }
func (s setup) kind() byte  { return (s.ReqType >> 5) & 3 } // 0 standard, 1 class, 2 vendor
func (s setup) recip() byte { return s.ReqType & 0x1f }

var errStall = errors.New("stall")

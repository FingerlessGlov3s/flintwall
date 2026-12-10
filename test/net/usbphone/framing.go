package usbphone

import "encoding/binary"

// RNDIS messages, as the kernel's rndis_host sends and reads them.
const (
	rndisPacketMsg   = 0x00000001
	rndisInit        = 0x00000002
	rndisHalt        = 0x00000003
	rndisQuery       = 0x00000004
	rndisSet         = 0x00000005
	rndisReset       = 0x00000006
	rndisKeepalive   = 0x00000008
	rndisCompletion  = 0x80000000
	oidPhysMedium    = 0x00010202
	oidPermAddress   = 0x01010101
	oidCurrAddress   = 0x01010102
	oidMaxFrameSize  = 0x00010106
	oidLinkSpeed     = 0x00010107
	oidMediaConnect  = 0x00010114
	rndisStatusNotOK = 0xc00000bb // RNDIS_STATUS_NOT_SUPPORTED
	rndisPacketHdr   = 44
)

var le = binary.LittleEndian

// rndisCommand answers one control message, or returns nil for one with no answer (HALT).
func (d *device) rndisCommand(m []byte) []byte {
	if len(m) < 12 {
		return nil
	}
	typ, id := le.Uint32(m[0:]), le.Uint32(m[8:])
	d.count("rndis " + rndisName(typ))
	reply := func(words ...uint32) []byte {
		b := make([]byte, 0, 8+4*len(words))
		b = le.AppendUint32(b, typ|rndisCompletion)
		b = le.AppendUint32(b, uint32(8+4*len(words)))
		for _, w := range words {
			b = le.AppendUint32(b, w)
		}
		return b
	}
	switch typ {
	case rndisInit:
		// version 1.0, connectionless, 802.3, one packet a transfer, 1580 bytes a transfer
		return reply(id, 0, 1, 0, 1, 0, 1, 1580, 0, 0, 0)
	case rndisQuery:
		if len(m) < 16 {
			return nil
		}
		var val []byte
		switch le.Uint32(m[12:]) {
		case oidPhysMedium:
			val = le.AppendUint32(nil, 0)
		case oidPermAddress, oidCurrAddress:
			val = append([]byte(nil), d.cfg.HostMAC...)
		case oidMaxFrameSize:
			val = le.AppendUint32(nil, 1500)
		case oidLinkSpeed:
			val = le.AppendUint32(nil, 1_000_000) // in 100 b/s
		case oidMediaConnect:
			val = le.AppendUint32(nil, 0)
		default:
			return reply(id, rndisStatusNotOK, 0, 0)
		}
		b := reply(id, 0, uint32(len(val)), 16)
		b = append(b, val...)
		le.PutUint32(b[4:], uint32(len(b)))
		return b
	case rndisSet, rndisKeepalive:
		return reply(id, 0)
	case rndisReset:
		return reply(0, 0)
	}
	return nil
}

func rndisName(t uint32) string {
	switch t {
	case rndisInit:
		return "init"
	case rndisHalt:
		return "halt"
	case rndisQuery:
		return "query"
	case rndisSet:
		return "set"
	case rndisReset:
		return "reset"
	case rndisKeepalive:
		return "keepalive"
	}
	return "other"
}

// rndisPacket wraps a frame for the box.
func rndisPacket(frame []byte) []byte {
	b := make([]byte, rndisPacketHdr, rndisPacketHdr+len(frame))
	le.PutUint32(b[0:], rndisPacketMsg)
	le.PutUint32(b[4:], uint32(rndisPacketHdr+len(frame)))
	le.PutUint32(b[8:], rndisPacketHdr-8) // data offset, from this field
	le.PutUint32(b[12:], uint32(len(frame)))
	return append(b, frame...)
}

// rndisFrames takes the frames out of what the box sent: one or more packet messages, perhaps with a
// pad byte after.
func rndisFrames(b []byte) [][]byte {
	var out [][]byte
	for len(b) >= rndisPacketHdr {
		typ, n := le.Uint32(b[0:]), int(le.Uint32(b[4:]))
		if typ != rndisPacketMsg || n < rndisPacketHdr || n > len(b) {
			break
		}
		off, l := int(le.Uint32(b[8:]))+8, int(le.Uint32(b[12:]))
		if off+l <= n && l > 0 {
			out = append(out, append([]byte(nil), b[off:off+l]...))
		}
		b = b[n:]
	}
	return out
}

// NCM's 16-bit transfer blocks.
const (
	nth16Sig = 0x484d434e // "NCMH"
	ndp16Sig = 0x304d434e // "NCM0", no CRC
)

// ntbParameters is GET_NTB_PARAMETERS's answer: NTB16 only, 16 KiB each way, four-byte alignment.
func ntbParameters() []byte {
	b := le.AppendUint16(nil, 28)
	b = le.AppendUint16(b, 1)
	b = le.AppendUint32(b, 16384)
	b = le.AppendUint16(b, 4)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint16(b, 4)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint32(b, 16384)
	b = le.AppendUint16(b, 4)
	b = le.AppendUint16(b, 0)
	b = le.AppendUint16(b, 4)
	return le.AppendUint16(b, 0)
}

// ncmBlock is one frame in one NTB: the header, one pointer table, the datagram.
func ncmBlock(seq uint16, frame []byte) []byte {
	const at = 12 + 16
	b := make([]byte, at, at+len(frame))
	le.PutUint32(b[0:], nth16Sig)
	le.PutUint16(b[4:], 12)
	le.PutUint16(b[6:], seq)
	le.PutUint16(b[8:], uint16(at+len(frame)))
	le.PutUint16(b[10:], 12)
	le.PutUint32(b[12:], ndp16Sig)
	le.PutUint16(b[16:], 16)
	le.PutUint16(b[18:], 0)
	le.PutUint16(b[20:], at)
	le.PutUint16(b[22:], uint16(len(frame)))
	return append(b, frame...)
}

// ncmFrames takes every datagram out of an NTB16 the box sent, following each pointer table.
func ncmFrames(b []byte) [][]byte {
	if len(b) < 12 || le.Uint32(b[0:]) != nth16Sig {
		return nil
	}
	var out [][]byte
	ndp := int(le.Uint16(b[10:]))
	for hops := 0; ndp != 0 && hops < 16; hops++ {
		if ndp+8 > len(b) || le.Uint32(b[ndp:])&0x00ffffff != ndp16Sig&0x00ffffff {
			break
		}
		n := int(le.Uint16(b[ndp+4:]))
		for p := ndp + 8; p+4 <= ndp+n && p+4 <= len(b); p += 4 {
			idx, l := int(le.Uint16(b[p:])), int(le.Uint16(b[p+2:]))
			if idx == 0 || l == 0 {
				break
			}
			if idx+l <= len(b) {
				out = append(out, append([]byte(nil), b[idx:idx+l]...))
			}
		}
		ndp = int(le.Uint16(b[ndp+6:]))
	}
	return out
}

// iphoneFrame takes the frame out of the fixed-size buffer ipheth sends, which is padded with zeros:
// its length is read from the IP or ARP header, as the device has to.
func iphoneFrame(b []byte) []byte {
	if len(b) < 14 {
		return nil
	}
	n := len(b)
	switch binary.BigEndian.Uint16(b[12:]) {
	case 0x0800:
		if len(b) >= 18 {
			n = 14 + int(binary.BigEndian.Uint16(b[16:]))
		}
	case 0x86dd:
		if len(b) >= 20 {
			n = 14 + 40 + int(binary.BigEndian.Uint16(b[18:]))
		}
	case 0x0806:
		n = 42
	}
	if n > len(b) || n < 14 {
		return nil
	}
	return append([]byte(nil), b[:n]...)
}

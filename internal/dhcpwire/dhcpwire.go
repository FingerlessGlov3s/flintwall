// Package dhcpwire reads and writes DHCPv4 and DHCPv6 messages, for the relays and the server's
// snooper: BOOTP with its options in order, relay agent information (RFC 3046), DHCPv6 relay
// messages (RFC 8415), and IPv4 and UDP headers for a frame sent to a client with no address yet.
package dhcpwire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Ports.
const (
	ServerPort4 = 67
	ClientPort4 = 68
	ServerPort6 = 547
	ClientPort6 = 546
)

// Option is one DHCPv4 option, kept in the order it came.
type Option struct {
	Code byte
	Data []byte
}

// Message is a BOOTP or DHCP message.
type Message struct {
	Op, HType, HLen, Hops byte
	XID                   uint32
	Secs, Flags           uint16
	CIAddr, YIAddr        netip.Addr
	SIAddr, GIAddr        netip.Addr
	CHAddr                [16]byte
	SName                 [64]byte
	File                  [128]byte
	Options               []Option
	// Cookie says the magic cookie was there, so it's DHCP and not bare BOOTP.
	Cookie bool
}

// ErrShort is a message too short to be one.
var ErrShort = errors.New("too short to be a BOOTP message")

// Parse reads a message.
func Parse(b []byte) (*Message, error) {
	if len(b) < 236 {
		return nil, ErrShort
	}
	m := &Message{Op: b[0], HType: b[1], HLen: b[2], Hops: b[3], XID: binary.BigEndian.Uint32(b[4:8]),
		Secs: binary.BigEndian.Uint16(b[8:10]), Flags: binary.BigEndian.Uint16(b[10:12]),
		CIAddr: netip.AddrFrom4([4]byte(b[12:16])), YIAddr: netip.AddrFrom4([4]byte(b[16:20])),
		SIAddr: netip.AddrFrom4([4]byte(b[20:24])), GIAddr: netip.AddrFrom4([4]byte(b[24:28]))}
	copy(m.CHAddr[:], b[28:44])
	copy(m.SName[:], b[44:108])
	copy(m.File[:], b[108:236])
	if len(b) < 240 || binary.BigEndian.Uint32(b[236:240]) != 0x63825363 {
		return m, nil
	}
	m.Cookie = true
	opts, err := parseOptions(b[240:])
	if err != nil {
		return nil, err
	}
	// Option 52 says the file and sname fields carry options too (RFC 2131 section 4.1). They are
	// read as part of the options and the fields cleared, so a client cannot hide an option there
	// from a relay that forwards it on, and the message goes out with them in the options.
	if d, ok := firstOf(opts, 52); ok {
		if len(d) != 1 || d[0] < 1 || d[0] > 3 {
			return nil, errors.New("option 52 is not 1, 2 or 3")
		}
		var more []Option
		if d[0]&1 != 0 {
			o, err := parseOptions(m.File[:])
			if err != nil {
				return nil, err
			}
			more = append(more, o...)
			m.File = [128]byte{}
		}
		if d[0]&2 != 0 {
			o, err := parseOptions(m.SName[:])
			if err != nil {
				return nil, err
			}
			more = append(more, o...)
			m.SName = [64]byte{}
		}
		opts = append(removeCode(opts, 52), more...)
	}
	m.Options = join3396(opts)
	return m, nil
}

// parseOptions reads options up to the end option, or the end of b.
func parseOptions(b []byte) ([]Option, error) {
	var out []Option
	for i := 0; i < len(b); {
		code := b[i]
		if code == 255 {
			break
		}
		if code == 0 {
			i++
			continue
		}
		if i+1 >= len(b) {
			return nil, errors.New("an option runs past the end")
		}
		l := int(b[i+1])
		if i+2+l > len(b) {
			return nil, errors.New("an option runs past the end")
		}
		out = append(out, Option{Code: code, Data: append([]byte(nil), b[i+2:i+2+l]...)})
		i += 2 + l
	}
	return out, nil
}

func firstOf(opts []Option, code byte) ([]byte, bool) {
	for _, o := range opts {
		if o.Code == code {
			return o.Data, true
		}
	}
	return nil, false
}

func removeCode(opts []Option, code byte) []Option {
	out := opts[:0:0]
	for _, o := range opts {
		if o.Code != code {
			out = append(out, o)
		}
	}
	return out
}

// join3396 joins the instances of one option into one, in the order they came, at the place of
// the first (RFC 3396). Option 82 is left as it came: RFC 3046 does not allow it to be split.
func join3396(opts []Option) []Option {
	seen := map[byte]bool{}
	dup := false
	for _, o := range opts {
		if o.Code != 82 && seen[o.Code] {
			dup = true
		}
		seen[o.Code] = true
	}
	if !dup {
		return opts
	}
	var out []Option
	at := map[byte]int{}
	for _, o := range opts {
		if i, ok := at[o.Code]; ok && o.Code != 82 {
			out[i].Data = append(out[i].Data, o.Data...)
			continue
		}
		at[o.Code] = len(out)
		out = append(out, o)
	}
	return out
}

// Marshal writes a message. Options longer than 255 bytes are split, as RFC 3396 allows.
func (m *Message) Marshal() []byte {
	b := make([]byte, 236, 576)
	b[0], b[1], b[2], b[3] = m.Op, m.HType, m.HLen, m.Hops
	binary.BigEndian.PutUint32(b[4:8], m.XID)
	binary.BigEndian.PutUint16(b[8:10], m.Secs)
	binary.BigEndian.PutUint16(b[10:12], m.Flags)
	put4 := func(at int, a netip.Addr) {
		if a.Is4() {
			x := a.As4()
			copy(b[at:at+4], x[:])
		}
	}
	put4(12, m.CIAddr)
	put4(16, m.YIAddr)
	put4(20, m.SIAddr)
	put4(24, m.GIAddr)
	copy(b[28:44], m.CHAddr[:])
	copy(b[44:108], m.SName[:])
	copy(b[108:236], m.File[:])
	if !m.Cookie {
		return b
	}
	b = binary.BigEndian.AppendUint32(b, 0x63825363)
	for _, o := range m.Options {
		data := o.Data
		for {
			n := len(data)
			if n > 255 {
				n = 255
			}
			b = append(b, o.Code, byte(n))
			b = append(b, data[:n]...)
			data = data[n:]
			if len(data) == 0 {
				break
			}
		}
	}
	b = append(b, 255)
	// Some clients refuse a message shorter than BOOTP's 300 bytes.
	for len(b) < 300 {
		b = append(b, 0)
	}
	return b
}

// Get returns an option's data.
func (m *Message) Get(code byte) ([]byte, bool) {
	for _, o := range m.Options {
		if o.Code == code {
			return o.Data, true
		}
	}
	return nil, false
}

// Remove takes every option of a code out, and says whether there was one.
func (m *Message) Remove(code byte) bool {
	found := false
	out := m.Options[:0]
	for _, o := range m.Options {
		if o.Code == code {
			found = true
			continue
		}
		out = append(out, o)
	}
	m.Options = out
	return found
}

// Add puts an option before the end, so option 82 is last, as RFC 3046 asks.
func (m *Message) Add(code byte, data []byte) {
	m.Options = append(m.Options, Option{Code: code, Data: data})
}

// Type is the DHCP message type, option 53, or 0 for BOOTP.
func (m *Message) Type() byte {
	if d, ok := m.Get(53); ok && len(d) == 1 {
		return d[0]
	}
	return 0
}

// MAC is the client's hardware address, as text.
func (m *Message) MAC() string {
	n := int(m.HLen)
	if n > 16 {
		n = 16
	}
	parts := make([]string, n)
	for i := 0; i < n; i++ {
		parts[i] = fmt.Sprintf("%02x", m.CHAddr[i])
	}
	return strings.Join(parts, ":")
}

// Broadcast says the client asked for its reply by broadcast.
func (m *Message) Broadcast() bool { return m.Flags&0x8000 != 0 }

// Sub is one relay agent information sub-option.
type Sub struct {
	Code byte
	Data []byte
}

// ErrAgentInfoTooLong is an option 82 that can't be written: a sub-option over 255 bytes, or the
// whole over 255 (RFC 3046 does not allow it to be split across options).
var ErrAgentInfoTooLong = errors.New("relay agent information is over 255 bytes, or a sub-option is")

// AgentInfo writes option 82's sub-options. It refuses what would not fit, rather than let a
// length byte wrap and corrupt the option.
func AgentInfo(subs []Sub) ([]byte, error) {
	var b []byte
	for _, s := range subs {
		if len(s.Data) > 255 {
			return nil, ErrAgentInfoTooLong
		}
		b = append(b, s.Code, byte(len(s.Data)))
		b = append(b, s.Data...)
	}
	if len(b) > 255 {
		return nil, ErrAgentInfoTooLong
	}
	return b, nil
}

// ParseAgentInfo reads option 82's sub-options.
func ParseAgentInfo(b []byte) ([]Sub, error) {
	var out []Sub
	for i := 0; i < len(b); {
		if i+2 > len(b) || i+2+int(b[i+1]) > len(b) {
			return nil, errors.New("a sub-option runs past the end")
		}
		out = append(out, Sub{Code: b[i], Data: append([]byte(nil), b[i+2:i+2+int(b[i+1])]...)})
		i += 2 + int(b[i+1])
	}
	return out, nil
}

// Checksum is the internet checksum of b, with a running sum to start from.
func Checksum(sum uint32, b []byte) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// ErrNotIPv4 is IPv4UDP's refusal of an address that isn't IPv4, the zero address included.
var ErrNotIPv4 = errors.New("not an IPv4 address")

// IPv4UDP wraps a payload in IPv4 and UDP headers, with both checksums, for a packet socket. It
// refuses a source or destination that isn't IPv4, such as the zero address an interface with no
// IPv4 address gives, rather than panic.
func IPv4UDP(src, dst netip.Addr, sport, dport uint16, payload []byte) ([]byte, error) {
	if !src.Is4() || !dst.Is4() {
		return nil, ErrNotIPv4
	}
	ul := 8 + len(payload)
	ip := make([]byte, 20, 20+ul)
	ip[0], ip[8], ip[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+ul))
	s, d := src.As4(), dst.As4()
	copy(ip[12:16], s[:])
	copy(ip[16:20], d[:])
	binary.BigEndian.PutUint16(ip[10:12], Checksum(0, ip[:20]))
	udp := make([]byte, 8, ul)
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	binary.BigEndian.PutUint16(udp[4:6], uint16(ul))
	udp = append(udp, payload...)
	var pseudo uint32
	pseudo += uint32(binary.BigEndian.Uint16(s[0:2])) + uint32(binary.BigEndian.Uint16(s[2:4]))
	pseudo += uint32(binary.BigEndian.Uint16(d[0:2])) + uint32(binary.BigEndian.Uint16(d[2:4]))
	pseudo += 17 + uint32(ul)
	c := Checksum(pseudo, udp)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], c)
	return append(ip, udp...), nil
}

// Discover builds a DHCPDISCOVER from a MAC, with the broadcast flag set.
func Discover(xid uint32, mac [6]byte) []byte {
	m := &Message{Op: 1, HType: 1, HLen: 6, XID: xid, Flags: 0x8000, Cookie: true}
	copy(m.CHAddr[:], mac[:])
	m.Add(53, []byte{1})
	m.Add(55, []byte{1, 3, 54})
	return m.Marshal()
}

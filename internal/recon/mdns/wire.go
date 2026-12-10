// Package mdns is the mDNS relay (A-109): one way and by service type, from where devices are to
// where clients are, with what a query says about the clients' side taken out.
//
// The wire format is read and written here rather than with golang.org/x/net/dns/dnsmessage,
// which refuses a label holding a dot, and mDNS instance names often have one: "Mr. Smith's
// Printer". Only what the relay needs is decoded: names everywhere, PTR, SRV, NSEC and CNAME
// targets, and A and AAAA. Any other record's data is kept as it came, which is right for those
// with no names in them, and those with names are never relayed.
package mdns

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

// Record types the relay knows.
const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypePTR   uint16 = 12
	TypeHINFO uint16 = 13
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	TypeSRV   uint16 = 33
	TypeOPT   uint16 = 41
	TypeNSEC  uint16 = 47
	TypeANY   uint16 = 255
)

const classIN = 1

// Name is a domain name as its labels, each as it was on the wire. A label can hold a dot.
type Name []string

// Key is the name for comparing: mDNS names are without case (RFC 6762 section 16), for ASCII.
func (n Name) Key() string {
	var b strings.Builder
	for _, l := range n {
		b.WriteString(asciiLower(l))
		b.WriteByte(0)
	}
	return b.String()
}

// String is the name as written, with a dot or backslash inside a label escaped.
func (n Name) String() string {
	if len(n) == 0 {
		return "."
	}
	var b strings.Builder
	for _, l := range n {
		for i := 0; i < len(l); i++ {
			if l[i] == '.' || l[i] == '\\' {
				b.WriteByte('\\')
			}
			b.WriteByte(l[i])
		}
		b.WriteByte('.')
	}
	return b.String()
}

// HasSuffix reports whether the name ends with these labels, without case.
func (n Name) HasSuffix(s Name) bool {
	if len(s) > len(n) {
		return false
	}
	off := len(n) - len(s)
	for i := range s {
		if !strings.EqualFold(n[off+i], s[i]) {
			return false
		}
	}
	return true
}

// ParseName reads a presentation name: labels split on dots, a backslash escaping the next
// character. A trailing dot is optional.
func ParseName(s string) Name {
	var out Name
	var cur strings.Builder
	esc := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case esc:
			cur.WriteByte(c)
			esc = false
		case c == '\\':
			esc = true
		case c == '.':
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// Question is one question. QU is the top bit of the class: a unicast reply is asked for.
type Question struct {
	Name  Name
	Type  uint16
	Class uint16
	QU    bool
}

// RR is one resource record. Flush is the top bit of the class, cache-flush: the record is unique
// to its owner (RFC 6762 section 10.2).
type RR struct {
	Name  Name
	Type  uint16
	Class uint16
	Flush bool
	TTL   uint32
	// Data is the record's data as it came, for types not decoded below.
	Data []byte
	// Target is a PTR's, CNAME's or SRV's name, and an NSEC's next name.
	Target Name
	// SRV's numbers.
	Priority, Weight, Port uint16
	// NSEC's type bitmaps, after the next name.
	Bitmap []byte
	// A and AAAA.
	Addr netip.Addr
}

// Msg is a whole message.
type Msg struct {
	ID         uint16
	Flags      uint16
	Questions  []Question
	Answers    []RR
	Authority  []RR
	Additional []RR
}

// Response reports whether QR is set.
func (m *Msg) Response() bool { return m.Flags&0x8000 != 0 }

var (
	errShort   = errors.New("mdns: message too short")
	errPointer = errors.New("mdns: bad name pointer")
	errName    = errors.New("mdns: name too long")
	errBudget  = errors.New("mdns: names expand to more than the message can hold")
)

// Parse reads a message.
func Parse(b []byte) (*Msg, error) {
	if len(b) < 12 {
		return nil, errShort
	}
	m := &Msg{ID: binary.BigEndian.Uint16(b), Flags: binary.BigEndian.Uint16(b[2:])}
	counts := [4]int{}
	for i := range counts {
		counts[i] = int(binary.BigEndian.Uint16(b[4+2*i:]))
	}
	// A name is built from bytes that compression can point at again, so what a message decodes to
	// is capped: a 12 byte record can stand for a 255 byte name.
	budget := 8*len(b) + 1024
	off := 12
	for i := 0; i < counts[0]; i++ {
		n, o, err := readName(b, off, &budget)
		if err != nil {
			return nil, err
		}
		if o+4 > len(b) {
			return nil, errShort
		}
		cl := binary.BigEndian.Uint16(b[o+2:])
		m.Questions = append(m.Questions, Question{Name: n, Type: binary.BigEndian.Uint16(b[o:]), Class: cl & 0x7fff, QU: cl&0x8000 != 0})
		off = o + 4
	}
	sections := []*[]RR{&m.Answers, &m.Authority, &m.Additional}
	for s, sec := range sections {
		for i := 0; i < counts[s+1]; i++ {
			rr, o, err := readRR(b, off, &budget)
			if err != nil {
				return nil, err
			}
			*sec = append(*sec, rr)
			off = o
		}
	}
	return m, nil
}

func readName(b []byte, off int, budget *int) (Name, int, error) {
	var n Name
	end := -1
	total := 0
	for jumps := 0; ; {
		if off >= len(b) {
			return nil, 0, errShort
		}
		c := int(b[off])
		switch c & 0xc0 {
		case 0x00:
			if c == 0 {
				if end < 0 {
					end = off + 1
				}
				return n, end, nil
			}
			if off+1+c > len(b) {
				return nil, 0, errShort
			}
			total += c + 1
			if total > 255 {
				return nil, 0, errName
			}
			if *budget -= c + 1; *budget < 0 {
				return nil, 0, errBudget
			}
			n = append(n, string(b[off+1:off+1+c]))
			off += 1 + c
		case 0xc0:
			if off+1 >= len(b) {
				return nil, 0, errShort
			}
			if end < 0 {
				end = off + 2
			}
			if jumps++; jumps > 32 {
				return nil, 0, errPointer
			}
			p := int(binary.BigEndian.Uint16(b[off:]) & 0x3fff)
			if p >= off {
				// Pointers only go back, so a loop can't be made.
				return nil, 0, errPointer
			}
			off = p
		default:
			return nil, 0, errPointer
		}
	}
}

func readRR(b []byte, off int, budget *int) (RR, int, error) {
	n, o, err := readName(b, off, budget)
	if err != nil {
		return RR{}, 0, err
	}
	if o+10 > len(b) {
		return RR{}, 0, errShort
	}
	rr := RR{Name: n, Type: binary.BigEndian.Uint16(b[o:]), TTL: binary.BigEndian.Uint32(b[o+4:])}
	cl := binary.BigEndian.Uint16(b[o+2:])
	rr.Class, rr.Flush = cl&0x7fff, cl&0x8000 != 0
	if rr.Type == TypeOPT {
		rr.Class, rr.Flush = cl, false
	}
	l := int(binary.BigEndian.Uint16(b[o+8:]))
	start := o + 10
	if start+l > len(b) {
		return RR{}, 0, errShort
	}
	data := b[start : start+l]
	rr.Data = append([]byte(nil), data...)
	var after int
	switch rr.Type {
	case TypePTR, TypeCNAME, TypeNS:
		if rr.Target, after, err = readName(b, start, budget); err != nil {
			return RR{}, 0, err
		}
		if after > start+l {
			return RR{}, 0, errShort
		}
	case TypeSRV:
		if l < 7 {
			return RR{}, 0, errShort
		}
		rr.Priority, rr.Weight, rr.Port = binary.BigEndian.Uint16(data), binary.BigEndian.Uint16(data[2:]), binary.BigEndian.Uint16(data[4:])
		if rr.Target, after, err = readName(b, start+6, budget); err != nil {
			return RR{}, 0, err
		}
		if after > start+l {
			return RR{}, 0, errShort
		}
	case TypeNSEC:
		t, after, err := readName(b, start, budget)
		if err != nil || after > start+l {
			return RR{}, 0, errShort
		}
		rr.Target, rr.Bitmap = t, append([]byte(nil), b[after:start+l]...)
	case TypeA:
		if l != 4 {
			return RR{}, 0, errShort
		}
		rr.Addr = netip.AddrFrom4([4]byte(data))
	case TypeAAAA:
		if l != 16 {
			return RR{}, 0, errShort
		}
		rr.Addr = netip.AddrFrom16([16]byte(data))
	}
	return rr, start + l, nil
}

// Pack writes a message, compressing names where RFC 6762 lets it.
func (m *Msg) Pack() ([]byte, error) {
	w := &writer{at: map[string]int{}}
	w.u16(m.ID)
	w.u16(m.Flags)
	for _, n := range []int{len(m.Questions), len(m.Answers), len(m.Authority), len(m.Additional)} {
		w.u16(uint16(n))
	}
	for _, q := range m.Questions {
		if err := w.name(q.Name, true); err != nil {
			return nil, err
		}
		w.u16(q.Type)
		cl := q.Class
		if q.QU {
			cl |= 0x8000
		}
		w.u16(cl)
	}
	for _, sec := range [][]RR{m.Answers, m.Authority, m.Additional} {
		for _, rr := range sec {
			if err := w.rr(rr); err != nil {
				return nil, err
			}
		}
	}
	return w.b, nil
}

type writer struct {
	b  []byte
	at map[string]int // a name's suffix, by key, to where it was written
}

func (w *writer) u16(v uint16) { w.b = binary.BigEndian.AppendUint16(w.b, v) }

func (w *writer) name(n Name, compress bool) error {
	total := 0
	for i := range n {
		if l := len(n[i]); l == 0 || l > 63 {
			return errName
		}
		total += len(n[i]) + 1
	}
	if total > 255 {
		return errName
	}
	for i := range n {
		key := n[i:].Key()
		if compress {
			if p, ok := w.at[key]; ok {
				w.u16(0xc000 | uint16(p))
				return nil
			}
			if len(w.b) < 0x3fff {
				w.at[key] = len(w.b)
			}
		}
		w.b = append(w.b, byte(len(n[i])))
		w.b = append(w.b, n[i]...)
	}
	w.b = append(w.b, 0)
	return nil
}

func (w *writer) rr(rr RR) error {
	if err := w.name(rr.Name, true); err != nil {
		return err
	}
	w.u16(rr.Type)
	cl := rr.Class
	if rr.Flush {
		cl |= 0x8000
	}
	w.u16(cl)
	w.b = binary.BigEndian.AppendUint32(w.b, rr.TTL)
	lenAt := len(w.b)
	w.u16(0)
	start := len(w.b)
	switch rr.Type {
	case TypePTR, TypeCNAME, TypeNS:
		if err := w.name(rr.Target, true); err != nil {
			return err
		}
	case TypeSRV:
		w.u16(rr.Priority)
		w.u16(rr.Weight)
		w.u16(rr.Port)
		if err := w.name(rr.Target, true); err != nil {
			return err
		}
	case TypeNSEC:
		// RFC 6762 section 18.14 lets NSEC's name be compressed, but not every reader takes it.
		if err := w.name(rr.Target, false); err != nil {
			return err
		}
		w.b = append(w.b, rr.Bitmap...)
	case TypeA:
		a := rr.Addr.Unmap().As4()
		w.b = append(w.b, a[:]...)
	case TypeAAAA:
		a := rr.Addr.As16()
		w.b = append(w.b, a[:]...)
	default:
		w.b = append(w.b, rr.Data...)
	}
	binary.BigEndian.PutUint16(w.b[lenAt:], uint16(len(w.b)-start))
	return nil
}

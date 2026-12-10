package fw

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// A tiny MMDB writer, so a test's database holds only documentation ranges and private AS numbers.
// Nothing from a real database goes in a fixture.

type mmNode struct {
	kids [2]*mmNode
	data int // offset into the data section, plus one. Zero means none
}

// mmWriter builds a database from prefixes.
type mmWriter struct {
	root  *mmNode
	data  []byte
	typ   string
	count int
	built time.Time // the build time in the metadata; now if zero
}

func (w *mmWriter) buildTime() time.Time {
	if w.built.IsZero() {
		return time.Now()
	}
	return w.built
}

func newMMWriter(typ string) *mmWriter { return &mmWriter{root: &mmNode{}, typ: typ} }

func mmString(s string) []byte {
	if len(s) >= 29 {
		return append([]byte{byte(2<<5 | 29), byte(len(s) - 29)}, s...)
	}
	return append([]byte{byte(2<<5 | len(s))}, s...)
}

func mmUint32(n uint32) []byte {
	b := binary.BigEndian.AppendUint32(nil, n)
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	return append([]byte{byte(6<<5 | len(b))}, b...)
}

// mmMap writes a map. Keys go in the order given.
func mmMap(kv ...any) []byte {
	out := []byte{byte(7<<5 | len(kv)/2)}
	for i := 0; i < len(kv); i += 2 {
		out = append(out, mmString(kv[i].(string))...)
		switch v := kv[i+1].(type) {
		case string:
			out = append(out, mmString(v)...)
		case uint32:
			out = append(out, mmUint32(v)...)
		case []byte:
			out = append(out, v...)
		}
	}
	return out
}

func (w *mmWriter) add(prefix string, value []byte) {
	p := netip.MustParsePrefix(prefix)
	off := len(w.data)
	w.data = append(w.data, value...)
	bits := p.Bits()
	addr := p.Addr().As16()
	if p.Addr().Is4() {
		bits += 96
		v4 := p.Addr().As4()
		addr = [16]byte{}
		copy(addr[12:], v4[:])
	}
	n := w.root
	for i := 0; i < bits; i++ {
		b := addr[i/8] >> (7 - i%8) & 1
		if n.kids[b] == nil {
			n.kids[b] = &mmNode{}
		}
		n = n.kids[b]
	}
	n.data = off + 1
	w.count++
}

// bytes writes the file: a search tree of 32-bit records, the data section and the metadata.
func (w *mmWriter) bytes() []byte {
	var nodes []*mmNode
	var walk func(*mmNode)
	index := map[*mmNode]int{}
	walk = func(n *mmNode) {
		if n == nil || n.data != 0 {
			return
		}
		index[n] = len(nodes)
		nodes = append(nodes, n)
		walk(n.kids[0])
		walk(n.kids[1])
	}
	walk(w.root)
	count := len(nodes)
	rec := func(n *mmNode) uint32 {
		switch {
		case n == nil:
			return uint32(count) // no data
		case n.data != 0:
			return uint32(count + 16 + n.data - 1)
		}
		return uint32(index[n])
	}
	var out []byte
	for _, n := range nodes {
		out = binary.BigEndian.AppendUint32(out, rec(n.kids[0]))
		out = binary.BigEndian.AppendUint32(out, rec(n.kids[1]))
	}
	out = append(out, make([]byte, 16)...)
	out = append(out, w.data...)
	out = append(out, 0xab, 0xcd, 0xef)
	out = append(out, "MaxMind.com"...)
	meta := mmMap("node_count", uint32(count), "record_size", uint16Word(32), "ip_version", uint16Word(6),
		"database_type", w.typ, "languages", []byte{0, 4}, "binary_format_major_version", uint16Word(2),
		"binary_format_minor_version", uint16Word(0), "build_epoch", mmUint64(uint64(w.buildTime().Unix())), "description", mmMap("en", "test"))
	return append(out, meta...)
}

func uint16Word(n uint16) []byte {
	b := binary.BigEndian.AppendUint16(nil, n)
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	return append([]byte{byte(5<<5 | len(b))}, b...)
}

func mmUint64(n uint64) []byte {
	b := binary.BigEndian.AppendUint64(nil, n)
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	// Extended type: 0 in the top bits, then 9 - 7.
	return append([]byte{byte(len(b)), 2}, b...)
}

func countryRecord(code string) []byte {
	return mmMap("country", mmMap("iso_code", code, "names", mmMap("en", "Name of "+code)))
}

func asnRecord(n uint32, org string) []byte {
	return mmMap("autonomous_system_number", n, "autonomous_system_organization", org)
}

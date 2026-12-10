package dhcpwire

import (
	"bytes"
	"testing"
)

// pkt builds a request by hand: the 236 byte header, the cookie, and the options as given.
func pkt(file, sname []byte, opts ...[]byte) []byte {
	b := make([]byte, 236)
	b[0], b[1], b[2] = 1, 1, 6
	copy(b[44:108], sname)
	copy(b[108:236], file)
	b = append(b, 0x63, 0x82, 0x53, 0x63)
	for _, o := range opts {
		b = append(b, o...)
	}
	return append(b, 255)
}

func opt(code byte, data ...byte) []byte { return append([]byte{code, byte(len(data))}, data...) }

// An option split over instances is read as one (RFC 3396), wherever its pieces are; option 82
// is not joined (RFC 3046). Controls: a lone option, and a long option marshalled and read back.
func TestParseJoinsSplitOptions(t *testing.T) {
	m, err := Parse(pkt(nil, nil, opt(43, 0xaa, 0xbb), opt(6, 9), opt(43, 0xcc), opt(53, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := m.Get(43); !bytes.Equal(d, []byte{0xaa, 0xbb, 0xcc}) {
		t.Errorf("option 43 = %x, want aabbcc", d)
	}
	if d, _ := m.Get(6); !bytes.Equal(d, []byte{9}) || m.Type() != 1 {
		t.Errorf("a lone option changed: %x type %d", d, m.Type())
	}
	if len(m.Options) != 3 || m.Options[0].Code != 43 || m.Options[1].Code != 6 || m.Options[2].Code != 53 {
		t.Errorf("order: %+v", m.Options)
	}
	two, err := Parse(pkt(nil, nil, opt(82, 1, 1, 'a'), opt(82, 2, 1, 'b')))
	if err != nil {
		t.Fatal(err)
	}
	if n := 0; true {
		for _, o := range two.Options {
			if o.Code == 82 {
				n++
			}
		}
		if n != 2 {
			t.Errorf("option 82 instances = %d, want 2 (never joined)", n)
		}
	}
	long := bytes.Repeat([]byte{0x5a}, 600)
	m = &Message{Op: 1, HType: 1, HLen: 6, Cookie: true, Options: []Option{{Code: 77, Data: long}}}
	back, err := Parse(m.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := back.Get(77); !bytes.Equal(d, long) {
		t.Errorf("a 600 byte option came back as %d bytes", len(d))
	}
}

// Option 52 puts options in file, sname or both; they are read, the fields are cleared and 52 is
// taken out. Controls: no 52 leaves a boot file name alone and reads no options from it.
func TestParseHonoursOverload(t *testing.T) {
	file := append(opt(82, 1, 1, 'f'), 255)
	sname := append(opt(77, 'x'), 255)
	for _, c := range []struct {
		val        byte
		in82, in77 bool
	}{{1, true, false}, {2, false, true}, {3, true, true}} {
		m, err := Parse(pkt(file, sname, opt(52, c.val), opt(53, 1)))
		if err != nil {
			t.Fatalf("overload %d: %v", c.val, err)
		}
		_, g82 := m.Get(82)
		_, g77 := m.Get(77)
		_, g52 := m.Get(52)
		if g82 != c.in82 || g77 != c.in77 || g52 {
			t.Errorf("overload %d: 82=%v 77=%v 52=%v", c.val, g82, g77, g52)
		}
		if c.in82 && m.File != [128]byte{} || c.in77 && m.SName != [64]byte{} {
			t.Errorf("overload %d: a field read as options still holds them", c.val)
		}
		// What leaves is the same message: parse it again.
		back, err := Parse(m.Marshal())
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := back.Get(82); ok != c.in82 {
			t.Errorf("overload %d: 82 after a round trip = %v", c.val, ok)
		}
	}
	name := append([]byte("pxelinux.0"), 0)
	m, err := Parse(pkt(name, []byte("srv"), opt(53, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Get(82); ok || !bytes.HasPrefix(m.File[:], []byte("pxelinux.0")) || len(m.Options) != 1 {
		t.Errorf("without option 52 the file field was read as options: %+v", m.Options)
	}
	for _, bad := range []byte{0, 4, 255} {
		if _, err := Parse(pkt(file, sname, opt(52, bad))); err == nil {
			t.Errorf("option 52 = %d was accepted", bad)
		}
	}
	if _, err := Parse(pkt(file, sname, []byte{52, 2, 1, 1})); err == nil {
		t.Error("an option 52 two bytes long was accepted")
	}
	if _, err := Parse(pkt(append(make([]byte, 126), 82, 9), nil, opt(52, 1))); err == nil {
		t.Error("an option in the file field that runs past it was accepted")
	}
}

// Option 82 is refused where it would not fit, not written with a wrapped length. Controls: 255
// bytes in all, and a 255 byte sub-option alone, are written and read back whole.
func TestAgentInfoRefusesWhatWontFit(t *testing.T) {
	big := bytes.Repeat([]byte{1}, 256)
	if _, err := AgentInfo([]Sub{{Code: 1, Data: big}}); err == nil {
		t.Error("a 256 byte sub-option was written")
	}
	if _, err := AgentInfo([]Sub{{Code: 1, Data: big[:200]}, {Code: 2, Data: big[:100]}}); err == nil {
		t.Error("a 304 byte option 82 was written")
	}
	for _, subs := range [][]Sub{{{Code: 1, Data: big[:253]}}, {{Code: 1, Data: big[:100]}, {Code: 2, Data: big[:149]}}, {{Code: 1, Data: nil}}} {
		b, err := AgentInfo(subs)
		if err != nil {
			t.Fatalf("%d subs: %v", len(subs), err)
		}
		got, err := ParseAgentInfo(b)
		if err != nil || len(got) != len(subs) {
			t.Fatalf("round trip: %v %v", got, err)
		}
		for i := range subs {
			if !bytes.Equal(got[i].Data, subs[i].Data) {
				t.Errorf("sub %d changed", i)
			}
		}
	}
}

// Every prefix of a valid message, and a body of hostile options, parse or fail without a panic
// (fuzz-style; DHCPv4 only, the v6 parsers are in v6.go).
func TestParseTruncatedAndHostile(t *testing.T) {
	full := pkt(append(opt(82, 1, 1, 'f'), 255), append(opt(77, 'x'), 255), opt(52, 3), opt(43, 1, 2), opt(43, 3), opt(82, 1, 1, 'a'))
	for n := 0; n <= len(full); n++ {
		m, err := Parse(full[:n])
		if n >= 236 && err == nil && m == nil {
			t.Fatalf("%d bytes: nil message and no error", n)
		}
	}
	if _, err := Parse(full); err != nil {
		t.Fatalf("the whole message: %v", err)
	}
	for _, body := range [][]byte{{43}, {43, 5, 1}, {52}, {52, 0}, {82, 255}, {255}, {0, 0, 0}, bytes.Repeat([]byte{43, 0}, 500)} {
		b := append(pkt(nil, nil)[:240], body...)
		Parse(b)
	}
}

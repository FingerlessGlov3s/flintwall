package mdns

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func label(s string) []byte { return append([]byte{byte(len(s))}, s...) }

// msg builds a response with the given answers by hand: records are name bytes, type, rdlength
// as written (not as long as the data, where a test wants that) and rdata.
func rrBytes(name []byte, typ uint16, rdlen int, rdata []byte) []byte {
	b := append([]byte(nil), name...)
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint32(b, 120)
	b = binary.BigEndian.AppendUint16(b, uint16(rdlen))
	return append(b, rdata...)
}

func response(n int, rrs ...[]byte) []byte {
	b := make([]byte, 12)
	b[2] = 0x84
	binary.BigEndian.PutUint16(b[6:], uint16(n))
	for _, r := range rrs {
		b = append(b, r...)
	}
	return b
}

// A name in a record's data that ends past the record's length is an error, for every type that
// holds one. Controls: the same record with the right length parses to the right target,
// and so does one whose data is a pointer to a name earlier in the message.
func TestRecordNamesStayInsideTheRecord(t *testing.T) {
	owner := append(label("host"), append(label("local"), 0)...) // 12: "host.local"
	ptrToOwner := []byte{0xc0, 12}
	target := append(label("foo"), 0)
	srv := append([]byte{0, 1, 0, 2, 0x1f, 0x90}, target...)
	for _, c := range []struct {
		name string
		typ  uint16
		data []byte
		want string
	}{
		{"PTR", TypePTR, target, "foo"}, {"CNAME", TypeCNAME, target, "foo"}, {"NS", TypeNS, target, "foo"},
		{"SRV", TypeSRV, srv, "foo"},
	} {
		// The record claims no data (an SRV: only its numbers) and the name is read from the next
		// record's owner, which the old check allowed because it is inside the message.
		nums := len(c.data) - len(target)
		next := rrBytes(target, TypeA, 4, []byte{192, 0, 2, 1})
		short := response(2, rrBytes(owner, c.typ, nums, c.data[:nums]), next)
		if _, err := Parse(short); err == nil {
			t.Errorf("%s: a name running past its record was accepted", c.name)
		}
		ok, err := Parse(response(2, rrBytes(owner, c.typ, len(c.data), c.data), next))
		if err != nil {
			t.Fatalf("%s control: %v", c.name, err)
		}
		if got := ok.Answers[0].Target.String(); got != c.want+"." && got != c.want {
			t.Errorf("%s control: target %q", c.name, got)
		}
	}
	// Control: data that is a pointer back at the owner's name.
	m, err := Parse(response(1, rrBytes(owner, TypePTR, 2, ptrToOwner)))
	if err != nil || len(m.Answers) != 1 {
		t.Fatalf("pointer data: %v", err)
	}
}

// Records whose data points at a long name again and again decode to far more than the datagram
// holds; the message is refused once names pass a budget. Control: a few of the same
// records parse (ordinary compressed responses are in core_test.go).
func TestNameExpansionIsBounded(t *testing.T) {
	long := append(append(append(label(string(bytes.Repeat([]byte("a"), 63))), label(string(bytes.Repeat([]byte("b"), 63)))...),
		label(string(bytes.Repeat([]byte("c"), 63)))...), label(string(bytes.Repeat([]byte("d"), 60)))...)
	long = append(long, 0) // at offset 12, 254 bytes
	ptr := []byte{0xc0, 12}
	rec := rrBytes(ptr, TypePTR, 2, ptr)
	build := func(n int) []byte {
		rrs := [][]byte{rrBytes(long, TypePTR, 2, ptr)}
		for i := 1; i < n; i++ {
			rrs = append(rrs, rec)
		}
		return response(n, rrs...)
	}
	big := build(630) // about 9000 bytes
	if len(big) > 9200 || len(big) < 8500 {
		t.Fatalf("test datagram is %d bytes", len(big))
	}
	if _, err := Parse(big); err == nil {
		t.Error("a datagram that decodes to over 300 KB was parsed")
	}
	if m, err := Parse(build(3)); err != nil || len(m.Answers) != 3 {
		t.Errorf("control: three records: %v", err)
	}
}

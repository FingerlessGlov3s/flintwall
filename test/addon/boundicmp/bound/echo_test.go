package bound

import (
	"bytes"
	"net/netip"
	"testing"
)

// The layouts are written out here by hand, from RFC 792, RFC 4443 and the kernel's
// include/uapi/linux/errqueue.h and in.h/in6.h, not from the code under test.

func TestBuildEcho(t *testing.T) {
	for _, c := range []struct {
		v6   bool
		want []byte
	}{
		{false, []byte{8, 0, 0, 0, 0, 0, 0x12, 0x34, 'W', '2'}},
		{true, []byte{128, 0, 0, 0, 0, 0, 0x12, 0x34, 'W', '2'}},
	} {
		if got := BuildEcho(c.v6, 0x1234, []byte("W2")); !bytes.Equal(got, c.want) {
			t.Errorf("v6 %v: % x, wanted % x", c.v6, got, c.want)
		}
	}
}

func TestParseEcho(t *testing.T) {
	for _, c := range []struct {
		name  string
		v6    bool
		b     []byte
		seq   int
		reply bool
	}{
		{"ipv4 reply", false, []byte{0, 0, 0xab, 0xcd, 0, 7, 0, 5}, 5, true},
		{"ipv6 reply", true, []byte{129, 0, 0xab, 0xcd, 0, 7, 0x01, 0x02}, 0x102, true},
		{"ipv4 request isn't a reply", false, []byte{8, 0, 0, 0, 0, 0, 0, 5}, 5, false},
		{"ipv6's reply type on ipv4", false, []byte{129, 0, 0, 0, 0, 0, 0, 5}, 5, false},
		{"ipv4's reply type on ipv6", true, []byte{0, 0, 0, 0, 0, 0, 0, 5}, 5, false},
		{"a code that isn't 0", false, []byte{0, 1, 0, 0, 0, 0, 0, 5}, 0, false},
		{"short", false, []byte{0, 0, 0, 0, 0, 0, 0}, 0, false},
	} {
		seq, reply := ParseEcho(c.v6, c.b)
		if reply != c.reply || (reply && seq != c.seq) {
			t.Errorf("%s: seq %d reply %v, wanted %d %v", c.name, seq, reply, c.seq, c.reply)
		}
	}
	// The quoted request an error carries.
	if q, ok := QuotedSeq(false, []byte{8, 0, 0, 0, 0, 9, 0, 3, 'x'}); !ok || q != 3 {
		t.Errorf("quoted ipv4 request: %d %v", q, ok)
	}
	if q, ok := QuotedSeq(true, []byte{128, 0, 0, 0, 0, 9, 1, 0}); !ok || q != 256 {
		t.Errorf("quoted ipv6 request: %d %v", q, ok)
	}
	if _, ok := QuotedSeq(true, []byte{8, 0, 0, 0, 0, 9, 1, 0}); ok {
		t.Error("an ipv4 request read as a quoted ipv6 one")
	}
}

func TestParseExtErr(t *testing.T) {
	// ee_errno 113 (EHOSTUNREACH), origin 2 (ICMP), type 11, code 0, pad, info 0, data 0, then
	// sockaddr_in: family 2, port 0, 198.51.100.18, zero padding.
	v4 := []byte{113, 0, 0, 0, 2, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		2, 0, 0, 0, 198, 51, 100, 18, 0, 0, 0, 0, 0, 0, 0, 0}
	e, ok := ParseExtErr(v4)
	if !ok || e.Errno != 113 || e.OriginName() != "icmp" || e.Type != 11 || e.Code != 0 || e.Offender != netip.MustParseAddr("198.51.100.18") {
		t.Errorf("ipv4 time exceeded: %+v %v", e, ok)
	}
	if !TimeExceeded(Result{Origin: e.OriginName(), ICMPType: int(e.Type)}) {
		t.Error("an ICMP type 11 isn't a time exceeded")
	}
	// ee_errno 101 (ENETUNREACH), origin 3 (ICMP6), type 3, code 0, info 0x5dc in host order,
	// then sockaddr_in6: family 10, port 0, flowinfo 0, 2001:db8:a2::2, scope 0.
	v6 := []byte{101, 0, 0, 0, 3, 3, 0, 0, 0xdc, 0x05, 0, 0, 0, 0, 0, 0,
		10, 0, 0, 0, 0, 0, 0, 0, 0x20, 0x01, 0x0d, 0xb8, 0, 0xa2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0}
	e, ok = ParseExtErr(v6)
	if !ok || e.Errno != 101 || e.OriginName() != "icmp6" || e.Type != 3 || e.Info != 0x5dc || e.Offender != netip.MustParseAddr("2001:db8:a2::2") {
		t.Errorf("ipv6 time exceeded: %+v %v", e, ok)
	}
	if !TimeExceeded(Result{Origin: e.OriginName(), ICMPType: int(e.Type)}) {
		t.Error("an ICMPv6 type 3 isn't a time exceeded")
	}
	// ICMPv6 type 1 code 3, address unreachable, is not.
	if TimeExceeded(Result{Origin: "icmp6", ICMPType: 1}) || TimeExceeded(Result{Origin: "icmp", ICMPType: 3}) {
		t.Error("an unreachable read as a time exceeded")
	}
	// A local error: origin 1, family 0, no offender.
	loc := []byte{90, 0, 0, 0, 1, 0, 0, 0, 0xdc, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	e, ok = ParseExtErr(loc)
	if !ok || e.OriginName() != "local" || e.Offender.IsValid() || e.Info != 1500 {
		t.Errorf("local error: %+v %v", e, ok)
	}
	if _, ok := ParseExtErr(v4[:15]); ok {
		t.Error("a short struct read")
	}
}

package pool

import (
	"net/netip"
	"testing"
)

func TestPieces(t *testing.T) {
	p := Pool{Name: "isp", Prefix: netip.MustParsePrefix("2001:db8:12::/48"), Length: 64}
	for _, c := range []struct {
		id   uint64
		want string
	}{{0, "2001:db8:12::/64"}, {0x10, "2001:db8:12:10::/64"}, {0xffff, "2001:db8:12:ffff::/64"}} {
		got, err := p.Piece(c.id)
		if err != nil || got.String() != c.want {
			t.Errorf("piece %x: %v %v, want %s", c.id, got, err, c.want)
		}
	}
	if _, err := p.Piece(0x10000); err == nil {
		t.Error("a /48 has no piece 10000 at /64")
	}
	// A /60 holds 16, and 10 is the 17th: it waits rather than wrapping.
	small := Pool{Name: "isp", Prefix: netip.MustParsePrefix("2001:db8:12:30::/60"), Length: 64}
	if got, err := small.Piece(0xf); err != nil || got.String() != "2001:db8:12:3f::/64" {
		t.Errorf("piece f of a /60: %v %v", got, err)
	}
	if _, err := small.Piece(0x10); err == nil {
		t.Error("piece 10 of a /60 has to be outside it")
	}
	if n := small.Pieces(); n != 16 {
		t.Errorf("a /60 at /64 is 16 pieces, not %d", n)
	}
	if _, err := (Pool{Name: "x", Length: 64}).Piece(1); err == nil {
		t.Error("a pool with no prefix has no pieces")
	}
}

func TestWithHost(t *testing.T) {
	for _, c := range []struct{ prefix, host, want string }{
		{"2001:db8:12:10::/64", "::1", "2001:db8:12:10::1"},
		{"2001:db8:12:10::/64", "::abcd:1:2:3", "2001:db8:12:10:abcd:1:2:3"},
		// The host part's bits above the prefix's length don't leak in.
		{"2001:db8:12:10::/64", "ffff::1", "2001:db8:12:10::1"},
		{"2001:db8:12:10::/62", "::3:0:0:0:1", "2001:db8:12:13::1"},
	} {
		got := WithHost(netip.MustParsePrefix(c.prefix), netip.MustParseAddr(c.host))
		if got.String() != c.want {
			t.Errorf("%s with %s: %s, want %s", c.prefix, c.host, got, c.want)
		}
	}
}

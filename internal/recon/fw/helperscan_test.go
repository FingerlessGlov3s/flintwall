package fw

import (
	"net/netip"
	"testing"
	"time"
)

// A listing of helper rows walks the connection table once, and counts each helper's connections
// from that walk, IPv4 and IPv6 alike. A walk after an apply, or after the keep time, is
// made again: the control that the cache does not make the answer stale for ever.
func TestHelperRowsShareOneConnectionWalk(t *testing.T) {
	walks := 0
	saved := connWalk
	connWalk = func(fn func(*Conn) bool) (map[tuple]string, error) {
		walks++
		for _, c := range []Conn{
			{Helper: "ftp", Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("198.51.100.1")},
			{Helper: "ftp", Src: netip.MustParseAddr("2001:db8::1"), Dst: netip.MustParseAddr("2001:db8::2")},
			{Helper: "sip", Src: netip.MustParseAddr("192.0.2.3"), Dst: netip.MustParseAddr("198.51.100.1")},
			{Src: netip.MustParseAddr("192.0.2.4"), Dst: netip.MustParseAddr("198.51.100.1")},
		} {
			c := c
			fn(&c)
		}
		return nil, nil
	}
	t.Cleanup(func() { connWalk = saved })
	s := &Firewall{}
	now := time.Now()
	for i := 0; i < 50; i++ {
		got, err := s.hConns.get(now, helperConnCounts)
		if err != nil || got["ftp"] != 2 || got["sip"] != 1 || len(got) != 2 {
			t.Fatalf("counts %v %v", got, err)
		}
	}
	if walks != 1 {
		t.Fatalf("%d walks for 50 rows", walks)
	}
	s.clearStatusReads()
	s.hConns.get(now, helperConnCounts)
	s.hConns.get(now.Add(2*statusKeep), helperConnCounts)
	if walks != 3 {
		t.Errorf("%d walks after a clear and after the keep time, want 3", walks)
	}
}

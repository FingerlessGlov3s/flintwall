package web

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestSourceKey(t *testing.T) {
	for _, c := range []struct {
		in   string
		bits int
		want string
	}{
		{"192.0.2.10", 64, "192.0.2.10"},
		{"::ffff:192.0.2.10", 64, "192.0.2.10"},
		{"2001:db8:1:2:3:4:5:6", 64, "2001:db8:1:2::/64"},
		{"2001:db8:1:2:ffff::1", 64, "2001:db8:1:2::/64"},
		{"2001:db8:1:3::1", 64, "2001:db8:1:3::/64"},
		{"2001:db8:1:2::1", 48, "2001:db8:1::/48"},
		{"fe80::1%eth0", 64, "fe80::/64"},
	} {
		a, err := netip.ParseAddr(c.in)
		if err != nil {
			t.Fatal(err)
		}
		if got := SourceKey(a, c.bits); got != c.want {
			t.Errorf("%s/%d: %s, want %s", c.in, c.bits, got, c.want)
		}
	}
}

func TestRateWindow(t *testing.T) {
	now := time.Now()
	r := NewRate(func() time.Time { return now })
	for i := 0; i < 5; i++ {
		if r.Blocked("a", 5) {
			t.Fatalf("blocked after %d", i)
		}
		r.Fail("a")
	}
	if !r.Blocked("a", 5) {
		t.Error("not blocked at the limit")
	}
	if r.Blocked("b", 5) {
		t.Error("another key blocked")
	}
	now = now.Add(30 * time.Second)
	if !r.Blocked("a", 5) {
		t.Error("window ended early")
	}
	now = now.Add(31 * time.Second)
	if r.Blocked("a", 5) {
		t.Error("still blocked after the window")
	}
	// A limit of 0 is no limit set here (the settings default 10).
	r.Fail("c")
	if r.Blocked("c", 0) {
		t.Error("limit 0 blocks")
	}
}

// Open connections are capped in total and per source before TLS, on both families, and a closed
// connection gives its place back.
func TestConnectionLimits(t *testing.T) {
	for _, fam := range []struct{ network, addr string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		t.Run(fam.network, func(t *testing.T) {
			raw, err := net.Listen(fam.network, fam.addr)
			if err != nil {
				t.Skip(err)
			}
			defer raw.Close()
			var c Counters
			lim := ConnLimits{Max: 3, PerSource: 2, IPv6Bits: 64}
			l := LimitListener(raw, func() ConnLimits { return lim }, &c)
			accepted := make(chan net.Conn, 16)
			go func() {
				for {
					cn, err := l.Accept()
					if err != nil {
						return
					}
					accepted <- cn
				}
			}()
			dial := func() net.Conn {
				cn, err := net.Dial(fam.network, raw.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				return cn
			}
			closed := func(cn net.Conn) bool {
				cn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				_, err := cn.Read(make([]byte, 1))
				ne, timeout := err.(net.Error)
				return err != nil && !(timeout && ne.Timeout())
			}
			c1, c2 := dial(), dial()
			s1, s2 := <-accepted, <-accepted
			c3 := dial() // a third from the same source: over the per-source limit of 2
			if !closed(c3) {
				t.Error("a third connection from one source was kept")
			}
			if c.Conns.Load() != 1 {
				t.Errorf("refusals counted %d", c.Conns.Load())
			}
			// Freeing one place lets the next in: the control.
			s1.Close()
			c1.Close()
			time.Sleep(50 * time.Millisecond)
			c4 := dial()
			s4 := <-accepted
			if closed(c4) {
				t.Error("a connection was refused with room")
			}
			s2.Close()
			s4.Close()
			c2.Close()
			c4.Close()
			// The total cap, across sources: the per-source limit raised so only Max applies.
			lim = ConnLimits{Max: 1, PerSource: 10, IPv6Bits: 64}
			time.Sleep(50 * time.Millisecond)
			d1 := dial()
			<-accepted
			d2 := dial()
			if !closed(d2) {
				t.Error("the total cap did not hold")
			}
			d1.Close()
		})
	}
}

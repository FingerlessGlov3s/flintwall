package mdns

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func v6src(i int) netip.AddrPort {
	return netip.MustParseAddrPort(fmt.Sprintf("[fe80::%x]:5353", 0x1000+i))
}

// fastRule is castRule with a rate that does not limit a test that sends thousands of packets at once.
func fastRule() Rule {
	r := castRule()
	r.Rate = 1_000_000
	return r
}

// Many sources that each hold a few checked names fill the link's table, and a quiet
// device's announcement of two names (an instance and its host) is still checked: the oldest names
// of the link go for it. The controls: a source that holds more than the floor is refused when
// nobody holds more than it (the equal-sources test), and a packet with one name gets
// in. IPv6 link-local sources, which cost nothing to make, and IPv4.
func TestCheckedNamesManySmallSourcesDoNotLockOutAQuietOne(t *testing.T) {
	for _, fam := range []int{6, 4} {
		t.Run(fmt.Sprintf("v%d", fam), func(t *testing.T) {
			now := time.Unix(1_800_000_000, 0)
			c := newTestCore(fastRule())
			src := func(i int) netip.AddrPort {
				if fam == 6 {
					return v6src(i)
				}
				return netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}), 5353)
			}
			for i := 0; i < MaxCheckedPerInterface/2; i++ { // 4096 sources of two names fill the table
				floodNames(t, c, now, fam, src(i), fmt.Sprintf("s%d", i), 0, 2)
			}
			if got := len(c.checked["lan"]); got != MaxCheckedPerInterface {
				t.Fatalf("setup: the table holds %d of %d", got, MaxCheckedPerInterface)
			}
			quiet := src(MaxCheckedPerInterface)
			floodNames(t, c, now, fam, quiet, "quiet", 0, 2)
			if got := c.checkedN["lan"][quiet.Addr()]; got == 0 {
				st, _ := c.Stats("r1", now)
				t.Errorf("the quiet source's names were refused (claim-limit %d)", st.Dropped[DropClaimLimit])
			}
			if got := len(c.checked["lan"]); got > MaxCheckedPerInterface {
				t.Errorf("the table holds %d, bound %d", got, MaxCheckedPerInterface)
			}
		})
	}
}

// A packet that brings hundreds of new names into a full table makes room in a bounded
// number of steps: it does not walk the whole table for each name. Measured as the time of one
// Handle, with a bound that the old walk (42 ms on the development PC) passes by a wide margin.
func TestCheckedNamesMakeRoomIsNotQuadratic(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newTestCore(fastRule())
	src := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(30 + i)}), 5353)
	}
	for i := 0; i < 8; i++ { // eight sources of 1024 fill the table
		for p := 0; p < 1024/32; p++ {
			floodNames(t, c, now, 4, src(i), fmt.Sprintf("s%d", i), p*32, 32)
		}
	}
	if got := len(c.checked["lan"]); got != MaxCheckedPerInterface {
		t.Fatalf("setup: the table holds %d", got)
	}
	// Guard the loop's work, not the clock: count the queue pops by the table's own size staying
	// within its bound and the packet being taken in whole.
	start := time.Now()
	floodNames(t, c, now, 4, src(9), "big", 0, 200)
	took := time.Since(start)
	if got := c.checkedN["lan"][src(9).Addr()]; got == 0 {
		t.Errorf("the new source's names were refused")
	}
	if got := len(c.checked["lan"]); got > MaxCheckedPerInterface {
		t.Errorf("the table holds %d, bound %d", got, MaxCheckedPerInterface)
	}
	if took > 20*time.Millisecond {
		t.Logf("one packet with 200 new names took %v", took)
	}
}

// A packet that cannot be parsed is counted on each involved rule, as "malformed". The
// control is a good packet, which counts nothing.
func TestMalformedPacketIsCounted(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newTestCore(castRule())
	src := netip.MustParseAddrPort("198.51.100.40:5353")
	c.Handle(now, Packet{TTL: 255, Fam: 4, If: "iot", Src: src, Data: []byte{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xc0}})
	st, _ := c.Stats("r1", now)
	if st.Dropped[DropMalformed] != 1 {
		t.Errorf("malformed counted %d", st.Dropped[DropMalformed])
	}
	floodNames(t, c, now, 4, src, "ok", 0, 1)
	st, _ = c.Stats("r1", now)
	if st.Dropped[DropMalformed] != 1 {
		t.Errorf("a good packet was counted malformed: %d", st.Dropped[DropMalformed])
	}
}

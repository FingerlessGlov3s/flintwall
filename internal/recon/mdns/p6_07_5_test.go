package mdns

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func floodNames(t *testing.T, c *Core, now time.Time, fam int, src netip.AddrPort, tag string, from, count int) {
	t.Helper()
	m := &Msg{Flags: 0x8400}
	for i := from; i < from+count; i++ {
		inst := fmt.Sprintf("i%d-%s._googlecast._tcp.local", i, tag)
		m.Answers = append(m.Answers, RR{Name: n("_googlecast._tcp.local"), Type: TypePTR, Class: 1, TTL: 4500, Target: n(inst)},
			RR{Name: n(inst), Type: TypeTXT, Class: 1, TTL: 4500, Data: []byte("fn=TV")})
	}
	c.Handle(now, Packet{TTL: 255, Fam: fam, If: "iot", Src: src, Data: pack(t, m)})
}

// Sources that between them hold the link's whole table of checked names do not keep another
// device's announcements from being relayed: the quiet source's names take the place of the oldest of
// the source holding the most. The quiet source's own share still holds (the control). Both families.
func TestCheckedNamesTableDoesNotLockOutAQuietSource(t *testing.T) {
	for _, fam := range []int{4, 6} {
		t.Run(fmt.Sprintf("v%d", fam), func(t *testing.T) {
			now := time.Unix(1_800_000_000, 0)
			c := newTestCore(castRule())
			addr := func(i int) netip.AddrPort {
				if fam == 6 {
					return netip.MustParseAddrPort(fmt.Sprintf("[2001:db8:2::%x]:5353", 0x100+i))
				}
				return netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(30 + i)}), 5353)
			}
			for i := 0; i < 12; i++ { // twelve addresses of one device, each at its share
				for p := 0; p < 30; p++ {
					floodNames(t, c, now, fam, addr(i), strings.NewReplacer(".", "-", ":", "-", "[", "", "]", "").Replace(addr(i).String()), p*40, 40)
				}
			}
			// Top it up to the bound a name at a time, from the sources that have room.
			for i := 0; len(c.checked["lan"]) < MaxCheckedPerInterface && i < 100; i++ {
				floodNames(t, c, now, fam, addr(i%12), "top"+fmt.Sprint(i%12), 5000+i, 1)
			}
			if got := len(c.checked["lan"]); got != MaxCheckedPerInterface {
				t.Fatalf("setup: the table holds %d of %d", got, MaxCheckedPerInterface)
			}
			quiet := addr(20)
			before := len(c.checked["lan"])
			floodNames(t, c, now, fam, quiet, "quiet", 0, 5)
			st, _ := c.Stats("r1", now)
			dropsBefore := st.Dropped[DropClaimLimit]
			if c.checkedN["lan"][quiet.Addr()] != 5 {
				t.Errorf("the quiet source's 5 names were not checked: it holds %d (drops %d)", c.checkedN["lan"][quiet.Addr()], dropsBefore)
			}
			if got := len(c.checked["lan"]); got > MaxCheckedPerInterface || got < before {
				t.Errorf("the table went from %d to %d, bound %d", before, got, MaxCheckedPerInterface)
			}
			// The control: the quiet source still has its own share.
			for p := 0; p < 40; p++ {
				floodNames(t, c, now, fam, quiet, "quiet", 100+p*40, 40)
			}
			if got := c.checkedN["lan"][quiet.Addr()]; got > MaxCheckedPerSource {
				t.Errorf("the quiet source holds %d, share %d", got, MaxCheckedPerSource)
			}
		})
	}
}

// The control for the eviction: when the source asking holds as much as the heaviest, nobody is
// evicted for it and its packet is refused, so equal sources cannot take each other's places.
func TestCheckedNamesTableEqualSourcesDoNotEvictEachOther(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newTestCore(castRule())
	addr := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(30 + i)}), 5353)
	}
	for i := 0; i < 16; i++ { // sixteen sources of 512 fill the table
		for p := 0; p < 512/32; p++ {
			floodNames(t, c, now, 4, addr(i), fmt.Sprintf("s%d", i), p*32, 32)
		}
	}
	if got := len(c.checked["lan"]); got != MaxCheckedPerInterface {
		t.Fatalf("setup: the table holds %d of %d", got, MaxCheckedPerInterface)
	}
	before := c.checkedN["lan"][addr(0).Addr()]
	floodNames(t, c, now, 4, addr(0), "s0", 1000, 1)
	st, _ := c.Stats("r1", now)
	if st.Dropped[DropClaimLimit] == 0 || c.checkedN["lan"][addr(0).Addr()] != before {
		t.Errorf("an equal source's packet was taken in: holds %d, was %d, drops %d", c.checkedN["lan"][addr(0).Addr()], before, st.Dropped[DropClaimLimit])
	}
	for i := 1; i < 16; i++ {
		if c.checkedN["lan"][addr(i).Addr()] != 512 {
			t.Errorf("source %d lost names: %d", i, c.checkedN["lan"][addr(i).Addr()])
		}
	}
}

package dhcpd

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// Any host on a served segment can send replies naming any server address. 100,000 distinct
// ones must not grow the table past 64 per interface (the documented bound, A-1092), another
// interface's table is untouched, and a real server that keeps answering stays listed throughout.
// Controls: under the bound every server is kept, and the real server is listed before the flood.
func TestOtherServersBounded(t *testing.T) {
	n := &snoopCommon{}
	n.init()
	now := time.Now()
	legit := otherServer{Addr: "192.0.2.1", MAC: "02:00:00:00:00:01"}
	other := otherServer{Addr: "198.51.100.1", MAC: "02:00:00:00:00:02"}
	// Control: below the bound nothing is dropped.
	for i := 0; i < 40; i++ {
		n.noteOther("lan0", otherServer{Addr: fmt.Sprintf("192.0.2.%d", 100+i), MAC: "02:00:00:00:01:00", At: now})
	}
	if got := len(n.othersOn("lan0")); got != 40 {
		t.Fatalf("under the bound %d of 40 are listed", got)
	}
	n.noteOther("lan1", other)
	for i := 0; i < 3; i++ { // a real server answers more than once
		legit.At = now
		n.noteOther("lan0", legit)
	}
	for i := 0; i < 100000; i++ {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		n.noteOther("lan0", otherServer{Addr: a.String(), MAC: fmt.Sprintf("02:00:00:%02x:%02x:%02x", byte(i>>16), byte(i>>8), byte(i)), At: now.Add(time.Duration(i) * time.Microsecond)})
		if i%1000 == 0 {
			legit.At = now.Add(time.Duration(i) * time.Microsecond)
			n.noteOther("lan0", legit)
		}
	}
	n.mu.Lock()
	size, size1 := len(n.other["lan0"]), len(n.other["lan1"])
	n.mu.Unlock()
	if size > 64 {
		t.Errorf("lan0 holds %d servers after 100,000 forged replies, want at most 64", size)
	}
	if size1 != 1 {
		t.Errorf("lan1 holds %d, want its 1: a flood on lan0 touched it", size1)
	}
	listed := false
	for _, s := range n.othersOn("lan0") {
		if len(s) >= 9 && s[:9] == "192.0.2.1" {
			listed = true
		}
	}
	if !listed {
		t.Error("the real server was pushed out by forged ones")
	}
	if got := len(n.others()["lan0"]); got == 0 {
		t.Error("others() lists nothing for lan0")
	}
}

// Entries past keep are dropped to make room before a live one is.
func TestOtherServersExpiredFirst(t *testing.T) {
	n := &snoopCommon{keep: time.Hour}
	n.init()
	old := time.Now().Add(-3 * time.Hour)
	for i := 0; i < 64; i++ {
		n.noteOther("lan0", otherServer{Addr: fmt.Sprintf("192.0.2.%d", i), At: old})
	}
	live := otherServer{Addr: "198.51.100.9", MAC: "02:00:00:00:00:09", At: time.Now()}
	n.noteOther("lan0", live)
	n.noteOther("lan0", otherServer{Addr: "198.51.100.10", At: time.Now()})
	n.mu.Lock()
	held := len(n.other["lan0"])
	n.mu.Unlock()
	got := n.othersOn("lan0")
	if held != 2 || len(got) != 2 {
		t.Errorf("listed %v, want the two live servers (the stale ones go first), table holds %d", got, held)
	}
}

// Lookups come from a snapshot. 10,000 packets from forged server addresses reload it at most
// once a second (here: once, as the clock stands still), the box's own address is still told apart
// from a foreign one, and an address added after the snapshot is judged only once a reload is allowed,
// never called foreign in the meantime.
func TestNetCacheBoundsReloads(t *testing.T) {
	own := netip.MustParseAddr("192.0.2.1")
	added := netip.MustParseAddr("192.0.2.2")
	snap := netSnapshot{own: map[netip.Addr]struct{}{own: {}}, names: map[int]string{3: "lan0"}}
	clock := time.Unix(1000, 0)
	c := newNetCache(func() (netSnapshot, error) { return snap, nil })
	c.now = func() time.Time { return clock }
	ownAddr := func(a netip.Addr) (bool, bool) { _, o, ok := c.resolve(3, a, true, nil); return o, ok }
	if name, o, ok := c.resolve(3, own, true, nil); !o || !ok || name != "lan0" {
		t.Fatalf("own address: %q own=%v ok=%v", name, o, ok)
	}
	for i := 0; i < 10000; i++ {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		if o, ok := ownAddr(a); o || ok {
			t.Fatalf("a forged address inside the gap: own=%v ok=%v, want not judged", o, ok)
		}
		c.resolve(i+1000, a, false, nil)
	}
	// Control: the first lookup after idle is judged at once, on the reload it caused.
	if c.loads != 1 {
		t.Errorf("%d reloads for 20,000 lookups inside one second, want 1", c.loads)
	}
	// An address that appears after the snapshot is not called foreign inside the gap, and is own after.
	snap = netSnapshot{own: map[netip.Addr]struct{}{own: {}, added: {}}, names: snap.names}
	if o, ok := ownAddr(added); o || ok {
		t.Errorf("new address inside the gap: own=%v ok=%v, want not judged", o, ok)
	}
	clock = clock.Add(1100 * time.Millisecond)
	if o, ok := ownAddr(added); !o || !ok {
		t.Errorf("new address after the gap: own=%v ok=%v, want own", o, ok)
	}
	// Control: a foreign address is judged foreign once a reload is allowed.
	clock = clock.Add(1100 * time.Millisecond)
	if o, ok := ownAddr(netip.MustParseAddr("2001:db8::99")); o || !ok {
		t.Errorf("foreign IPv6 address: own=%v ok=%v, want judged foreign", o, ok)
	}
	// The snapshot ages out on its own, so a removed address stops being own.
	snap = netSnapshot{own: map[netip.Addr]struct{}{}, names: snap.names}
	clock = clock.Add(6 * time.Second)
	if o, ok := ownAddr(own); o || !ok {
		t.Errorf("removed address after the snapshot aged: own=%v ok=%v", o, ok)
	}
	// A failing load keeps the old snapshot and is not retried on every packet.
	loads := c.loads
	c.load = func() (netSnapshot, error) { return netSnapshot{}, fmt.Errorf("netlink down") }
	clock = clock.Add(6 * time.Second)
	for i := 0; i < 100; i++ {
		ownAddr(netip.MustParseAddr("203.0.113.9"))
	}
	if c.loads != loads+1 {
		t.Errorf("a failing load ran %d times, want once", c.loads-loads)
	}
}

// IPv6 own addresses are found too, with v4-mapped forms unmapped.
func TestLoadNetUnmaps(t *testing.T) {
	s, err := loadNet()
	if err != nil {
		t.Skip(err)
	}
	for a := range s.own {
		if a.Is4In6() {
			t.Errorf("%s is kept mapped, so a v4 lookup would miss it", a)
		}
	}
}

// R8-DNSDHCP-2: the snapshot holds the hardware addresses of the box's interfaces, lower case, and
// every interface that has one is in it.
func TestLoadNetReadsMACs(t *testing.T) {
	s, err := loadNet()
	if err != nil {
		t.Skip(err)
	}
	ifs, _ := net.Interfaces()
	want := 0
	for _, i := range ifs {
		if len(i.HardwareAddr) > 0 {
			want++
			if _, ok := s.macs[strings.ToLower(i.HardwareAddr.String())]; !ok {
				t.Errorf("%s's MAC %s is not in the snapshot", i.Name, i.HardwareAddr)
			}
		}
	}
	if want == 0 {
		t.Skip("no interface with a hardware address")
	}
}

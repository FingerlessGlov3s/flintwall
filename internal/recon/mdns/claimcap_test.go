package mdns

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// At the interface's cap each new claim puts one out without a walk of the table: the
// oldest by arrival goes, the newest stay, and the time is far under what a walk of 8192 claims for
// each of 200,000 records takes (the walk took 17.8 s on the development PC).
func TestClaimsAtTheCapMakeRoomWithoutAWalk(t *testing.T) {
	c := NewCore(nil)
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	src := func(i int) netip.Addr {
		// IPv6 sources: each claim from its own host, so only the interface cap acts.
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 12: byte(i >> 24), 13: byte(i >> 16), 14: byte(i >> 8), 15: byte(i)})
	}
	const n = 200000
	start := time.Now()
	for i := 0; i < n; i++ {
		c.setClaim("iot", fmt.Sprintf("name%d.local", i), claim{until: now.Add(time.Hour), by: src(i)})
	}
	took := time.Since(start)
	if got := claimCount(c, "iot"); got != MaxClaimsPerInterface {
		t.Fatalf("held %d, want %d", got, MaxClaimsPerInterface)
	}
	if _, ok := c.claims["iot"][fmt.Sprintf("name%d.local", n-1)]; !ok {
		t.Error("the newest claim was put out")
	}
	if _, ok := c.claims["iot"]["name0.local"]; ok {
		t.Error("the oldest claim is still held")
	}
	if took > 3*time.Second {
		t.Errorf("%d claims at the cap took %v", n, took)
	}
	// The queues do not grow past what the table holds.
	if l := len(c.claimQ["iot"]); l > 2*MaxClaimsPerInterface+64 {
		t.Errorf("the arrival queue holds %d", l)
	}
	// One source's own cap puts out that source's oldest, IPv4 this time, and leaves the others.
	c2 := NewCore(nil)
	a := netip.MustParseAddr("192.0.2.7")
	b := netip.MustParseAddr("192.0.2.8")
	c2.setClaim("iot", "other.local", claim{until: now.Add(time.Hour), by: b})
	for i := 0; i < MaxClaimsPerSource+10; i++ {
		c2.setClaim("iot", fmt.Sprintf("a%d.local", i), claim{until: now.Add(time.Hour), by: a})
	}
	if c2.claimBy["iot"][a] != MaxClaimsPerSource || c2.claimBy["iot"][b] != 1 {
		t.Errorf("counts: %v", c2.claimBy["iot"])
	}
	if _, ok := c2.claims["iot"]["a0.local"]; ok {
		t.Error("the source's oldest claim is held")
	}
	if _, ok := c2.claims["iot"]["other.local"]; !ok {
		t.Error("another source's claim was put out")
	}
}

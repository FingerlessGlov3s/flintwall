package fw

import (
	"net/netip"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/bounded"
	"flintwall.org/flintwall/internal/compile/nft"
)

// A-339: an idle address keeps its entry for its own row's hold and no longer, forever never runs
// out, a host a row always answers for has an entry with no connection at all, and none of them
// outlives its row. The control in each is the same address on a row with the default hold.
func TestNPTWanted(t *testing.T) {
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	out := netip.MustParsePrefix("2001:db8:71::/64")
	in := netip.MustParsePrefix("fd00:db8:1::/64")
	key := func(a string) proxyKey { return proxyKey{"wan0", netip.MustParseAddr(a)} }
	rule := func(hold time.Duration, forever bool, always ...string) []nft.NPTProxy {
		r := nft.NPTProxy{Iface: "wan0", Inside: in, Outside: out, Hold: hold, Forever: forever}
		for _, a := range always {
			r.Always = append(r.Always, netip.MustParseAddr(a))
		}
		return []nft.NPTProxy{r}
	}
	idleFor := func(d time.Duration) map[proxyKey]time.Time {
		return map[proxyKey]time.Time{key("2001:db8:71::5"): now.Add(-d)}
	}

	// The default: kept at four minutes, gone at six, and forgotten once gone.
	if w := nptWanted(rule(5*time.Minute, false), nil, idleFor(4*time.Minute), now); !w[key("2001:db8:71::5")] {
		t.Errorf("an address idle four minutes of five should keep its entry: %v", w)
	}
	idle := idleFor(6 * time.Minute)
	if w := nptWanted(rule(5*time.Minute, false), nil, idle, now); len(w) != 0 || len(idle) != 0 {
		t.Errorf("an address idle six minutes of five should go, and be forgotten: %v, idle %v", w, idle)
	}
	// A longer hold keeps the same address, and forever keeps it however old.
	if w := nptWanted(rule(30*time.Minute, false), nil, idleFor(6*time.Minute), now); !w[key("2001:db8:71::5")] {
		t.Errorf("a 30 minute hold should keep an address idle six: %v", w)
	}
	if w := nptWanted(rule(0, true), nil, idleFor(1000*time.Hour), now); !w[key("2001:db8:71::5")] {
		t.Errorf("forever should keep an address however long idle: %v", w)
	}
	// A host always answered for needs no connection, and one in use is wanted as before.
	w := nptWanted(rule(5*time.Minute, false, "2001:db8:71::80"), map[proxyKey]int{key("2001:db8:71::9"): 1}, map[proxyKey]time.Time{}, now)
	if len(w) != 2 || !w[key("2001:db8:71::80")] || !w[key("2001:db8:71::9")] {
		t.Errorf("a host always answered for, and one in use: %v", w)
	}
	if w := nptWanted(rule(5*time.Minute, false), nil, map[proxyKey]time.Time{}, now); len(w) != 0 {
		t.Errorf("with no host named and no connection, nothing is wanted: %v", w)
	}
	// Nothing outlives its row: forever, in use, or on another interface's row.
	idle = idleFor(time.Minute)
	if w := nptWanted(nil, map[proxyKey]int{key("2001:db8:71::9"): 1}, idle, now); len(w) != 0 || len(idle) != 0 {
		t.Errorf("with no row, nothing is wanted: %v, idle %v", w, idle)
	}
	other := []nft.NPTProxy{{Iface: "wan1", Inside: in, Outside: out, Forever: true}}
	if w := nptWanted(other, map[proxyKey]int{key("2001:db8:71::9"): 1}, idleFor(time.Minute), now); len(w) != 0 {
		t.Errorf("a row on another interface covers nothing on wan0: %v", w)
	}
}

// The table of outside addresses has a cap. Hosts on the inside choose their source
// addresses, so each new connection may be a new address: past the cap the new one is refused and
// counted, an address already held still is let in, and a legitimate one is accepted while there is room.
// With a hold the lapsed ones make room (once a gate lets the walk happen); with forever nothing does.
func TestNPTRoomCapsTheTable(t *testing.T) {
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	out := netip.MustParsePrefix("2001:db8:71::/64")
	in := netip.MustParsePrefix("fd00:db8:1::/64")
	rules := func(forever bool) []nft.NPTProxy {
		return []nft.NPTProxy{{Iface: "wan0", Inside: in, Outside: out, Hold: 5 * time.Minute, Forever: forever}}
	}
	key := func(i int) proxyKey {
		return proxyKey{"wan0", netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0x71, 0, 0, 0, 0, 0, 0, 0, 0, byte(i >> 8), byte(i)})}
	}
	const max = 50
	for _, forever := range []bool{false, true} {
		rs := rules(forever)
		refs, idle := map[proxyKey]int{}, map[proxyKey]time.Time{}
		var gate bounded.Gate
		var drops bounded.Drops
		// A positive control first: the first address is taken.
		if !nptRoom(rs, refs, idle, key(0), max, now, &gate, &drops) {
			t.Fatal("an address with room was refused")
		}
		refs[key(0)]++
		for i := 1; i < 1000; i++ {
			if nptRoom(rs, refs, idle, key(i), max, now, &gate, &drops) {
				refs[key(i)]++
			}
		}
		if len(refs) != max {
			t.Errorf("forever=%v: the table holds %d, the cap is %d", forever, len(refs), max)
		}
		if drops.Count() != 1000-max {
			t.Errorf("forever=%v: %d refused, want %d", forever, drops.Count(), 1000-max)
		}
		if !nptRoom(rs, refs, idle, key(7), max, now, &gate, &drops) {
			t.Error("an address already held must still be let in at the cap")
		}
		// Every connection ends: with a hold, once it has lapsed they make room; with forever they do not.
		for k := range refs {
			delete(refs, k)
			idle[k] = now
		}
		later := now.Add(10 * time.Minute)
		got := nptRoom(rs, refs, idle, key(5000), max, later, &gate, &drops)
		if got == forever {
			t.Errorf("forever=%v: after ten idle minutes a new address was taken=%v", forever, got)
		}
		if !forever && len(idle) != 0 {
			t.Errorf("the lapsed idle addresses should have gone: %d", len(idle))
		}
	}
}

// A-2382: a row's proxy-ndp-max is its own cap, counted over its own addresses. Row A (Max 20) refuses its 21st
// address; row B, on another interface with no Max of its own, still takes addresses up to the default (30)
// meanwhile, and a row with a larger Max (80) takes more than the default. IPv6 only: nptv6 has no IPv4.
func TestNPTRoomHonoursEachRowsCap(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	a := nft.NPTProxy{Iface: "wan0", Inside: netip.MustParsePrefix("fd00:db8:1::/64"), Outside: netip.MustParsePrefix("2001:db8:71::/64"), Max: 20}
	b := nft.NPTProxy{Iface: "wan1", Inside: netip.MustParsePrefix("fd00:db8:2::/64"), Outside: netip.MustParsePrefix("2001:db8:72::/64")}
	c := nft.NPTProxy{Iface: "wan2", Inside: netip.MustParsePrefix("fd00:db8:3::/64"), Outside: netip.MustParsePrefix("2001:db8:73::/64"), Max: 80}
	rules := []nft.NPTProxy{a, b, c}
	key := func(iface string, p netip.Prefix, i int) proxyKey {
		raw := p.Addr().As16()
		raw[14], raw[15] = byte(i>>8), byte(i)
		return proxyKey{iface, netip.AddrFrom16(raw)}
	}
	const def = 30
	refs, idle := map[proxyKey]int{}, map[proxyKey]time.Time{}
	var gate bounded.Gate
	var drops bounded.Drops
	fill := func(r nft.NPTProxy, n int) int {
		took := 0
		for i := 1; i <= n; i++ {
			if k := key(r.Iface, r.Outside, i); nptRoom(rules, refs, idle, k, def, now, &gate, &drops) {
				refs[k]++
				took++
			}
		}
		return took
	}
	if got := fill(a, 100); got != 20 {
		t.Errorf("row A took %d, its cap is 20", got)
	}
	if got := fill(b, 100); got != def {
		t.Errorf("row B took %d after A was full, the default is %d: a full row must not use up another's room", got, def)
	}
	if got := fill(c, 100); got != 80 {
		t.Errorf("row C took %d, its cap is 80, above the default", got)
	}
	if drops.Count() != 80+70+20 {
		t.Errorf("%d refused, want %d", drops.Count(), 80+70+20)
	}
	if k := key("wan0", a.Outside, 5); !nptRoom(rules, refs, idle, k, def, now, &gate, &drops) {
		t.Error("control: an address row A already holds was refused at its cap")
	}
}

// A-2382: the alarm keeps its words, and names the cap of the row that refused.
func TestNPTDropAlarmWords(t *testing.T) {
	r := nft.NPTProxy{Iface: "wan0", Outside: netip.MustParsePrefix("2001:db8:71::/64"), Max: 100}
	k := proxyKey{"wan0", netip.MustParseAddr("2001:db8:71::9")}
	cap, _ := nptCapFor([]nft.NPTProxy{r}, k, nptProxyMax)
	if got := nptDropDetail(cap); got != "at most 100 proxy entries" {
		t.Errorf("a row's cap: %q", got)
	}
	if got := nptDropDetail(nptProxyMax); got != "at most 8192 proxy entries" {
		t.Errorf("the default: %q", got)
	}
}

// The event listener's restarts back off while it keeps ending soon, and start over once it
// has held for a minute. The control: a listener that ran long restarts at the least wait.
func TestNPTRestartBacksOff(t *testing.T) {
	w := nptRestartMin
	var got []time.Duration
	for i := 0; i < 8; i++ {
		w = nptNextWait(w, time.Second)
		got = append(got, w)
	}
	want := []time.Duration{4, 8, 16, 32, 60, 60, 60, 60}
	for i, d := range want {
		if got[i] != d*time.Second {
			t.Fatalf("waits %v, want 4s doubling to 1m", got)
		}
	}
	if w = nptNextWait(w, 2*time.Minute); w != nptRestartMin {
		t.Errorf("after a listener that held for two minutes: %v, want %v", w, nptRestartMin)
	}
}

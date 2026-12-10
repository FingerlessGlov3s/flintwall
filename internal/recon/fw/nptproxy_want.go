package fw

import (
	"fmt"
	"net/netip"
	"time"

	"flintwall.org/flintwall/internal/bounded"
	"flintwall.org/flintwall/internal/compile/nft"
)

// proxyKey is one outside address on one interface.
type proxyKey struct {
	iface string
	addr  netip.Addr
}

// nptWanted is what should have a proxy entry now (A-173, A-339): each address a connection uses,
// each one within its row's hold since its last connection ended, which with forever never runs
// out, and each host a row always answers for, connection or not. All of them only while a row
// still covers the address on that interface. An idle address past its hold, or with no row, is
// taken out of idle.
func nptWanted(rules []nft.NPTProxy, refs map[proxyKey]int, idle map[proxyKey]time.Time, now time.Time) map[proxyKey]bool {
	out := map[proxyKey]bool{}
	rule := func(k proxyKey) (nft.NPTProxy, bool) {
		for _, r := range rules {
			if r.Iface == k.iface && r.Outside.Contains(k.addr) {
				return r, true
			}
		}
		return nft.NPTProxy{}, false
	}
	for k := range refs {
		if _, ok := rule(k); ok {
			out[k] = true
		}
	}
	for k, at := range idle {
		if r, ok := rule(k); ok && (r.Forever || now.Sub(at) < r.Hold) {
			out[k] = true
		} else {
			delete(idle, k)
		}
	}
	for _, r := range rules {
		for _, a := range r.Always {
			out[proxyKey{r.Iface, a}] = true
		}
	}
	return out
}

// nptProxyMax is how many outside addresses the proxy keeps an entry for at once, in the core and in
// the kernel. An address any host on a link may choose (every address of an on-link /64 is its to use)
// is one entry, so the table is capped; what a legitimate host needs is a few.
const nptProxyMax = 8192

// nptCapFor is the cap that applies to k: its row's proxy-ndp-max, or def where the row has none (A-2382). The
// index of the row is returned too, or -1 for an address no row translates.
func nptCapFor(rules []nft.NPTProxy, k proxyKey, def int) (int, int) {
	for i, r := range rules {
		if r.Iface == k.iface && r.Outside.Contains(k.addr) {
			if r.Max > 0 {
				return r.Max, i
			}
			return def, i
		}
	}
	return def, -1
}

// heldBy counts the addresses of rule i that refs and idle hold.
func heldBy(rules []nft.NPTProxy, i int, refs map[proxyKey]int, idle map[proxyKey]time.Time) int {
	r, n := rules[i], 0
	in := func(k proxyKey) bool { return k.iface == r.Iface && r.Outside.Contains(k.addr) }
	for k := range refs {
		if in(k) {
			n++
		}
	}
	for k := range idle {
		if _, dup := refs[k]; !dup && in(k) {
			n++
		}
	}
	return n
}

// nptRoom says whether k may be tracked now. An address already tracked always may; a new one may while
// its row holds fewer than its cap (max, or the row's proxy-ndp-max when it sets one). When full, the lapsed idle addresses are let go once a
// half minute (the gate), as that walk costs the table's size, so a flood asks for one walk and not one
// per connection. The refusal is counted, and what is refused is the new address: the ones held were
// there first. A max of 0 or less is no limit.
func nptRoom(rules []nft.NPTProxy, refs map[proxyKey]int, idle map[proxyKey]time.Time, k proxyKey, max int, now time.Time, gate *bounded.Gate, drops *bounded.Drops) bool {
	max, i := nptCapFor(rules, k, max)
	if max <= 0 || refs[k] > 0 {
		return true
	}
	if _, ok := idle[k]; ok {
		return true
	}
	full := func() bool {
		if len(refs)+len(idle) < max {
			return false // the whole table has room, so the row has
		}
		if i >= 0 {
			return heldBy(rules, i, refs, idle) >= max
		}
		return true
	}
	if !full() {
		return true
	}
	if gate.Allow("lapsed", now, 30*time.Second) {
		nptWanted(rules, nil, idle, now) // takes the lapsed ones out of idle
		if !full() {
			return true
		}
	}
	drops.Add()
	return false
}

// nptDropDetail is what the alarm for refused outside addresses says the limit is.
func nptDropDetail(max int) string { return fmt.Sprintf("at most %d proxy entries", max) }

// nptRestartMin and nptRestartMax bound the wait before the event listener starts again: each start
// walks the whole table, and the listener ends when a flood overflows its socket.
const (
	nptRestartMin = 2 * time.Second
	nptRestartMax = time.Minute
)

// nptNextWait is the wait before the next start, given the last one and how long the listener ran:
// doubled, to the most, while it ended within a minute, and the least again once it held for longer.
func nptNextWait(last, ran time.Duration) time.Duration {
	if ran >= time.Minute {
		return nptRestartMin
	}
	return min(max(last*2, nptRestartMin), nptRestartMax)
}

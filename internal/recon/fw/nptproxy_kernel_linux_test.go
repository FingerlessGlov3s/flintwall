//go:build linux

package fw

import (
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ti-mo/conntrack"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/store"
)

// The proxy's pass reads the kernel's entries back. An entry the kernel dropped (the device
// went down) is made again, an entry left by an earlier process inside a row's prefix and no longer
// wanted is removed, and one outside every row's prefix is left alone. A change of rows asks the
// event loop for the resync and does not walk beside it.
func TestNPTProxyTakesTheKernelsEntriesAsTheTruth(t *testing.T) {
	kernel := map[proxyKey]bool{}
	savedSet, savedList, savedWalk := proxySet, proxyList, nptWalk
	t.Cleanup(func() { proxySet, proxyList, nptWalk = savedSet, savedList, savedWalk })
	proxySet = func(k proxyKey, add bool) error {
		if add {
			kernel[k] = true
		} else {
			delete(kernel, k)
		}
		return nil
	}
	proxyList = func([]string) (map[proxyKey]bool, error) {
		out := map[proxyKey]bool{}
		for k := range kernel {
			out[k] = true
		}
		return out, nil
	}
	key := func(a string) proxyKey { return proxyKey{"wan0", netip.MustParseAddr(a)} }
	dir, err := store.OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	n := newNPTProxy(nil, dir)
	n.rules = []nft.NPTProxy{{Iface: "wan0", Inside: netip.MustParsePrefix("fd00:db8:1::/64"), Outside: netip.MustParsePrefix("2001:db8:1002::/64"), Forever: true, Always: []netip.Addr{netip.MustParseAddr("2001:db8:1002::100")}}}
	n.sync()
	if !kernel[key("2001:db8:1002::100")] {
		t.Fatalf("the wanted entry was not made: %v", kernel)
	}
	// The device goes down: the kernel drops what it had. The proxy's next pass makes it again.
	clear(kernel)
	n.sync()
	if !kernel[key("2001:db8:1002::100")] {
		t.Errorf("an entry the kernel dropped was not made again: %v", kernel)
	}
	// An earlier process's entry in the row's prefix, which nothing wants and the record names, goes
	// (A-3728). An operator's entry inside the prefix, which the record does not name, stays, as does one
	// outside every row's prefix and one on another interface: the proxy removes only what it made.
	n.record(key("2001:db8:1002::999"))
	kernel[key("2001:db8:1002::999")] = true
	kernel[key("2001:db8:1002::777")] = true // an operator's, inside the prefix
	kernel[key("2001:db8:ffff::1")] = true
	kernel[proxyKey{"lan0", netip.MustParseAddr("2001:db8:1002::998")}] = true
	n.sync()
	if kernel[key("2001:db8:1002::999")] {
		t.Errorf("an orphan inside a row's prefix stayed: %v", kernel)
	}
	if !kernel[key("2001:db8:1002::777")] || !kernel[key("2001:db8:ffff::1")] || !kernel[proxyKey{"lan0", netip.MustParseAddr("2001:db8:1002::998")}] {
		t.Errorf("an entry the proxy did not make was touched: %v", kernel)
	}
	if !kernel[key("2001:db8:1002::100")] {
		t.Errorf("the wanted entry went: %v", kernel)
	}

	// Set with the loop running asks it for the resync and walks nothing itself.
	walked := false
	nptWalk = func(func(*conntrack.Flow) bool) error { walked = true; return nil }
	n.cancel = func() {}
	n.Set([]nft.NPTProxy{{Iface: "wan0", Inside: netip.MustParsePrefix("fd00:db8:1::/64"), Outside: netip.MustParsePrefix("2001:db8:1003::/64")}})
	if walked {
		t.Error("Set walked conntrack's table beside the event loop")
	}
	select {
	case <-n.kick:
	default:
		t.Error("Set did not ask the event loop for a resync")
	}
}

// A-3728: a process that starts with no rows at all removes the entries the record names, whatever
// interface they are on, and leaves an operator's entry (not in the record) where it is. The control is
// a row that still wants an entry: it stays, and the record keeps it across a restart. IPv6 only: the
// proxy is a neighbour discovery feature and has no IPv4 form.
func TestNPTProxyRemovesRecordedOrphansAtStartWithNoRows(t *testing.T) {
	// The kernel's table: the event loop's resync writes it from its own goroutine, so it is locked.
	var kmu sync.Mutex
	kernel := map[proxyKey]bool{}
	has := func(k proxyKey) bool { kmu.Lock(); defer kmu.Unlock(); return kernel[k] }
	put := func(k proxyKey) { kmu.Lock(); defer kmu.Unlock(); kernel[k] = true }
	dump := func() string { kmu.Lock(); defer kmu.Unlock(); return fmt.Sprint(kernel) }
	savedSet, savedList := proxySet, proxyList
	t.Cleanup(func() { proxySet, proxyList = savedSet, savedList })
	proxySet = func(k proxyKey, add bool) error {
		kmu.Lock()
		defer kmu.Unlock()
		if add {
			kernel[k] = true
		} else {
			delete(kernel, k)
		}
		return nil
	}
	proxyList = func(ifaces []string) (map[proxyKey]bool, error) {
		kmu.Lock()
		defer kmu.Unlock()
		out := map[proxyKey]bool{}
		for k := range kernel {
			if slices.Contains(ifaces, k.iface) {
				out[k] = true
			}
		}
		return out, nil
	}
	dir, err := store.OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key := func(i, a string) proxyKey { return proxyKey{i, netip.MustParseAddr(a)} }
	row := nft.NPTProxy{Iface: "wan0", Inside: netip.MustParsePrefix("fd00:db8:1::/64"), Outside: netip.MustParsePrefix("2001:db8:1002::/64"), Forever: true, Always: []netip.Addr{netip.MustParseAddr("2001:db8:1002::100")}}
	// A first process with the row makes its entry, and an operator adds one of his own.
	first := newNPTProxy(nil, dir)
	first.rules = []nft.NPTProxy{row}
	first.sync()
	put(key("wan0", "2001:db8:1002::777"))
	put(key("lan0", "2001:db8:1002::778"))
	if !has(key("wan0", "2001:db8:1002::100")) {
		t.Fatalf("the row's entry was not made: %v", dump())
	}
	// A restart with the row still there keeps the entry (the control).
	again := newNPTProxy(nil, dir)
	again.Set([]nft.NPTProxy{row})
	if !has(key("wan0", "2001:db8:1002::100")) {
		t.Errorf("a wanted entry was removed at start: %v", dump())
	}
	// That process stops before the next starts, as a restart does: its event loop (which reaches
	// conntrack as root) may be in a resync that puts the row's entry back.
	again.mu.Lock()
	cancel, done := again.cancel, again.done
	again.mu.Unlock()
	if cancel != nil {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the event loop did not end within 10 s of its cancel")
		}
	}
	// A restart with no rows at all removes it, and the operator's two stay.
	none := newNPTProxy(nil, dir)
	none.Set(nil)
	if has(key("wan0", "2001:db8:1002::100")) {
		t.Errorf("an orphan stayed with no rows: %v", dump())
	}
	if !has(key("wan0", "2001:db8:1002::777")) || !has(key("lan0", "2001:db8:1002::778")) {
		t.Errorf("an entry the proxy did not make was removed: %v", dump())
	}
	// A name in the record with no entry in the kernel (its device went) is cleared at start too, and
	// nothing is asked of the kernel for it beyond the delete.
	stale := newNPTProxy(nil, dir)
	stale.record(key("lan9", "2001:db8:1002::500"))
	again2 := newNPTProxy(nil, dir)
	again2.Set(nil)
	if len(again2.mine) != 0 {
		t.Errorf("a name with no entry stayed in the record: %v", again2.mine)
	}
	// And the record is empty now, so another restart has nothing to do.
	if got := newNPTProxy(nil, dir); len(got.mine) != 0 {
		t.Errorf("the record still names %v", got.mine)
	}
}

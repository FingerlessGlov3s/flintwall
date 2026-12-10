//go:build linux

package fw

import (
	"net/netip"
	"runtime"
	"testing"

	"github.com/ti-mo/conntrack"

	"flintwall.org/flintwall/internal/compile/nft"
)

// The proxy's resync walks conntrack's table and keeps the connections a row translated,
// not the table. A million entries of which ten are translated by a row leave the proxy holding ten,
// and the heap's growth under the bound the connection view's own test uses. The control: the ten are
// all found, and the entries of no row are none of them.
func TestNPTResyncKeepsOnlyWhatARowTranslated(t *testing.T) {
	if testing.Short() {
		t.Skip("a million connections")
	}
	inside, outside := netip.MustParsePrefix("fd00:db8:1::/64"), netip.MustParsePrefix("2001:db8:71::/64")
	flow := func(id uint32, src, dst, replySrc, replyDst netip.Addr) conntrack.Flow {
		f := conntrack.Flow{ID: id}
		f.TupleOrig.IP.SourceAddress, f.TupleOrig.IP.DestinationAddress = src, dst
		f.TupleReply.IP.SourceAddress, f.TupleReply.IP.DestinationAddress = replySrc, replyDst
		f.TupleOrig.Proto.Protocol, f.TupleReply.Proto.Protocol = 6, 6
		return f
	}
	savedWalk := nptWalk
	t.Cleanup(func() { nptWalk = savedWalk })
	var peak uint64
	nptWalk = func(fn func(*conntrack.Flow) bool) error {
		var m runtime.MemStats
		for i := 0; i < 1000000; i++ {
			var f conntrack.Flow
			if i%100000 == 7 {
				// from inside to the outside: the reply's destination is the outside address
				host := netip.MustParseAddr("fd00:db8:1::5")
				out := netip.MustParseAddr("2001:db8:71::5")
				far := netip.MustParseAddr("2001:db8:ffff::1")
				f = flow(uint32(i+1), host, far, far, out)
			} else {
				f = flow(uint32(i+1), netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("203.0.113.2"), netip.MustParseAddr("203.0.113.2"), netip.MustParseAddr("198.51.100.1"))
			}
			if !fn(&f) {
				break
			}
			if i%100000 == 0 {
				runtime.ReadMemStats(&m)
				peak = max(peak, m.HeapInuse)
			}
		}
		return nil
	}
	n := newNPTProxy(nil, nil)
	n.rules = []nft.NPTProxy{{Iface: "wan0", Inside: inside, Outside: outside}}
	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	n.resync()
	if len(n.conns) != 10 {
		t.Errorf("held %d connections, want the 10 a row translated", len(n.conns))
	}
	if n.refs[proxyKey{"wan0", netip.MustParseAddr("2001:db8:71::5")}] != 10 {
		t.Errorf("refs %v", n.refs)
	}
	if grew := int64(peak) - int64(before.HeapInuse); grew > 64<<20 {
		t.Errorf("the heap grew by %d MiB walking a million connections, want under 64", grew>>20)
	}
}

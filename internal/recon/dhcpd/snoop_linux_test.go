//go:build linux

package dhcpd

import (
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/compile/kea"
	"flintwall.org/flintwall/internal/dhcpwire"
)

// reply is an IPv4 packet from a server with the given option 54, as the snooper's socket gives it.
func reply(t testing.TB, src, sid netip.Addr) []byte {
	m := &dhcpwire.Message{Op: 2, HType: 1, HLen: 6, XID: 1, Cookie: true}
	m.Add(53, []byte{2})
	if sid.IsValid() {
		m.Add(54, sid.AsSlice())
	}
	pkt, err := dhcpwire.IPv4UDP(src, netip.MustParseAddr("255.255.255.255"), dhcpwire.ServerPort4, dhcpwire.ClientPort4, m.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

// boxHW is the box's interface MAC in these tests: a reply is the box's own only from it.
var boxHW = net.HardwareAddr{2, 0, 0, 0, 0, 1}

func testSnooper(ifindex int, name string, own ...netip.Addr) (*snooper, *Subsystem) {
	n := newSnooper(slog.New(slog.NewTextHandler(io.Discard, nil)))
	snap := netSnapshot{own: map[netip.Addr]struct{}{}, macs: map[string]struct{}{boxHW.String(): {}}, names: map[int]string{ifindex: name}}
	for _, a := range own {
		snap.own[a] = struct{}{}
	}
	n.nets = newNetCache(func() (netSnapshot, error) { return snap, nil })
	return n, &Subsystem{last: &kea.Output{Interfaces4: []string{name}}}
}

// The snooper end to end. A reply from another server is recorded, one from the box's own
// address is not (the control), one on an interface not served is not, and 20,000 forged replies
// leave 64 entries at most. A malformed packet doesn't panic the handler.
func TestSnooperHandle(t *testing.T) {
	ownAddr := netip.MustParseAddr("192.0.2.1")
	n, s := testSnooper(7, "lan0", ownAddr)
	hw := net.HardwareAddr{2, 0, 0, 0, 0, 9}
	rogue := netip.MustParseAddr("192.0.2.200")
	n.handle(s, reply(t, rogue, netip.Addr{}), 7, hw)
	if got := n.othersOn("lan0"); len(got) != 1 {
		t.Fatalf("a rogue reply: %v", got)
	}
	n.handle(s, reply(t, ownAddr, ownAddr), 7, boxHW)
	if got := n.othersOn("lan0"); len(got) != 1 {
		t.Errorf("the box's own server was listed as another: %v", got)
	}
	n.handle(s, reply(t, rogue, netip.MustParseAddr("192.0.2.201")), 8, hw) // unknown interface
	n.nets.at = time.Time{}
	n.handle(s, reply(t, rogue, netip.MustParseAddr("192.0.2.202")), 8, hw)
	if got := n.othersOn("lan0"); len(got) != 1 {
		t.Errorf("a reply on an unknown interface was recorded: %v", got)
	}
	for _, bad := range [][]byte{make([]byte, 28), append([]byte{0x4f}, make([]byte, 40)...), {0x45}} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("handle panicked out of the handler on %x: %v", bad, r)
				}
			}()
			if len(bad) >= 28 {
				n.handle(s, bad, 7, hw)
			}
		}()
	}
	for i := 0; i < 20000; i++ {
		n.nets.at = time.Time{} // the snapshot is allowed to reload for every packet here
		f := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		n.handle(s, reply(t, f, f), 7, hw)
	}
	n.mu.Lock()
	size := len(n.other["lan0"])
	n.mu.Unlock()
	if size > MaxOtherPerIface {
		t.Errorf("%d servers held after 20,000 forged replies, want at most %d", size, MaxOtherPerIface)
	}
}

// Measurement. Before the change a packet cost net.InterfaceByIndex and net.InterfaceAddrs:
// 42,336 ns, 11,370 B and 59 allocs per packet on a 4-address WSL box (BenchmarkNetlinkPerPacket).
// After, a forged reply through handle is a snapshot lookup (BenchmarkHandleForged).
func BenchmarkNetlinkPerPacket(b *testing.B) {
	a := netip.MustParseAddr("192.0.2.77")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		net.InterfaceByIndex(1)
		ifs, _ := net.InterfaceAddrs()
		for _, x := range ifs {
			_ = x
			_ = a
		}
	}
}

func BenchmarkHandleForged(b *testing.B) {
	n, s := testSnooper(7, "lan0", netip.MustParseAddr("192.0.2.1"))
	hw := net.HardwareAddr{2, 0, 0, 0, 0, 9}
	pkt := reply(b, netip.MustParseAddr("192.0.2.200"), netip.MustParseAddr("198.51.100.5"))
	n.handle(s, pkt, 7, hw)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n.handle(s, pkt, 7, hw)
	}
}

// A server is told by the address its reply came from. A second server that writes the
// box's address as its server identifier (option 54) is listed by its own address, with the
// identifier it named, and the alarm's list has it; a reply that comes from the box's own address is
// still not listed (control), and a second server with its own identifier is listed as before.
func TestSnooperTellsServersByTheirSource(t *testing.T) {
	ownAddr := netip.MustParseAddr("192.0.2.1")
	n, s := testSnooper(7, "lan0", ownAddr)
	hw := net.HardwareAddr{2, 0, 0, 0, 0, 9}
	rogue := netip.MustParseAddr("192.0.2.200")
	n.handle(s, reply(t, rogue, ownAddr), 7, hw) // names the box's address as its identifier
	n.nets.at = time.Time{}                      // the snapshot is allowed to reload for each packet here
	got := n.othersOn("lan0")
	if len(got) != 1 || !strings.HasPrefix(got[0], "192.0.2.200 ") || !strings.Contains(got[0], "naming 192.0.2.1") {
		t.Fatalf("a server naming the box's address as its identifier: %v", got)
	}
	n.handle(s, reply(t, ownAddr, ownAddr), 7, boxHW)
	n.nets.at = time.Time{}
	n.handle(s, reply(t, ownAddr, rogue), 7, boxHW) // from the box's address, naming another
	if got := n.othersOn("lan0"); len(got) != 1 {
		t.Errorf("control: a reply from the box's own address was listed: %v", got)
	}
	n.nets.at = time.Time{} // the snapshot is allowed to reload for this packet
	n.handle(s, reply(t, netip.MustParseAddr("192.0.2.201"), netip.MustParseAddr("192.0.2.201")), 7, hw)
	if got := n.othersOn("lan0"); len(got) != 2 {
		t.Errorf("control: a second server with its own identifier: %v", got)
	}
}

// R8-DNSDHCP-2: a reply is the box's own by its address and its source MAC together. A second server
// that forges the box's address as its IP source, from another MAC, is listed (and keeps its MAC); the
// box's own reply (the control) is still dropped, and a forged reply is listed whatever option 54
// says. The same pair of lookups is judged for an IPv6 address in the snapshot (the snooper reads
// DHCPv4 only, so the IPv6 check is on the lookup it shares).
func TestSnooperForgedOwnAddressDifferentMAC(t *testing.T) {
	ownAddr := netip.MustParseAddr("192.0.2.1")
	n, s := testSnooper(7, "lan0", ownAddr)
	forger := net.HardwareAddr{2, 0, 0, 0, 0, 0x66}
	n.handle(s, reply(t, ownAddr, ownAddr), 7, boxHW) // control: the box's own reply
	if got := n.othersOn("lan0"); len(got) != 0 {
		t.Fatalf("control: the box's own reply was listed: %v", got)
	}
	n.nets.at = time.Time{}
	n.handle(s, reply(t, ownAddr, ownAddr), 7, forger) // forged IP source, other MAC
	got := n.othersOn("lan0")
	if len(got) != 1 || !strings.HasPrefix(got[0], "192.0.2.1 "+forger.String()+" ") {
		t.Fatalf("a forged own address from another MAC: %v", got)
	}
}

func TestNetCacheOwnNeedsMAC(t *testing.T) {
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	snap := netSnapshot{own: map[netip.Addr]struct{}{v4: {}, v6: {}}, macs: map[string]struct{}{boxHW.String(): {}}, names: map[int]string{3: "lan0"}}
	clock := time.Unix(1000, 0)
	c := newNetCache(func() (netSnapshot, error) { return snap, nil })
	c.now = func() time.Time { return clock }
	other := net.HardwareAddr{2, 0, 0, 0, 0, 0x66}
	for _, a := range []netip.Addr{v4, v6} {
		clock = clock.Add(10 * time.Second)
		if _, own, ok := c.resolve(3, a, true, boxHW); !own || !ok {
			t.Errorf("%s from the box's MAC: own=%v ok=%v, want own", a, own, ok)
		}
		clock = clock.Add(10 * time.Second)
		if _, own, ok := c.resolve(3, a, true, other); own || !ok {
			t.Errorf("%s from another MAC: own=%v ok=%v, want judged not own", a, own, ok)
		}
	}
}

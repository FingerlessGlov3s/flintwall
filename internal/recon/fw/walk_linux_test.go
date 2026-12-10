package fw

import (
	"net/netip"
	"runtime"
	"testing"

	"github.com/ti-mo/conntrack"
	"golang.org/x/sys/unix"

	"flintwall.org/flintwall/internal/testenv"
)

// A-816 to A-818 against the kernel: in a network namespace of its own, 3,000 entries a family made
// through ctnetlink are each walked once, a batch at a time (A-817); killWalk ends exactly the
// ones asked for and no other; the counters come from ctnetlink (A-818); and the offload-filtered
// dump finds none, as none is offloaded (A-816), while the same kind of filter on the assured bit,
// the control, finds every one. Root only, on Linux.
func TestWalkTheKernelsTable(t *testing.T) {
	testenv.NeedRoot(t, "for a network namespace and conntrack")
	done := make(chan struct{})
	go func() {
		defer close(done)
		// The thread stays in the new namespace and goes when this goroutine ends, never unlocked
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			t.Errorf("unshare: %v", err)
			return
		}
		walkTheTable(t)
	}()
	<-done
}

// walkTheTable runs on the namespace's own thread, so it says what failed with Errorf and returns,
// as FailNow belongs to the test's goroutine.
func walkTheTable(t *testing.T) {
	conn, err := conntrack.Dial(nil)
	if err != nil {
		t.Errorf("conntrack: %v", err)
		return
	}
	defer conn.Close()
	const n = 3000
	for i := 0; i < n; i++ {
		for _, fam := range []int{4, 6} {
			src, dst := netip.AddrFrom4([4]byte{192, 0, 2, byte(1 + i%200)}), netip.MustParseAddr("198.51.100.2")
			if fam == 6 {
				src, dst = netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0xa, 14: byte(i >> 8), 15: byte(i)}), netip.MustParseAddr("2001:db8:b::2")
			}
			// ctnetlink marks a new entry confirmed before it applies the status asked for, and
			// refuses a status that would clear that unchangeable bit with EBUSY, so the status sent
			// carries confirmed (kernels 5.15 to 6.18 alike)
			st := conntrack.StatusConfirmed | conntrack.StatusAssured | conntrack.StatusSeenReply
			f := conntrack.NewFlow(6, st, src, dst, uint16(10000+i), 443, 600, 0x77)
			f.ProtoInfo.TCP = &conntrack.ProtoInfoTCP{State: 3}
			if err := conn.Create(f); err != nil {
				t.Errorf("create %d IPv%d: %v", i, fam, err)
				return
			}
		}
	}
	// count walks the table, and its ids are each family's, IPv4's first
	count := func() (v4, v6 int, ids [2][]uint32) {
		_, err := walkConnections(func(c *Conn) bool {
			if c.Mark != 0x77 || c.DstPort != 443 || c.Protocol != "tcp" || c.TCPState != "established" || !c.Assured || !c.SeenReply {
				t.Errorf("an entry walked as %+v", *c)
				return false
			}
			if c.Src.Is4() {
				v4++
				ids[0] = append(ids[0], c.ID)
			} else {
				v6++
				ids[1] = append(ids[1], c.ID)
			}
			return true
		})
		if err != nil {
			t.Errorf("walk: %v", err)
		}
		return
	}
	v4, v6, ids := count()
	t.Logf("walked %d IPv4 and %d IPv6 entries", v4, v6)
	if v4 != n || v6 != n {
		t.Errorf("walked %d IPv4 and %d IPv6 entries, want %d each", v4, v6, n)
		return
	}
	// 50 of each family, so the IPv6 delete is tested as well as the IPv4 one
	killed := map[uint32]bool{}
	for _, fam := range ids {
		for _, id := range fam[:50] {
			killed[id] = true
		}
	}
	if m, k, err := killWalk(func(c *Conn) bool { return killed[c.ID] }); err != nil || k != 100 || m != 100 {
		t.Errorf("killWalk: matched %d, ended %d, %v", m, k, err)
		return
	}
	v4, v6, left := count()
	t.Logf("after ending 50 a family, %d IPv4 and %d IPv6 left", v4, v6)
	if v4 != n-50 || v6 != n-50 {
		t.Errorf("after ending 50 a family, %d IPv4 and %d IPv6 left, want %d each", v4, v6, n-50)
	}
	for _, fam := range left {
		for _, id := range fam {
			if killed[id] {
				t.Errorf("entry %d was ended and is still there", id)
			}
		}
	}
	if st, err := netlinkConntrackStats(); err != nil || len(st) == 0 {
		t.Errorf("the counters over ctnetlink: %v, %v", st, err)
	}
	if k, err := endOffloaded(offloadEnd{Every: true}); err != nil || k != 0 {
		t.Errorf("endOffloaded with nothing offloaded: %d, %v", k, err)
	}
	if k, err := countOffloaded(); err != nil || k != 0 {
		t.Errorf("countOffloaded: %d, %v", k, err)
	}
	// The control: the kernel's status filter, on the bit every entry here has
	flows, err := conn.DumpFilter(conntrack.NewFilter().Status(conntrack.StatusAssured), nil)
	t.Logf("the control, a dump filtered on assured: %d", len(flows))
	if err != nil || len(flows) != 2*n-100 {
		t.Errorf("a dump filtered on assured found %d, %v; want %d", len(flows), err, 2*n-100)
	}
}

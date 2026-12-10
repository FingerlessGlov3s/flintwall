//go:build linux

package netdev

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ti-mo/conntrack"
	"golang.org/x/sys/unix"
)

// A-2073. Lab tests of the walker on the kernel's real table. They need CAP_NET_ADMIN over a network
// namespace of their own, so they run under `unshare -Urn` on a built test binary, and only when
// FLINTWALL_CT_FLOWS is set:
//
//	GOOS=linux go test -c -o ctwalk.test ./internal/recon/netdev
//	FLINTWALL_CT_FLOWS=20000 unshare -Urn ./ctwalk.test -test.run TestWalkerOnTheKernelsTable -test.v
//	FLINTWALL_CT_FLOWS=300000 unshare -Urn ./ctwalk.test -test.run TestCTWalkCost -test.v
//
// The table has both families, source-NATed to a target and to another address and not NATed, and
// marks 0 to 2.

var (
	costTarget  = netip.MustParseAddr("192.0.2.10")
	costOther   = netip.MustParseAddr("198.51.100.10")
	costTarget6 = netip.MustParseAddr("2001:db8::10")
)

// fillTable makes n real flows in the test's own network namespace: UDP packets from four groups of
// inside hosts (group 0 translated to costTarget and costTarget6, group 1 to costOther and its IPv6
// twin, groups 2 and 3 not translated), IPv4 and every fifth IPv6, out of a dummy interface, through
// source-NAT rules. The kernel sets the translation bits itself: a flow cannot be created with them
// through the conntrack interface. Its connmark is the sending socket's mark, 0 to 2.
func fillTable(t *testing.T, n int) int {
	t.Helper()
	sh := func(cmd string) {
		if out, err := exec.Command("sh", "-ec", cmd).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", cmd, err, out)
		}
	}
	sh(`sysctl -qw net.netfilter.nf_conntrack_udp_timeout=3600 net.netfilter.nf_conntrack_udp_timeout_stream=3600
ip link show dummy0 >/dev/null 2>&1 || ip link add dummy0 type dummy
ip link set dummy0 up
ip route replace default dev dummy0; ip -6 route replace default dev dummy0
nft -f - <<'EOT'
flush ruleset
table ip nat {
  chain post {
    type nat hook postrouting priority 100;
    oifname "dummy0" ip saddr 10.0.0.0/16 snat to 192.0.2.10
    oifname "dummy0" ip saddr 10.1.0.0/16 snat to 198.51.100.10
  }
}
table ip6 nat {
  chain post {
    type nat hook postrouting priority 100;
    oifname "dummy0" ip6 saddr fd00:0::/32 snat to 2001:db8::10
    oifname "dummy0" ip6 saddr fd00:1::/32 snat to 2001:db8::20
  }
}
table inet mk {
  chain out {
    type filter hook output priority -150;
    ct mark set meta mark
  }
}
EOT`)
	const socks = 64
	// The inside hosts' addresses are held by the dummy interface, so each socket's source is its own.
	var batch strings.Builder
	for g := 0; g < 4; g++ {
		for sIdx := 0; sIdx < socks; sIdx++ {
			fmt.Fprintf(&batch, "addr replace 10.%d.%d.2/32 dev dummy0\n", g, sIdx)
			if g < 2 {
				fmt.Fprintf(&batch, "addr replace fd00:%x::%x/128 dev dummy0 nodad\n", g, sIdx)
			} else {
				fmt.Fprintf(&batch, "addr replace 2001:db8:1001:%x::%x/128 dev dummy0 nodad\n", g, sIdx)
			}
		}
	}
	cmd := exec.Command("ip", "-batch", "-")
	cmd.Stdin = strings.NewReader(batch.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ip -batch: %v: %s", err, out)
	}
	type pool struct {
		fd [socks]int
		n  int // flows made on this pool
	}
	var pools [4][2]pool // group, family (0 IPv4, 1 IPv6)
	for g := 0; g < 4; g++ {
		for fam := 0; fam < 2; fam++ {
			for sIdx := 0; sIdx < socks; sIdx++ {
				var fd int
				var err error
				if fam == 0 {
					fd, err = unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
					if err == nil {
						err = unix.Bind(fd, &unix.SockaddrInet4{Port: 10000 + sIdx, Addr: [4]byte{10, byte(g), byte(sIdx), 2}})
					}
				} else {
					fd, err = unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
					if err == nil {
						a := netip.MustParseAddr(fmt.Sprintf("fd00:%x::%x", g, sIdx)) // groups 0 and 1 are translated
						if g >= 2 {
							a = netip.MustParseAddr(fmt.Sprintf("2001:db8:1001:%x::%x", g, sIdx))
						}
						err = unix.Bind(fd, &unix.SockaddrInet6{Port: 10000 + sIdx, Addr: a.As16()})
					}
				}
				if err == nil {
					err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, sIdx%3)
				}
				if err != nil {
					t.Fatalf("socket %d/%d/%d: %v", g, fam, sIdx, err)
				}
				pools[g][fam].fd[sIdx] = fd
			}
		}
	}
	defer func() {
		for g := range pools {
			for fam := range pools[g] {
				for _, fd := range pools[g][fam].fd {
					unix.Close(fd)
				}
			}
		}
	}()
	made := 0
	for i := 0; i < n; i++ {
		g, fam := i%4, 0
		if (i/4)%5 == 0 {
			fam = 1
		}
		p := &pools[g][fam]
		c := p.n
		p.n++
		fd := p.fd[c%socks]
		rest := c / socks
		d, port := rest%60000, 1+rest/60000
		var err error
		if fam == 0 {
			err = unix.Sendto(fd, []byte{1}, 0, &unix.SockaddrInet4{Port: port, Addr: [4]byte{198, 18, byte(d >> 8), byte(d)}})
		} else {
			err = unix.Sendto(fd, []byte{1}, 0, &unix.SockaddrInet6{Port: port, Addr: netip.MustParseAddr(fmt.Sprintf("2001:db8:ffff::%x", d)).As16()})
		}
		if err != nil {
			t.Logf("sent %d packets, then: %v", made, err)
			break
		}
		made++
	}
	return made
}

func costSels() map[string][]flowSel {
	return map[string][]flowSel{
		// A withdrawal of the target: a quarter of the table's flows.
		"withdraw target (about 1 in 4 ends)": {{NAT: true, Ranges: []addrRange{{First: costTarget, Last: costTarget}, {First: costTarget6, Last: costTarget6}}}},
		// A routed prefix of one host: next to none.
		"one host (about none end)": {{Prefixes: []netip.Prefix{netip.MustParsePrefix("10.2.7.2/32"), netip.MustParsePrefix("2001:db8:1001:2::7/128")}}},
		// A move back: the target's flows whose way out is none of the selector's own, by mark.
		"move back, by mark (a third of the quarter)": {{NAT: true, Lookup: true, Stay: []string{"wan2"}, Ranges: []addrRange{{First: costTarget, Last: costTarget}, {First: costTarget6, Last: costTarget6}}}},
		"mixed, translated and not": {
			{NAT: true, Ranges: []addrRange{{First: costOther, Last: costOther}}},
			{Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:1001:3::/64")}},
		},
	}
}

// costWay answers by the flow's mark: 0 and 1 leave by wan2 (stay), 2 by wan1, and a mark above that
// has no route.
func costWay(_, _ netip.Addr, mark uint32) (string, bool, error) {
	switch mark {
	case 0, 1:
		return "wan2", true, nil
	case 2:
		return "wan1", true, nil
	}
	return "", false, nil
}

func ctKey(f conntrack.Flow) string {
	return fmt.Sprintf("%v:%d>%v:%d/%v", f.TupleOrig.IP.SourceAddress, f.TupleOrig.Proto.SourcePort, f.TupleOrig.IP.DestinationAddress, f.TupleOrig.Proto.DestinationPort, f.TupleReply.IP.DestinationAddress)
}

// The walker ends exactly the flows the whole-table selection picked, on the kernel's own table:
// the same set as the reference selection over a full dump, every one of them gone afterwards, and
// every other flow still there.
func TestWalkerOnTheKernelsTable(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("FLINTWALL_CT_FLOWS"))
	if n == 0 {
		t.Skip("FLINTWALL_CT_FLOWS is not set")
	}
	c, err := conntrack.Dial(nil)
	if err != nil {
		t.Skipf("no conntrack here: %v", err)
	}
	defer c.Close()
	for name, sels := range costSels() {
		c.Flush()
		made := fillTable(t, n)
		all, err := c.Dump(nil)
		if err != nil || len(all) < made {
			by := map[string]int{}
			for _, f := range all {
				by[fmt.Sprint(f.TupleOrig.IP.SourceAddress.Is6(), f.Status.SrcNAT(), f.TupleOrig.IP.SourceAddress.String()[:4])]++
			}
			t.Logf("by family, nat, source start: %v", by)
			for i, f := range all {
				if !f.TupleOrig.IP.SourceAddress.Is6() && i < 400000 && len(f.TupleOrig.IP.SourceAddress.String()) < 8 {
					t.Logf("example: %+v", f)
					break
				}
			}
			t.Fatalf("%s: dump of %d flows gave %d, err %v", name, made, len(all), err)
		}
		nat := 0
		for _, f := range all {
			if f.Status.SrcNAT() {
				nat++
			}
		}
		t.Logf("%s: %d flows, the kernel reports %d source-NATed", name, len(all), nat)
		want := map[string]bool{}
		ref, left := oldSelect(all, sels, costWay)
		for _, f := range all {
			if slices.Contains(ref, f.ID) {
				want[ctKey(f)] = true
			}
		}
		if left != 0 {
			t.Fatalf("%s: reference left %d", name, left)
		}
		// Positive control: the policy picks something for each selector set but "one host", which
		// picks the flows of that one host (more than none), and a table of this size has survivors.
		if len(want) == 0 || len(want) >= len(all) {
			t.Fatalf("%s: the reference selection picks %d of %d: not a test", name, len(want), len(all))
		}
		var v4, v6 int
		for _, f := range all {
			if want[ctKey(f)] {
				if f.TupleOrig.IP.SourceAddress.Is6() {
					v6++
				} else {
					v4++
				}
			}
		}
		got, err := killMoved(context.Background(), ctReal{c}, sels, costWay, nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		after, _ := c.Dump(nil)
		gone := map[string]bool{}
		for _, f := range all {
			gone[ctKey(f)] = true
		}
		for _, f := range after {
			if want[ctKey(f)] {
				t.Errorf("%s: a flow that should have ended is still there: %s", name, ctKey(f))
				break
			}
			delete(gone, ctKey(f))
		}
		// gone is now what the run removed: it must be exactly want.
		if len(gone) != len(want) || got != len(want) {
			t.Errorf("%s: the run ended %d (reported %d), the reference picked %d", name, len(gone), got, len(want))
		}
		for k := range gone {
			if !want[k] {
				t.Errorf("%s: a flow the reference keeps was ended: %s", name, k)
				break
			}
		}
		t.Logf("%s: table of %d, ended %d exactly as the reference (%d with an IPv4 original source, %d IPv6), %d kept", name, len(all), got, v4, v6, len(after))
	}
	c.Flush()
}

func vmHWMKB() int {
	b, _ := os.ReadFile("/proc/self/status")
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "VmHWM:") {
			n, _ := strconv.Atoi(strings.Fields(l)[1])
			return n
		}
	}
	return 0
}

// measureCT runs fn, and says how long it took, the peak heap the process held while it ran, and the
// heap fn's result still holds afterwards (kept is called once fn has returned, to keep the result
// alive across the collection).
func measureCT(t *testing.T, label string, fn func() (keep any, what string)) {
	debug.FreeOSMemory()
	os.WriteFile("/proc/self/clear_refs", []byte("5"), 0o644) // restart the peak resident size
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	base := ms.HeapAlloc
	var peak atomic.Uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			if m.HeapInuse > peak.Load() {
				peak.Store(m.HeapInuse)
			}
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	t0 := time.Now()
	keep, what := fn()
	el := time.Since(t0)
	close(stop)
	<-done
	runtime.GC()
	runtime.ReadMemStats(&ms)
	retained := int64(ms.HeapAlloc) - int64(base)
	t.Logf("MEASURE %-52s %8.3f s  peak heap %6d MB  peak RSS %6d MB  retained %6d MB  %s", label, el.Seconds(), peak.Load()>>20, vmHWMKB()>>10, retained>>20, what)
	runtime.KeepAlive(keep)
}

// TestCTWalkCost is the cost of selecting from a table of N flows, the old way (the library's dump
// into one slice, then the selection) and the new (the walker, keeping the flows to end), for the
// selectors of costSels. It ends nothing.
func TestCTWalkCost(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("FLINTWALL_CT_FLOWS"))
	if n == 0 {
		t.Skip("FLINTWALL_CT_FLOWS is not set")
	}
	c, err := conntrack.Dial(nil)
	if err != nil {
		t.Skipf("no conntrack here: %v", err)
	}
	defer c.Close()
	c.Flush()
	t0 := time.Now()
	made := fillTable(t, n)
	t.Logf("made %d flows in %v", made, time.Since(t0).Round(time.Millisecond))
	order := []string{"withdraw target (about 1 in 4 ends)", "one host (about none end)"}
	sels := costSels()
	for _, name := range order {
		s := sels[name]
		untranslated := slices.ContainsFunc(s, func(x flowSel) bool { return !x.NAT })
		for round := 1; round <= 2; round++ {
			measureCT(t, fmt.Sprintf("old: Dump + select, %s, run %d", name, round), func() (any, string) {
				var flows []conntrack.Flow
				var err error
				if untranslated {
					flows, err = c.Dump(nil)
				} else {
					flows, err = c.DumpFilter(conntrack.NewFilter().Status(conntrack.StatusSrcNAT), nil)
				}
				if err != nil {
					t.Error(err)
				}
				ended, _ := oldSelect(flows, s, costWay)
				return flows, fmt.Sprintf("table %d, dumped %d, selected %d", made, len(flows), len(ended))
			})
			measureCT(t, fmt.Sprintf("new: walk + select, %s, run %d", name, round), func() (any, string) {
				picked := 0
				victims, read, errs := walkVictims(context.Background(), ctReal{c}, !untranslated, nil, func(f conntrack.Flow) bool {
					end, _ := movedFlowEnds(f, s, costWay)
					if end {
						picked++
					}
					return end
				})
				if len(errs) > 0 {
					t.Error(errs)
				}
				return victims, fmt.Sprintf("table %d, read %d, selected %d", made, read, picked)
			})
		}
	}
	c.Flush()
}

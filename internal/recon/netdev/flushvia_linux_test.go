//go:build linux

package netdev

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ti-mo/conntrack"
	"golang.org/x/sys/unix"
)

type fakeCT struct {
	flows       []conntrack.Flow
	filterFails bool
	filtered    int
	dumped      int
	deleted     []string
	onDelete    func(n int)
	interrupted bool
	walkErr     error
}

func (f *fakeCT) Walk(srcNATOnly bool, visit func(conntrack.Flow) bool) (walkInfo, error) {
	if srcNATOnly {
		f.filtered++
		if f.filterFails {
			return walkInfo{}, errors.New("operation not supported")
		}
	} else {
		f.dumped++
	}
	info := walkInfo{Interrupted: f.interrupted}
	for _, fl := range f.flows {
		info.Seen++
		if !visit(fl) {
			break
		}
	}
	return info, f.walkErr
}

func (f *fakeCT) Count() int { return len(f.flows) }

func (f *fakeCT) Delete(fl conntrack.Flow) error {
	f.deleted = append(f.deleted, fl.TupleOrig.IP.SourceAddress.String())
	if f.onDelete != nil {
		f.onDelete(len(f.deleted))
	}
	return nil
}

func ctFlow(inside, replyDst string, nat bool) conntrack.Flow {
	var st conntrack.Status
	if nat {
		st = conntrack.StatusSrcNAT
	}
	var f conntrack.Flow
	f.Status = st
	f.TupleOrig.IP.SourceAddress = netip.MustParseAddr(inside)
	f.TupleReply.IP.DestinationAddress = netip.MustParseAddr(replyDst)
	return f
}

// The flush ends the flows source-NATed to a withdrawn address in both families and no
// others, takes the kernel's filter when it can, and stops when it is told to.
func TestKillNATedViaEndsOnlyWhatIsNATedToTheTarget(t *testing.T) {
	flows := []conntrack.Flow{
		ctFlow("10.0.0.1", "198.51.100.17", true),       // goes
		ctFlow("fd00::1", "2001:db8:a1::1", true),       // goes (IPv6)
		ctFlow("10.0.0.2", "198.51.100.33", true),       // NATed to another WAN
		ctFlow("fd00::2", "2001:db8:a2::1", true),       // another WAN, IPv6
		ctFlow("198.51.100.17", "198.51.100.17", false), // the box's own, not NATed
		ctFlow("2001:db8:a1::1", "2001:db8:a1::1", false),
	}
	targets := []netip.Addr{netip.MustParseAddr("198.51.100.17"), netip.MustParseAddr("2001:db8:a1::1")}
	c := &fakeCT{flows: flows}
	n, err := killNATedVia(context.Background(), c, targets, nil)
	if err != nil || n != 2 || len(c.deleted) != 2 || c.deleted[0] != "10.0.0.1" || c.deleted[1] != "fd00::1" {
		t.Errorf("ended %d (%v), err %v", n, c.deleted, err)
	}
	if c.filtered != 1 || c.dumped != 0 {
		t.Errorf("the kernel's filter was not used: %d filtered dumps, %d full", c.filtered, c.dumped)
	}
	// A kernel that refuses the filter gets the full dump, and the same answer.
	c = &fakeCT{flows: flows, filterFails: true}
	if n, err := killNATedVia(context.Background(), c, targets, nil); err != nil || n != 2 || c.dumped != 1 {
		t.Errorf("without the filter: ended %d, %d full dumps, err %v", n, c.dumped, err)
	}
}

func TestKillNATedViaStopsWithItsContext(t *testing.T) {
	var flows []conntrack.Flow
	for i := 0; i < 5000; i++ {
		flows = append(flows, ctFlow("10.0.0.1", "198.51.100.17", true))
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &fakeCT{flows: flows, onDelete: func(n int) {
		if n == 100 {
			cancel()
		}
	}}
	n, err := killNATedVia(ctx, c, []netip.Addr{netip.MustParseAddr("198.51.100.17")}, nil)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err %v", err)
	}
	if n < 100 || n > 100+256 {
		t.Errorf("ended %d: it should stop within a check interval of the cancel, not run on to 5000", n)
	}
	// Control: an uncancelled run ends them all.
	c = &fakeCT{flows: flows}
	if n, err := killNATedVia(context.Background(), c, []netip.Addr{netip.MustParseAddr("198.51.100.17")}, nil); err != nil || n != 5000 {
		t.Errorf("uncancelled: %d, %v", n, err)
	}
}

// A-1751. The mover ends what a withdrawal picks at once, and on a move back only a flow whose way out
// the kernel now gives as another; an untranslated selector takes the full dump, as the kernel's
// filter would leave those flows out. The controls: a flow still leaving by its own WAN, one no
// selector picks, and one with no route at all, which can't work and is ended.
func TestKillMovedEndsWhatLeavesAnotherWay(t *testing.T) {
	flows := []conntrack.Flow{
		ctFlow("2001:db8:1001::5", "2001:db8:fa::250", false), // WAN1's prefix, untranslated: withdrawal
		ctFlow("2001:db8:1001::6", "2001:db8:a2:1::6", true),  // NPTv6 on WAN2, now leaving by WAN1
		ctFlow("2001:db8:1001::7", "2001:db8:a2:1::7", true),  // NPTv6 on WAN2, still by WAN2: kept
		ctFlow("2001:db8:1001::8", "2001:db8:a2:1::8", true),  // NPTv6 on WAN2, no route: ended
		ctFlow("10.1.0.2", "198.51.100.33", true),             // nothing picks it
	}
	for i := range flows {
		flows[i].TupleOrig.IP.DestinationAddress = netip.MustParseAddr("2001:db8:fa::250")
	}
	flows[1].TupleOrig.IP.DestinationAddress = netip.MustParseAddr("2001:db8:fa::1")
	flows[2].TupleOrig.IP.DestinationAddress = netip.MustParseAddr("2001:db8:fa::2")
	flows[3].TupleOrig.IP.DestinationAddress = netip.MustParseAddr("2001:db8:fa::3")
	way := func(src, dst netip.Addr, _ uint32) (string, bool, error) {
		switch dst.String() {
		case "2001:db8:fa::1":
			return "wan1", true, nil
		case "2001:db8:fa::2":
			return "wan2", true, nil
		}
		return "", false, nil
	}
	sels := []flowSel{
		{What: "untranslated", Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:1001::5/128")}},
		{What: "npt", NAT: true, Ranges: []addrRange{{First: netip.MustParseAddr("2001:db8:a2:1::"), Last: netip.MustParseAddr("2001:db8:a2:1:ffff:ffff:ffff:ffff")}}, Lookup: true, Stay: []string{"wan2"}},
	}
	c := &fakeCT{flows: flows}
	n, err := killMoved(context.Background(), c, sels, way, nil)
	want := []string{"2001:db8:1001::5", "2001:db8:1001::6", "2001:db8:1001::8"}
	if err != nil || n != 3 || len(c.deleted) != 3 || c.deleted[0] != want[0] || c.deleted[1] != want[1] || c.deleted[2] != want[2] {
		t.Errorf("ended %d %v, want %v, err %v", n, c.deleted, want, err)
	}
	if c.dumped != 1 || c.filtered != 0 {
		t.Errorf("an untranslated selector needs the full dump: %d full, %d filtered", c.dumped, c.filtered)
	}
	// Translated selectors only: the kernel's filter.
	c = &fakeCT{flows: flows}
	if _, err := killMoved(context.Background(), c, sels[1:], way, nil); err != nil || c.filtered != 1 || c.dumped != 0 {
		t.Errorf("translated only: %d filtered, %d full, err %v", c.filtered, c.dumped, err)
	}
}

// A route lookup that fails for any reason but "no route" says nothing about the flow, so the
// flow stays and the run says how many it left. The control is "no route" itself (the kernel's
// answer), which ends the flow, in IPv4 and IPv6.
func TestKillMovedLeavesAFlowWhoseLookupFailed(t *testing.T) {
	for _, c := range []struct{ src, dst, nat string }{
		{"2001:db8:1001::6", "2001:db8:fa::1", "2001:db8:a2:1::6"},
		{"192.0.2.6", "198.51.100.1", "203.0.113.6"},
	} {
		src := ctFlow(c.src, c.nat, true)
		src.TupleOrig.IP.DestinationAddress = netip.MustParseAddr(c.dst)
		sel := flowSel{What: "npt", NAT: true, Lookup: true, Stay: []string{"wan2"},
			Ranges: []addrRange{{First: netip.MustParseAddr(c.nat), Last: netip.MustParseAddr(c.nat)}}}
		for _, w := range []struct {
			name  string
			err   error
			ended int
			fails bool
		}{
			{"no route (control)", unix.ENETUNREACH, 1, false},
			{"host unreachable (control)", unix.EHOSTUNREACH, 1, false},
			{"a lookup that failed", unix.ENOBUFS, 0, true},
		} {
			ct := &fakeCT{flows: []conntrack.Flow{src}}
			way := func(a, b netip.Addr, _ uint32) (string, bool, error) {
				if noRoute(w.err) {
					return "", false, nil
				}
				return "", false, w.err
			}
			n, err := killMoved(context.Background(), ct, []flowSel{sel}, way, nil)
			if n != w.ended || (err != nil) != w.fails {
				t.Errorf("%s %s: ended %d, err %v; want ended %d, failure %v", c.src, w.name, n, err, w.ended, w.fails)
			}
			if w.fails && !strings.Contains(fmt.Sprint(err), "1 connections were left") {
				t.Errorf("%s: the result does not say a flow was left: %v", w.name, err)
			}
		}
	}
}

// A-1751. A withdrawal's run waits for its routed prefix's source rule to go before ending flows, and
// only so long; a move back's selector doesn't wait. The control is a rule that never goes, which
// the wait gives up on at its limit.
func TestAwaitUnpinnedWaitsForTheSourceRule(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:1001::/64")
	asked := 0
	goneAfter := func(n int) func(netip.Prefix) bool {
		return func(q netip.Prefix) bool { asked++; return q == p && asked <= n }
	}
	start := time.Now()
	awaitUnpinned(context.Background(), []flowSel{{Prefixes: []netip.Prefix{p}, Unpinned: true}}, goneAfter(3), time.Millisecond, time.Second)
	if asked != 4 || time.Since(start) > 500*time.Millisecond {
		t.Errorf("asked %d times in %s, wanted 4: three with the rule there and one with it gone", asked, time.Since(start))
	}
	asked = 0
	awaitUnpinned(context.Background(), []flowSel{{Prefixes: []netip.Prefix{p}, Lookup: true}}, goneAfter(3), time.Millisecond, time.Second)
	if asked != 0 {
		t.Errorf("a move back waited: asked %d times", asked)
	}
	start = time.Now()
	awaitUnpinned(context.Background(), []flowSel{{Prefixes: []netip.Prefix{p}, Unpinned: true}}, func(netip.Prefix) bool { return true }, time.Millisecond, 50*time.Millisecond)
	if d := time.Since(start); d < 50*time.Millisecond || d > 500*time.Millisecond {
		t.Errorf("the control waited %s, wanted its limit", d)
	}
}

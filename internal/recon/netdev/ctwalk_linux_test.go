//go:build linux

package netdev

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/mdlayher/netlink"
	"github.com/ti-mo/conntrack"
	"golang.org/x/sys/unix"
)

// A-2073. The walker reads the kernel's messages by the kernel's own numbers (nfnetlink_conntrack.h),
// built here by hand and not by the library, so a wrong reading in the walker or the library fails.

type wireFlow struct {
	src, dst     string // original tuple
	replySrc     string // reply tuple's source
	replyDst     string // reply tuple's destination: the NAT target when source-NATed
	srcNAT       bool
	mark         uint32
	id           uint32
	sport, dport uint16
}

func (w wireFlow) tuple(ae *netlink.AttributeEncoder, typ uint16, src, dst string, sp, dp uint16) {
	ae.Nested(typ|netlink.Nested, func(t *netlink.AttributeEncoder) error {
		t.Nested(1|netlink.Nested, func(ip *netlink.AttributeEncoder) error {
			s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
			if s.Is6() {
				ip.Bytes(3, s.AsSlice())
				ip.Bytes(4, d.AsSlice())
			} else {
				ip.Bytes(1, s.AsSlice())
				ip.Bytes(2, d.AsSlice())
			}
			return nil
		})
		t.Nested(2|netlink.Nested, func(p *netlink.AttributeEncoder) error {
			p.Uint8(1, 6)
			p.Uint16(2, sp)
			p.Uint16(3, dp)
			return nil
		})
		return nil
	})
}

// message is the dump message the kernel sends for the flow.
func (w wireFlow) message(t *testing.T) []byte {
	t.Helper()
	ae := netlink.NewAttributeEncoder()
	ae.ByteOrder = binary.BigEndian
	w.tuple(ae, 1, w.src, w.dst, w.sport, w.dport)
	w.tuple(ae, 2, w.replySrc, w.replyDst, w.dport, w.sport)
	st := uint32(conntrack.StatusConfirmed | conntrack.StatusSeenReply)
	if w.srcNAT {
		st |= uint32(conntrack.StatusSrcNAT | conntrack.StatusSrcNATDone)
	}
	ae.Uint32(3, st)
	ae.Uint32(8, w.mark)
	ae.Uint32(12, w.id)
	attrs, err := ae.Encode()
	if err != nil {
		t.Fatal(err)
	}
	fam := byte(unix.AF_INET)
	if netip.MustParseAddr(w.src).Is6() {
		fam = unix.AF_INET6
	}
	return nlmsg(1<<8|0, netlink.Multi, append([]byte{fam, 0, 0, 0}, attrs...))
}

func nlmsg(typ uint16, flags netlink.HeaderFlags, data []byte) []byte {
	m := netlink.Message{Header: netlink.Header{Length: uint32(16 + len(data)), Type: netlink.HeaderType(typ), Flags: flags, Sequence: 1}, Data: data}
	n := (int(m.Header.Length) + 3) &^ 3
	b := make([]byte, n)
	binary.NativeEndian.PutUint32(b[0:], m.Header.Length)
	binary.NativeEndian.PutUint16(b[4:], typ)
	binary.NativeEndian.PutUint16(b[6:], uint16(flags))
	binary.NativeEndian.PutUint32(b[8:], 1)
	copy(b[16:], data)
	return b
}

func doneMsg(flags netlink.HeaderFlags) []byte {
	return nlmsg(uint16(netlink.Done), netlink.Multi|flags, make([]byte, 4))
}

// dumpOf lays the flows out in datagrams of per messages each, ending with the done message.
func dumpOf(t *testing.T, ws []wireFlow, per int, done []byte) [][]byte {
	var out [][]byte
	var cur []byte
	for i, w := range ws {
		cur = append(cur, w.message(t)...)
		if (i+1)%per == 0 {
			out = append(out, cur)
			cur = nil
		}
	}
	cur = append(cur, done...)
	return append(out, cur)
}

// feed is a recv function over fixed datagrams, then an error.
func feed(dgs [][]byte, then error) func() ([]byte, error) {
	i := 0
	return func() ([]byte, error) {
		if i < len(dgs) {
			i++
			return dgs[i-1], nil
		}
		return nil, then
	}
}

// wireCT is a ctConn over datagrams: the real walker's reader, with the deletes recorded.
type wireCT struct {
	dgs     [][]byte
	then    error
	deleted []uint32
	natOnly []bool
	visited int
}

func (c *wireCT) Walk(natOnly bool, visit func(conntrack.Flow) bool) (walkInfo, error) {
	c.natOnly = append(c.natOnly, natOnly)
	return readWalk(feed(c.dgs, c.then), func(f conntrack.Flow) bool { c.visited++; return visit(f) })
}
func (c *wireCT) Count() int { return 0 }
func (c *wireCT) Delete(f conntrack.Flow) error {
	c.deleted = append(c.deleted, f.ID)
	return nil
}

// wireTable is a table with both families, translated and not, and both directions of selectors to
// try: ids 1 to 8.
func wireTable() []wireFlow {
	return []wireFlow{
		{id: 1, src: "192.0.2.10", dst: "203.0.113.5", replySrc: "203.0.113.5", replyDst: "198.51.100.17", srcNAT: true, sport: 4001, dport: 443},
		{id: 2, src: "fd00::10", dst: "2001:db8:f::5", replySrc: "2001:db8:f::5", replyDst: "2001:db8:a1::1", srcNAT: true, sport: 4002, dport: 443},
		{id: 3, src: "192.0.2.11", dst: "203.0.113.5", replySrc: "203.0.113.5", replyDst: "198.51.100.33", srcNAT: true, sport: 4003, dport: 443},
		{id: 4, src: "fd00::11", dst: "2001:db8:f::5", replySrc: "2001:db8:f::5", replyDst: "2001:db8:a2::1", srcNAT: true, sport: 4004, dport: 443},
		{id: 5, src: "198.51.100.17", dst: "203.0.113.5", replySrc: "203.0.113.5", replyDst: "198.51.100.17", sport: 4005, dport: 443},
		{id: 6, src: "2001:db8:1001::5", dst: "2001:db8:f::5", replySrc: "2001:db8:f::5", replyDst: "2001:db8:1001::5", sport: 4006, dport: 443},
		{id: 7, src: "2001:db8:1002::5", dst: "2001:db8:f::5", replySrc: "2001:db8:f::5", replyDst: "2001:db8:1002::5", sport: 4007, dport: 443},
		{id: 8, src: "192.0.2.12", dst: "203.0.113.6", replySrc: "203.0.113.6", replyDst: "198.51.100.17", srcNAT: true, mark: 0x10, sport: 4008, dport: 443},
	}
}

// libFlow is the same flow as the library's own type, for the reference selection.
func (w wireFlow) libFlow() conntrack.Flow {
	var f conntrack.Flow
	f.ID, f.Mark = w.id, w.mark
	f.TupleOrig.IP.SourceAddress = netip.MustParseAddr(w.src)
	f.TupleOrig.IP.DestinationAddress = netip.MustParseAddr(w.dst)
	f.TupleReply.IP.SourceAddress = netip.MustParseAddr(w.replySrc)
	f.TupleReply.IP.DestinationAddress = netip.MustParseAddr(w.replyDst)
	if w.srcNAT {
		f.Status = conntrack.StatusSrcNAT
	}
	return f
}

// oldSelect is the selection as it was before the walker (killMoved over the whole-table slice), kept
// as the reference the new one is held to: the same flows, from the same table.
func oldSelect(flows []conntrack.Flow, sels []flowSel, way wayFunc) (ended []uint32, left int) {
	for _, f := range flows {
		src, dst := f.TupleOrig.IP.SourceAddress.Unmap(), f.TupleOrig.IP.DestinationAddress.Unmap()
		end := false
		for _, s := range sels {
			if !s.picks(f.Status.SrcNAT(), src, f.TupleReply.IP.DestinationAddress) {
				continue
			}
			if !s.Lookup {
				end = true
				break
			}
			dev, ok, werr := way(src, dst, f.Mark)
			if werr != nil {
				left++
				break
			}
			if !ok || !slices.Contains(s.Stay, dev) {
				end = true
				break
			}
		}
		if end {
			ended = append(ended, f.ID)
		}
	}
	return ended, left
}

func rng(a, b string) addrRange {
	return addrRange{First: netip.MustParseAddr(a), Last: netip.MustParseAddr(b)}
}

func TestWalkerSelectsExactlyWhatTheWholeTableSelectionDid(t *testing.T) {
	ws := wireTable()
	var lib []conntrack.Flow
	for _, w := range ws {
		lib = append(lib, w.libFlow())
	}
	// Flows whose original destination the lookup answers with a way out.
	way := func(src, dst netip.Addr, mark uint32) (string, bool, error) {
		switch {
		case mark == 0x10:
			return "", false, nil // no route: ended
		case src.Is6() && src.String() == "fd00::11":
			return "wan2", true, nil // stays
		}
		return "wan1", true, nil
	}
	cases := []struct {
		name string
		sels []flowSel
		want []uint32 // from the policy written out by hand, not from either implementation
	}{
		{"withdrawal, translated v4 and v6", []flowSel{
			{NAT: true, Ranges: []addrRange{rng("198.51.100.17", "198.51.100.17"), rng("2001:db8:a1::1", "2001:db8:a1::1")}},
		}, []uint32{1, 2, 8}},
		{"withdrawal, untranslated routed prefix v6 and v4", []flowSel{
			{Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:1001::/48"), netip.MustParsePrefix("198.51.100.17/32")}},
		}, []uint32{5, 6}},
		{"move back: only those the kernel sends another way", []flowSel{
			{NAT: true, Lookup: true, Stay: []string{"wan2"}, Ranges: []addrRange{rng("198.51.100.0", "198.51.100.255"), rng("2001:db8:a2::", "2001:db8:a2::ffff")}},
		}, []uint32{1, 3, 8}},
		{"both kinds at once", []flowSel{
			{NAT: true, Ranges: []addrRange{rng("2001:db8:a1::1", "2001:db8:a1::1")}},
			{Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:1002::/64")}},
		}, []uint32{2, 7}},
		{"nothing picked (control)", []flowSel{
			{NAT: true, Ranges: []addrRange{rng("192.0.2.200", "192.0.2.200")}},
		}, nil},
	}
	for _, c := range cases {
		wantOld, _ := oldSelect(lib, c.sels, way)
		if !slices.Equal(wantOld, c.want) {
			t.Fatalf("%s: the reference selection gave %v, the policy says %v", c.name, wantOld, c.want)
		}
		for _, per := range []int{1, 3, 100} { // the messages split across datagrams every way
			ct := &wireCT{dgs: dumpOf(t, ws, per, doneMsg(0))}
			n, err := killMoved(context.Background(), ct, c.sels, way, nil)
			if err != nil || n != len(c.want) || !slices.Equal(ct.deleted, c.want) {
				t.Errorf("%s (%d a datagram): ended %d %v, err %v; want %v", c.name, per, n, ct.deleted, err, c.want)
			}
		}
	}
	// The kernel's filter is asked for exactly when every selector is of translated flows.
	ct := &wireCT{dgs: dumpOf(t, ws, 3, doneMsg(0))}
	killMoved(context.Background(), ct, cases[0].sels, way, nil)
	killMoved(context.Background(), ct, cases[1].sels, way, nil)
	if !slices.Equal(ct.natOnly, []bool{true, false}) {
		t.Errorf("the source-NAT filter was asked for as %v, want [true false]", ct.natOnly)
	}
}

func TestWalkerSourceNATedSelectionMatchesForBothFamilies(t *testing.T) {
	ws := wireTable()
	targets := []netip.Addr{netip.MustParseAddr("198.51.100.17"), netip.MustParseAddr("2001:db8:a1::1")}
	ct := &wireCT{dgs: dumpOf(t, ws, 2, doneMsg(0))}
	n, err := killNATedVia(context.Background(), ct, targets, nil)
	// Positive control 1, 2 and 8 end; 3 and 4 (other WANs), 5, 6 and 7 (not translated) survive.
	if err != nil || n != 3 || !slices.Equal(ct.deleted, []uint32{1, 2, 8}) {
		t.Errorf("ended %d %v, err %v", n, ct.deleted, err)
	}
}

func TestWalkerSaysAnInterruptedDump(t *testing.T) {
	ws := wireTable()
	sel := []flowSel{{NAT: true, Ranges: []addrRange{rng("198.51.100.17", "198.51.100.17")}}}
	ct := &wireCT{dgs: dumpOf(t, ws, 4, doneMsg(netlink.DumpInterrupted))}
	n, err := killMoved(context.Background(), ct, sel, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "changed while it was read") {
		t.Fatalf("an interrupted dump is not said: %v", err)
	}
	if n != 2 || !slices.Equal(ct.deleted, []uint32{1, 8}) {
		t.Errorf("what was found is still ended: %d %v", n, ct.deleted)
	}
	// The flag on a data message counts too.
	mid := dumpOf(t, ws, 4, doneMsg(0))
	binary.NativeEndian.PutUint16(mid[0][6:], uint16(netlink.Multi|netlink.DumpInterrupted))
	if _, err := killMoved(context.Background(), &wireCT{dgs: mid}, sel, nil, nil); err == nil || !strings.Contains(err.Error(), "changed while it was read") {
		t.Errorf("the flag on a message is not said: %v", err)
	}
	// Control: the same dump, not flagged, is clean.
	ct = &wireCT{dgs: dumpOf(t, ws, 4, doneMsg(0))}
	if n, err := killMoved(context.Background(), ct, sel, nil, nil); err != nil || n != 2 {
		t.Errorf("clean dump: %d, %v", n, err)
	}
}

func TestWalkerSaysENOBUFS(t *testing.T) {
	ws := wireTable()
	sel := []flowSel{{NAT: true, Ranges: []addrRange{rng("198.51.100.17", "198.51.100.17")}}}
	// The kernel dropped messages after the first datagram: flow 1 was read, and ended.
	ct := &wireCT{dgs: dumpOf(t, ws, 1, nil)[:2], then: unix.ENOBUFS}
	n, err := killMoved(context.Background(), ct, sel, nil, nil)
	if !errors.Is(err, unix.ENOBUFS) || !strings.Contains(err.Error(), "ENOBUFS") {
		t.Fatalf("ENOBUFS is not said: %v", err)
	}
	if n != 1 || !slices.Equal(ct.deleted, []uint32{1}) {
		t.Errorf("what was read before is ended: %d %v", n, ct.deleted)
	}
	// Control: any other receive failure is an error too, but not called ENOBUFS.
	ct = &wireCT{dgs: dumpOf(t, ws, 1, nil)[:2], then: unix.EIO}
	if _, err := killMoved(context.Background(), ct, sel, nil, nil); err == nil || strings.Contains(err.Error(), "ENOBUFS") {
		t.Errorf("EIO: %v", err)
	}
}

func TestWalkerSaysAKernelErrorAndAMessageItCannotRead(t *testing.T) {
	ws := wireTable()
	sel := []flowSel{{NAT: true, Ranges: []addrRange{rng("198.51.100.17", "198.51.100.17")}}}
	errMsg := nlmsg(uint16(netlink.Error), 0, func() []byte {
		b := make([]byte, 4)
		eperm := int32(unix.EPERM)
		binary.NativeEndian.PutUint32(b, uint32(-eperm))
		return b
	}())
	ct := &wireCT{dgs: append(dumpOf(t, ws, 1, nil)[:1], errMsg)}
	if _, err := killMoved(context.Background(), ct, sel, nil, nil); !errors.Is(err, unix.EPERM) {
		t.Errorf("a kernel error is not said: %v", err)
	}
	// The done message can carry the error too.
	eio := int32(unix.EIO)
	d := make([]byte, 4)
	binary.NativeEndian.PutUint32(d, uint32(-eio))
	ct = &wireCT{dgs: append(dumpOf(t, ws, 1, nil)[:1], nlmsg(uint16(netlink.Done), netlink.Multi, d))}
	if _, err := killMoved(context.Background(), ct, sel, nil, nil); !errors.Is(err, unix.EIO) {
		t.Errorf("an error in the done message is not said: %v", err)
	}
	// A message the library can't decode is counted, left alone and said; the others still go.
	bad := nlmsg(1<<8|0, netlink.Multi, []byte{2, 0, 0, 0, 9, 9, 9})
	dgs := [][]byte{append(append(ws[0].message(t), bad...), doneMsg(0)...)}
	ct = &wireCT{dgs: dgs}
	n, err := killMoved(context.Background(), ct, sel, nil, nil)
	if n != 1 || err == nil || !strings.Contains(err.Error(), "1 connections could not be decoded") {
		t.Errorf("an unreadable message: ended %d, %v", n, err)
	}
	// A truncated datagram is an error, not a silent end.
	if _, err := killMoved(context.Background(), &wireCT{dgs: [][]byte{ws[0].message(t)[:30]}}, sel, nil, nil); err == nil || !strings.Contains(err.Error(), "in a datagram of 30") {
		t.Errorf("a message longer than its datagram is not said")
	}
}

func TestWalkerStopsWithItsContextMidWalk(t *testing.T) {
	var ws []wireFlow
	for i := 0; i < 2000; i++ {
		w := wireTable()[0]
		w.id = uint32(i + 1)
		ws = append(ws, w)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ct := &wireCT{dgs: dumpOf(t, ws, 50, doneMsg(0))}
	sel := []flowSel{{NAT: true, Ranges: []addrRange{rng("198.51.100.17", "198.51.100.17")}}}
	n, err := killMoved(ctx, ct, sel, nil, nil)
	if !errors.Is(err, context.Canceled) || n != 0 {
		t.Errorf("a cancelled run ended %d, err %v", n, err)
	}
	if ct.visited > 1 {
		t.Errorf("a cancelled run went on reading: %d of 2000 flows visited", ct.visited)
	}
	ct = &wireCT{dgs: dumpOf(t, ws, 50, doneMsg(0))}
	if n, err := killMoved(context.Background(), ct, sel, nil, nil); err != nil || n != 2000 {
		t.Errorf("control: %d %v", n, err)
	}
}

func TestDumpRequestAsksForSourceNATedFlowsOnly(t *testing.T) {
	for _, nat := range []bool{true, false} {
		b, err := dumpRequest(nat)
		if err != nil {
			t.Fatal(err)
		}
		var m netlink.Message
		if err := m.UnmarshalBinary(b); err != nil {
			t.Fatal(err)
		}
		if m.Header.Type != 1<<8|1 || m.Header.Flags&(netlink.Request|netlink.Dump) != netlink.Request|netlink.Dump || m.Data[0] != unix.AF_UNSPEC {
			t.Errorf("not a dump of the table: %+v", m.Header)
		}
		ad, _ := netlink.NewAttributeDecoder(m.Data[4:])
		ad.ByteOrder = binary.BigEndian
		var st, mask uint32
		for ad.Next() {
			switch ad.Type() {
			case 3:
				st = ad.Uint32()
			case 19:
				mask = ad.Uint32()
			}
		}
		want := uint32(0)
		if nat {
			want = uint32(conntrack.StatusSrcNAT)
		}
		if st != want || mask != want {
			t.Errorf("srcNAT %v: status %#x mask %#x, want %#x", nat, st, mask, want)
		}
	}
}

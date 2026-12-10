package fw

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/compile/nft"
)

// The trace flintwall-connlog is held to (A-765, A-802): datagrams as the two netlink sockets
// give them, with the time each came and the ticks between, its rule set framed by the core's own
// encodeMeta and encodeCommit, as the core sends them to a running helper. `cargo test` in rust/
// replays it (rust/connlog/src/replay.rs) and must write the records, logd entries and counters
// committed beside it in rust/connlog/testdata.
//
// Since the Go engine went (A-802) those committed outputs are the Rust replay's, reviewed by hand,
// and this test is the independent policy on them: it checks each kind of record the scenario must
// make, by count and field, on both families, so a mistake in the helper can't be committed as the
// expected answer unnoticed. To change the scenario:
//
//	FLINTWALL_UPDATE_TRACE=1 go test -run 'TestConnLogTrace|TestWriteFloodTrace' ./internal/recon/fw
//	  (writes trace.bin, flood.bin and the two IP databases)
//	FLINTWALL_UPDATE_TRACE=1 cargo test -p flintwall-connlog the_trace  (from rust/; writes the outputs)
//	git diff rust/connlog/testdata, read every changed line, then both tests without the variable.

// Netlink numbers the trace is written with, from linux/netfilter/nfnetlink_conntrack.h,
// nfnetlink_log.h and nfnetlink.h.
const (
	ctaTupleOrig     = 1
	ctaTupleReply    = 2
	ctaMark          = 8
	ctaCountersOrig  = 9
	ctaCountersReply = 10
	ctaID            = 12
	ctaTimestamp     = 20
	ctaTupleIP       = 1
	ctaTupleProto    = 2
	ctaIPv4Src       = 1
	ctaIPv4Dst       = 2
	ctaIPv6Src       = 3
	ctaIPv6Dst       = 4
	ctaProtoNum      = 1
	ctaProtoSrc      = 2
	ctaProtoDst      = 3
	ctaCountPackets  = 1
	ctaCountBytes    = 2
	ctaTSStart       = 1
	nfnlSubsysCT     = 1
	ipctnlMsgNew     = 0
	ipctnlMsgDelete  = 2
	nfulnlMsgPacket  = 0
	nfulaMark        = 2
	nfulaIfIndev     = 4
	nfulaIfOutdev    = 5
	nfulaPayload     = 9
	nfulaPrefix      = 10
	nfulaSeq         = 12
	nfulaCt          = 18
	nlmFCreate       = 0x400
)

// Netlink as the kernel writes it.
func nla(t uint16, v []byte) []byte {
	l := 4 + len(v)
	b := make([]byte, (l+3)&^3)
	binary.NativeEndian.PutUint16(b[0:2], uint16(l))
	binary.NativeEndian.PutUint16(b[2:4], t)
	copy(b[4:], v)
	return b
}

func nlmsg(typ, flags uint16, payload []byte) []byte {
	b := make([]byte, nlmsgHdrLen, nlmsgHdrLen+len(payload)+3)
	binary.NativeEndian.PutUint32(b[0:4], uint32(nlmsgHdrLen+len(payload)))
	binary.NativeEndian.PutUint16(b[4:6], typ)
	binary.NativeEndian.PutUint16(b[6:8], flags)
	b = append(b, payload...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func be32b(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func be64b(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

func ctTuple(t tuple) []byte {
	var ip []byte
	if t.src.Is4() {
		ip = append(nla(ctaIPv4Src, t.src.AsSlice()), nla(ctaIPv4Dst, t.dst.AsSlice())...)
	} else {
		ip = append(nla(ctaIPv6Src, t.src.AsSlice()), nla(ctaIPv6Dst, t.dst.AsSlice())...)
	}
	proto := append(nla(ctaProtoNum, []byte{t.proto}), nla(ctaProtoSrc, binary.BigEndian.AppendUint16(nil, t.sp))...)
	proto = append(proto, nla(ctaProtoDst, binary.BigEndian.AppendUint16(nil, t.dp))...)
	return append(nla(ctaTupleIP|0x8000, ip), nla(ctaTupleProto|0x8000, proto)...)
}

var traceDir = filepath.Join("..", "..", "..", "rust", "connlog", "testdata")

type traceW struct{ b []byte }

func (w *traceW) frame(t byte, body []byte) { w.b = appendFrame(w.b, t, body) }
func (w *traceW) at(t time.Time) {
	w.frame('T', binary.LittleEndian.AppendUint64(nil, uint64(t.UnixNano())))
}
func (w *traceW) tick() { w.frame('K', nil) }

// tracePacket is an IPv4 or IPv6 packet's headers, then TCP with an MSS option, UDP, or an echo
// request, as NFLOG copies them.
func tracePacket(v6 bool, proto, dscp, ttl, flags uint8, mss uint16) []byte {
	var l4 []byte
	switch proto {
	case 6:
		l4 = make([]byte, 24)
		l4[12], l4[13] = 6<<4, flags
		copy(l4[20:], []byte{2, 4, byte(mss >> 8), byte(mss)})
	case 17:
		l4 = make([]byte, 8)
	default:
		l4 = []byte{128, 0, 0, 0, 0, 1, 0, 1}
	}
	if !v6 {
		h := make([]byte, 20)
		h[0], h[1], h[8], h[9] = 0x45, dscp<<2, ttl, proto
		binary.BigEndian.PutUint16(h[2:4], uint16(20+len(l4)))
		return append(h, l4...)
	}
	h := make([]byte, 40)
	binary.BigEndian.PutUint16(h[0:2], 6<<12|uint16(dscp)<<6)
	h[6], h[7] = proto, ttl
	return append(h, l4...)
}

type traceMsg struct {
	prefix          string
	id              uint32
	orig, reply     tuple
	mark, ctMark    uint32
	in, out         uint32
	pkt             []byte
	noCt, noReplyCt bool
}

func traceTuples(src, dst string, proto uint8, sp, dp uint16) (tuple, tuple) {
	o := tuple{src: netip.MustParseAddr(src), dst: netip.MustParseAddr(dst), proto: proto, sp: sp, dp: dp}
	return o, tuple{src: o.dst, dst: o.src, proto: proto, sp: dp, dp: sp}
}

func traceLog(seq *uint32, ms ...traceMsg) []byte {
	var dg []byte
	for _, m := range ms {
		ct := append(nla(ctaTupleOrig|0x8000, ctTuple(m.orig)), nla(ctaTupleReply|0x8000, ctTuple(m.reply))...)
		ct = append(ct, nla(ctaID, be32b(m.id))...)
		ct = append(ct, nla(ctaMark, be32b(m.ctMark))...)
		b := append([]byte{2, 0, 0xff, 0xfe}, nla(nfulaPrefix, append([]byte(m.prefix), 0))...)
		b = append(b, nla(nfulaMark, be32b(m.mark))...)
		if m.in != 0 {
			b = append(b, nla(nfulaIfIndev, be32b(m.in))...)
		}
		if m.out != 0 {
			b = append(b, nla(nfulaIfOutdev, be32b(m.out))...)
		}
		if m.pkt != nil {
			b = append(b, nla(nfulaPayload, m.pkt)...)
		}
		b = append(b, nla(nfulaSeq, be32b(*seq))...)
		*seq++
		if !m.noCt {
			b = append(b, nla(nfulaCt|0x8000, ct)...)
		}
		dg = append(dg, nlmsg(nfnlSubsysULOG<<8|nfulnlMsgPacket, 0, b)...)
	}
	return dg
}

func traceEvent(destroy bool, id uint32, o, r tuple, counters []uint64, start time.Time) []byte {
	b := append([]byte{2, 0, 0, 0}, nla(ctaTupleOrig|0x8000, ctTuple(o))...)
	b = append(b, nla(ctaTupleReply|0x8000, ctTuple(r))...)
	b = append(b, nla(ctaID, be32b(id))...)
	if len(counters) == 4 {
		c := func(a uint16, by, p uint64) []byte {
			return nla(a|0x8000, append(nla(ctaCountPackets, be64b(p)), nla(ctaCountBytes, be64b(by))...))
		}
		b = append(b, c(ctaCountersOrig, counters[0], counters[1])...)
		b = append(b, c(ctaCountersReply, counters[2], counters[3])...)
	}
	if !start.IsZero() {
		b = append(b, nla(ctaTimestamp|0x8000, nla(ctaTSStart, be64b(uint64(start.UnixNano()))))...)
	}
	if destroy {
		return nlmsg(nfnlSubsysCT<<8|ipctnlMsgDelete, 0, b)
	}
	return nlmsg(nfnlSubsysCT<<8|ipctnlMsgNew, nlmFCreate, b)
}

// traceMeta is the scenario's rule set: rules, NAT and mangle rows, a dropping default, and names
// that JSON has to escape, with non-ASCII, a line separator and a byte that isn't UTF-8.
var traceMeta = map[string]nft.Meta{
	"rA":   {Kind: "rule", RowID: "01RULEWEB", Name: "lan-web", From: "LAN", To: "WAN", Verdict: "accepted", Both: true},
	"rU":   {Kind: "rule", RowID: "01RULEDNS", Name: "lan <dns> & \"q\" caf\xc3\xa9 \xe2\x80\xa8 \xff", From: "LAN", To: "WAN", Verdict: "accepted"},
	"rW":   {Kind: "rule", RowID: "01RULEDMZ", Name: "wan-dmz-web", From: "WAN", To: "DMZ", Verdict: "accepted", Both: true},
	"rI":   {Kind: "rule", RowID: "01RULEPING", Name: "lan-ping", From: "LAN", To: "WAN", Verdict: "accepted"},
	"nS":   {Kind: "snat", RowID: "01NATSRC", Name: "masq-wan"},
	"nD":   {Kind: "dnat", RowID: "01NATDST", Name: "fwd-web"},
	"m1 b": {Kind: "mangle", RowID: "01MANGLE", Name: "dscp-voice", Mark: "voice", MarkKind: "conn-mark"},
	"m1 a": {Kind: "mangle", RowID: "01MANGLE", Name: "dscp-voice", Mark: "voice", MarkKind: "conn-mark"},
	"dD":   {Kind: "default", RowID: "", Name: "drop", From: "LAN", To: "WAN", Verdict: "dropped"},
}

// buildTrace is the scenario, every kind of record on both families.
func buildTrace() []byte {
	w := &traceW{}
	t0 := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	ms := func(d time.Duration) time.Time { return t0.Add(d) }
	var seq uint32
	w.frame('M', encodeMeta(traceMeta))
	w.frame('C', encodeCommit(7, 0))
	w.frame('G', encodeGeo("geo-country.testdb", "geo-asn.testdb", ""))
	for i, n := range []string{2: "eth1", 3: "eth2", 4: "ppp0"} {
		if n != "" {
			w.frame('I', putStr(binary.LittleEndian.AppendUint32(nil, uint32(i)), n))
		}
	}
	log := func(m ...traceMsg) { w.frame('L', traceLog(&seq, m...)) }
	ev := func(destroy bool, id uint32, o, r tuple, c []uint64, start time.Time) {
		w.frame('E', traceEvent(destroy, id, o, r, c, start))
	}

	// 101: IPv4 TCP, a rule with an end record, through a mangle row both ways (DSCP and the
	// connection's mark set, then the SYN-ACK's MSS clamped), held for the SYN-ACK
	o1, r1 := traceTuples("192.0.2.10", "198.51.100.20", 6, 40001, 443)
	w.at(t0)
	log(traceMsg{prefix: "rA", id: 101, orig: o1, reply: r1, in: 2, out: 3, pkt: tracePacket(false, 6, 0, 64, 0x02, 1460)},
		traceMsg{prefix: "m1 b", id: 101, orig: o1, reply: r1, in: 2, out: 3, pkt: tracePacket(false, 6, 0, 64, 0x02, 1460)},
		traceMsg{prefix: "m1 a", id: 101, orig: o1, reply: r1, ctMark: 0x10, in: 2, out: 3, pkt: tracePacket(false, 6, 46, 64, 0x02, 1460)})
	ev(false, 101, o1, r1, nil, time.Time{})
	w.at(ms(100 * time.Millisecond))
	w.tick() // held: TCP through a mangle row waits for the SYN-ACK
	w.at(ms(150 * time.Millisecond))
	log(traceMsg{prefix: "m1 b", id: 101, orig: o1, reply: r1, ctMark: 0x10, in: 3, out: 2, pkt: tracePacket(false, 6, 0, 64, 0x12, 1460)},
		traceMsg{prefix: "m1 a", id: 101, orig: o1, reply: r1, ctMark: 0x10, in: 3, out: 2, pkt: tracePacket(false, 6, 0, 64, 0x12, 1400)})

	// 102: IPv6 UDP, source NAT to another address and port; 104: ICMPv6 echo, no ports
	o2, r2 := traceTuples("2001:db8:a::10", "2001:db8:1001::53", 17, 5353, 53)
	r2nat := r2
	r2nat.dst, r2nat.dp = netip.MustParseAddr("2001:db8:b::1"), 61000
	log(traceMsg{prefix: "rU", id: 102, orig: o2, reply: r2, in: 2, out: 4, pkt: tracePacket(true, 17, 0, 64, 0, 0)},
		traceMsg{prefix: "nS", id: 102, orig: o2, reply: r2, in: 2, out: 4, pkt: tracePacket(true, 17, 0, 64, 0, 0)})
	ev(false, 102, o2, r2nat, nil, time.Time{})
	o4, r4 := traceTuples("2001:db8:a::10", "2001:db8:f000::1", 58, 0, 0)
	log(traceMsg{prefix: "rI", id: 104, orig: o4, reply: r4, in: 2, out: 9, pkt: tracePacket(true, 58, 0, 64, 0, 0)})
	ev(false, 104, o4, r4, nil, time.Time{})
	w.at(ms(200 * time.Millisecond))
	w.tick()

	// 103: IPv4 TCP from outside, a port forward to a private address and port
	o3, r3 := traceTuples("203.0.113.5", "198.51.100.1", 6, 50000, 80)
	r3nat := r3
	r3nat.src, r3nat.sp = netip.MustParseAddr("10.0.0.80"), 8080
	w.at(ms(300 * time.Millisecond))
	log(traceMsg{prefix: "nD", id: 103, orig: o3, reply: r3, in: 3, out: 0, pkt: tracePacket(false, 6, 0, 50, 0x02, 1380)},
		traceMsg{prefix: "rW", id: 103, orig: o3, reply: r3nat, in: 3, out: 2, pkt: tracePacket(false, 6, 0, 50, 0x02, 1380)},
		traceMsg{prefix: "m1 b", id: 103, orig: o3, reply: r3nat, in: 2, out: 3, pkt: tracePacket(false, 6, 0, 64, 0x12, 1460)},
		traceMsg{prefix: "m1 a", id: 103, orig: o3, reply: r3nat, in: 2, out: 3, pkt: tracePacket(false, 6, 0, 64, 0x12, 1460)})
	ev(false, 103, o3, r3nat, nil, time.Time{})
	// Denied: two SYNs of one attempt (105, 106) on IPv4 and one on IPv6 from a private source
	o5, r5 := traceTuples("192.0.2.10", "198.51.100.66", 6, 40009, 25)
	log(traceMsg{prefix: "dD", id: 105, orig: o5, reply: r5, in: 2, out: 3, pkt: tracePacket(false, 6, 0, 64, 0x02, 1460)})
	o7, r7 := traceTuples("fd00::5", "2001:db8:1001::25", 6, 40010, 25)
	log(traceMsg{prefix: "dD", id: 107, orig: o7, reply: r7, in: 2, out: 4, pkt: tracePacket(true, 6, 0, 64, 0x02, 1440)})
	w.at(ms(400 * time.Millisecond))
	w.tick()
	w.at(ms(1400 * time.Millisecond))
	log(traceMsg{prefix: "dD", id: 106, orig: o5, reply: r5, in: 2, out: 3, pkt: tracePacket(false, 6, 0, 64, 0x02, 1460)})
	// A late message for 101, whose record is made; an unknown prefix; a message with no connection
	log(traceMsg{prefix: "rA", id: 101, orig: o1, reply: r1, in: 2, out: 3},
		traceMsg{prefix: "zz", id: 120, orig: o1, reply: r1},
		traceMsg{prefix: "rA", id: 121, orig: o1, reply: r1, noCt: true})
	w.at(ms(1500 * time.Millisecond))
	w.tick()

	// Three messages the kernel numbered and never sent: a gap, said once
	seq += 3
	// 108: IPv4 UDP whose event never comes: written as a lost event after 5 s
	o8, r8 := traceTuples("192.0.2.11", "203.0.113.9", 17, 41000, 123)
	log(traceMsg{prefix: "rU", id: 108, orig: o8, reply: r8, in: 2, out: 3, pkt: tracePacket(false, 17, 0, 64, 0, 0)})
	// 110: a race loser, a packet of 101's flow with a connection of its own that never got an event
	log(traceMsg{prefix: "rA", id: 110, orig: o1, reply: r1, in: 2, out: 3})
	// 111: an event no message logged
	o11, r11 := traceTuples("192.0.2.12", "198.51.100.30", 17, 42000, 9)
	ev(false, 111, o11, r11, nil, time.Time{})
	// 109: IPv6 TCP, recorded; then its id given to another connection before its destroy is read
	o9, r9 := traceTuples("2001:db8:a::20", "2001:db8:1001::80", 6, 43000, 80)
	log(traceMsg{prefix: "rA", id: 109, orig: o9, reply: r9, in: 2, out: 4, pkt: tracePacket(true, 6, 0, 64, 0x02, 1440)},
		traceMsg{prefix: "m1 b", id: 109, orig: o9, reply: r9, in: 4, out: 2, pkt: tracePacket(true, 6, 0, 64, 0x12, 1440)},
		traceMsg{prefix: "m1 a", id: 109, orig: o9, reply: r9, in: 4, out: 2, pkt: tracePacket(true, 6, 0, 64, 0x12, 1440)})
	ev(false, 109, o9, r9, nil, time.Time{})
	w.at(ms(1600 * time.Millisecond))
	w.tick()
	o9b, r9b := traceTuples("2001:db8:a::21", "2001:db8:1001::80", 6, 43001, 80)
	w.at(ms(1700 * time.Millisecond))
	log(traceMsg{prefix: "rA", id: 109, orig: o9b, reply: r9b, in: 2, out: 4, pkt: tracePacket(true, 6, 0, 64, 0x02, 1440)},
		traceMsg{prefix: "m1 b", id: 109, orig: o9b, reply: r9b, in: 4, out: 2, pkt: tracePacket(true, 6, 0, 64, 0x12, 1440)},
		traceMsg{prefix: "m1 a", id: 109, orig: o9b, reply: r9b, in: 4, out: 2, pkt: tracePacket(true, 6, 0, 64, 0x12, 1440)})
	ev(true, 109, o9, r9, []uint64{600, 6, 1200, 5}, ms(1000*time.Millisecond))
	ev(false, 109, o9b, r9b, nil, time.Time{})
	w.at(ms(1800 * time.Millisecond))
	w.tick()

	// Ends: 101 with counters and its start, 104 and 102 without an end record, 103 with one
	w.at(ms(4200 * time.Millisecond))
	ev(true, 101, o1, r1, []uint64{4200, 12, 9800, 10}, t0)
	ev(true, 102, o2, r2nat, []uint64{80, 1, 160, 1}, t0)
	ev(true, 103, o3, r3nat, []uint64{0, 0, 0, 0}, time.Time{})
	ev(true, 104, o4, r4, nil, time.Time{})
	// 112 and 113, IPv4 and IPv6 TCP with end records, begun and ended before the group's batch
	// brought their messages: both records once the message comes, with the destroy's counters, and
	// no lost event (A-791). 114 begins and ends and no message ever comes: one with no message.
	o12, r12 := traceTuples("192.0.2.13", "198.51.100.21", 6, 44000, 443)
	o13, r13 := traceTuples("2001:db8:a::13", "2001:db8:1001::21", 6, 44001, 443)
	o14, r14 := traceTuples("192.0.2.14", "198.51.100.22", 6, 44002, 443)
	ev(false, 112, o12, r12, nil, time.Time{})
	ev(false, 113, o13, r13, nil, time.Time{})
	ev(false, 114, o14, r14, nil, time.Time{})
	w.at(ms(4210 * time.Millisecond))
	ev(true, 112, o12, r12, []uint64{520, 9, 20032000, 600}, ms(4200*time.Millisecond))
	ev(true, 113, o13, r13, []uint64{720, 9, 20044000, 600}, ms(4200*time.Millisecond))
	ev(true, 114, o14, r14, []uint64{60, 1, 60, 1}, ms(4200*time.Millisecond))
	w.at(ms(4250 * time.Millisecond))
	log(traceMsg{prefix: "rA", id: 112, orig: o12, reply: r12, in: 2, out: 3, pkt: tracePacket(false, 6, 0, 64, 0x02, 1460)},
		traceMsg{prefix: "rA", id: 113, orig: o13, reply: r13, in: 2, out: 4, pkt: tracePacket(true, 6, 0, 64, 0x02, 1440)})
	w.at(ms(4300 * time.Millisecond))
	w.tick()
	for _, d := range []time.Duration{5200, 6000, 7600, 13000, 14500} {
		w.at(ms(d * time.Millisecond))
		w.tick()
	}
	w.frame('S', nil)
	return w.b
}

func decodeMetaFrame(b []byte) map[string]nft.Meta {
	r := &frameReader{b}
	n, _ := r.u32()
	m := map[string]nft.Meta{}
	for range n {
		var f [7]string
		for i := range f {
			f[i], _ = r.str()
		}
		both := len(r.b) > 0 && r.b[0] != 0
		r.b = r.b[1:]
		mark, _ := r.str()
		kind, _ := r.str()
		m[f[0]] = nft.Meta{Kind: f[1], RowID: f[2], Name: f[3], From: f[4], To: f[5], Verdict: f[6], Both: both, Mark: mark, MarkKind: kind}
	}
	return m
}

// traceDBs writes the scenario's two IP databases: documentation ranges and private AS numbers only.
func traceDBs(t *testing.T) {
	c := newMMWriter("GeoLite2-Country")
	a := newMMWriter("GeoLite2-ASN")
	for p, cc := range map[string]string{"198.51.100.0/24": "GB", "2001:db8:1001::/48": "GB", "203.0.113.0/24": "FR", "2001:db8:f000::/36": "FR", "192.0.2.0/24": "NL", "10.0.0.0/8": "XX", "fd00::/8": "XX"} {
		c.add(p, countryRecord(cc))
	}
	for p, n := range map[string]uint32{"198.51.100.0/24": 64500, "2001:db8:1001::/48": 64500, "203.0.113.0/24": 64501, "2001:db8:f000::/36": 64501, "10.0.0.0/8": 64999} {
		a.add(p, asnRecord(n, fmt.Sprintf("Example Networks AS%d, \"quoted\" <&>", n)))
	}
	for name, w := range map[string]*mmWriter{"geo-country.testdb": c, "geo-asn.testdb": a} {
		if err := os.WriteFile(filepath.Join(traceDir, name), w.bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The trace must be today's scenario, and the outputs committed beside it must be what the scenario
// means: each kind of record, by count, and the fields each case is there for, on both families; the
// counters; and a logd entry for every record, numbered as it is. With FLINTWALL_UPDATE_TRACE=1 the
// trace and the IP databases are written afresh, and the outputs are left for the Rust replay to
// write (see the top of this file).
func TestConnLogTraceGolden(t *testing.T) {
	trace := buildTrace()
	if os.Getenv("FLINTWALL_UPDATE_TRACE") == "1" {
		if err := os.MkdirAll(traceDir, 0o755); err != nil {
			t.Fatal(err)
		}
		traceDBs(t)
		if err := os.WriteFile(filepath.Join(traceDir, "trace.bin"), trace, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Skip("trace.bin and the IP databases written: now FLINTWALL_UPDATE_TRACE=1 cargo test -p flintwall-connlog the_trace in rust/, and review the diff")
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(traceDir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if !bytes.Equal(read("trace.bin"), trace) {
		t.Error("trace.bin isn't today's scenario (FLINTWALL_UPDATE_TRACE=1 writes it afresh)")
	}
	disk, entries, stats := read("disk.jsonl"), read("logd.jsonl"), string(read("stats.txt"))

	// The scenario, independently: what each connection should have made
	// 112 and 113 add a start and an end each, 114 none (A-791).
	want := map[string]int{"connection-start": 9, "connection-end": 5, "connection-denied": 2, "messages-lost": 1}
	got := map[string]int{}
	var seqs []string
	for _, l := range strings.Split(strings.TrimSpace(string(disk)), "\n") {
		var r Record
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("%v: %s", err, l)
		}
		got[r.Event]++
		seqs = append(seqs, fmt.Sprint(r.Sequence))
		switch {
		case r.Event == "connection-denied" && r.Src == "192.0.2.10:40009" && r.Count != 2:
			t.Errorf("two SYNs of one attempt, counted %d", r.Count)
		case r.Event == "messages-lost" && r.Count != 3:
			t.Errorf("three messages lost, said as %d", r.Count)
		case r.ConnectionID == "102" && r.Event == "connection-start" && (r.NAT != "source" || r.NewSrc != "[2001:db8:b::1]:61000" || r.DstCountry != "GB"):
			t.Errorf("102's NAT or country: %s", l)
		case r.ConnectionID == "103" && r.Event == "connection-start" && (r.NAT != "destination" || r.NewDst != "10.0.0.80:8080" || r.SrcCountry != "FR" || r.SrcAS != "AS64501"):
			t.Errorf("103's NAT or country: %s", l)
		case r.ConnectionID == "101" && r.Event == "connection-end" && (r.Duration != 4 || r.OrigBytes != 4200 || !r.MSSClamped || r.ReplyMSS != 1400 || len(r.MarksSet) != 1 || r.DSCPSet == nil || *r.DSCPSet != 46):
			t.Errorf("101's end: %s", l)
		case (r.ConnectionID == "112" || r.ConnectionID == "113") && r.Event == "connection-end" && (r.ReplyBytes < 20032000 || r.OrigPackets != 9 || r.Rule != "lan-web"):
			t.Errorf("an end read before its message: %s", l)
		case r.ConnectionID == "114":
			t.Errorf("a connection no message logged has a record: %s", l)
		case r.ConnectionID == "104" && (r.Protocol != "ipv6-icmp" || r.Dst != "2001:db8:f000::1" || r.OutInterface != "if9"):
			t.Errorf("104: %s", l)
		case r.Event == "connection-denied" && strings.HasPrefix(r.Src, "[fd00::5]") && (r.SrcCountry != "" || r.DstCountry != "GB"):
			t.Errorf("a private IPv6 source was looked up, or the public end wasn't: %s", l)
		}
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("%d %s records, want %d (%v)", got[k], k, n, got)
		}
	}
	for _, s := range []string{"late-messages=1", "reused-ids=1", "first-packet-races=1", "events-with-no-message=2", "lost-events=1", "unknown-prefixes=1", "lost-log-messages=3", "ports-changed:01NATSRC=1"} {
		if !strings.Contains(stats, s+"\n") {
			t.Errorf("stats lack %s:\n%s", s, stats)
		}
	}
	// Every record reaches logd, under the connection topic, with its own number
	var numbered []string
	for _, l := range strings.Split(strings.TrimSpace(string(entries)), "\n") {
		var e struct {
			Topic  string            `json:"topic"`
			Fields map[string]string `json:"fields"`
		}
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatalf("%v: %s", err, l)
		}
		if e.Topic != "connection" {
			t.Errorf("an entry under %q: %s", e.Topic, l)
		}
		numbered = append(numbered, e.Fields["record"])
	}
	slices.Sort(seqs)
	slices.Sort(numbered)
	if !slices.Equal(seqs, numbered) {
		t.Errorf("logd's entries are numbered %v, the records %v", numbered, seqs)
	}
}

// floodTrace is a flood's trace for the benchmarks: n connections a round, half IPv4 and half IPv6,
// each a log message (64 to a datagram, as the group batches them), a new event and a destroy event
// (one to a datagram, as conntrack sends them), with a tick after each round, for rounds rounds.
func floodTrace(n, rounds int) []byte {
	w := &traceW{}
	t0 := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	var seq uint32
	w.frame('M', encodeMeta(map[string]nft.Meta{"rX": {Kind: "rule", Name: "lan-iperf", RowID: "01M767T0HB5BGAF1MV45R54XHP", From: "LAN", To: "WAN", Verdict: "accepted"}}))
	w.frame('C', encodeCommit(3, 0))
	w.frame('G', encodeGeo("geo-country.testdb", "geo-asn.testdb", ""))
	w.frame('I', putStr(binary.LittleEndian.AppendUint32(nil, 2), "eth1"))
	w.frame('I', putStr(binary.LittleEndian.AppendUint32(nil, 3), "eth2"))
	id := uint32(0)
	for round := range rounds {
		w.at(t0.Add(time.Duration(round) * 100 * time.Millisecond))
		var msgs []traceMsg
		var tuples [][2]tuple
		for i := range n {
			id++
			var o, r tuple
			if i%2 == 0 {
				o, r = traceTuples(fmt.Sprintf("203.0.113.%d", i%250), "198.51.100.2", 6, uint16(id), 5201)
			} else {
				o, r = traceTuples(fmt.Sprintf("2001:db8:c::%x", i), "2001:db8:1001::2", 6, uint16(id), 5201)
			}
			msgs = append(msgs, traceMsg{prefix: "rX", id: id, orig: o, reply: r, in: 2, out: 3, pkt: tracePacket(i%2 == 1, 6, 0, 64, 0x02, 1460)})
			tuples = append(tuples, [2]tuple{o, r})
			if len(msgs) == 64 {
				w.frame('L', traceLog(&seq, msgs...))
				msgs = msgs[:0]
			}
		}
		if len(msgs) > 0 {
			w.frame('L', traceLog(&seq, msgs...))
		}
		first := id - uint32(n) + 1
		for i, t := range tuples {
			w.frame('E', traceEvent(false, first+uint32(i), t[0], t[1], nil, time.Time{}))
		}
		w.at(t0.Add(time.Duration(round)*100*time.Millisecond + 50*time.Millisecond))
		w.tick()
		for i, t := range tuples {
			w.frame('E', traceEvent(true, first+uint32(i), t[0], t[1], []uint64{120, 2, 60, 1}, time.Time{}))
		}
	}
	return w.b
}

// With FLINTWALL_UPDATE_TRACE=1, the flood's trace is written beside the scenario's, for the Rust
// benchmark to read.
func TestWriteFloodTrace(t *testing.T) {
	if os.Getenv("FLINTWALL_UPDATE_TRACE") != "1" {
		t.Skip("FLINTWALL_UPDATE_TRACE=1 writes rust/connlog/testdata/flood.bin")
	}
	if err := os.WriteFile(filepath.Join(traceDir, "flood.bin"), floodTrace(1000, 20), 0o644); err != nil {
		t.Fatal(err)
	}
}

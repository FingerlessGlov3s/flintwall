//go:build linux

package nettest

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// rawPkt is one packet built by hand, so a test can change exactly one field of it.
type rawPkt struct {
	src, dst     netip.Addr
	ttl          int    // or hop limit
	tos          int    // the whole traffic class byte
	flow         uint32 // IPv6
	size         int    // the whole packet's length, 0 for what it comes to
	opt          []byte // IPv4 options, a multiple of four bytes
	ext          []byte // IPv6 extension headers, by type, in order
	proto        byte
	sport, dport uint16
	chunk        byte // an SCTP chunk's type
	df           bool // IPv4's do-not-fragment
}

func newPkt(src, dst string) rawPkt {
	return rawPkt{src: netip.MustParseAddr(src), dst: netip.MustParseAddr(dst), ttl: 64, proto: 17, sport: 40000, dport: 7000}
}

func (p rawPkt) bytes() []byte {
	var l4 []byte
	switch p.proto {
	case 132:
		// SCTP: the common header, then one chunk of four bytes, with CRC32c as the kernel checks it.
		l4 = make([]byte, 16)
		binary.BigEndian.PutUint16(l4[0:], p.sport)
		binary.BigEndian.PutUint16(l4[2:], p.dport)
		binary.BigEndian.PutUint32(l4[4:], 0)
		if p.chunk == 1 { // INIT: a tag, a window, streams and a TSN
			l4 = append(l4[:12], 1, 0, 0, 20)
			l4 = binary.BigEndian.AppendUint32(l4, 0x01020304)
			l4 = binary.BigEndian.AppendUint32(l4, 65536)
			l4 = binary.BigEndian.AppendUint16(l4, 1)
			l4 = binary.BigEndian.AppendUint16(l4, 1)
			l4 = binary.BigEndian.AppendUint32(l4, 1)
		} else {
			l4[12], l4[15] = p.chunk, 4
		}
		binary.LittleEndian.PutUint32(l4[8:], crc32.Checksum(l4, crc32.MakeTable(crc32.Castagnoli)))
	default:
		hdr := 20
		if p.src.Is6() {
			hdr = 40 + 8*len(p.ext)
		} else {
			hdr += len(p.opt)
		}
		pay := 8
		if p.size > hdr+8 {
			pay = p.size - hdr - 8
		}
		l4 = udpSegment(p.src, p.dst, p.sport, p.dport, make([]byte, pay))
	}
	if p.src.Is6() {
		rest, next := l4, p.proto
		for i := len(p.ext) - 1; i >= 0; i-- {
			rest = append(options(next), rest...)
			next = p.ext[i]
		}
		b := ip6Packet(p.src, p.dst, next, rest)
		binary.BigEndian.PutUint32(b[0:], 6<<28|uint32(p.tos)<<20|p.flow&0xfffff)
		b[7] = byte(p.ttl)
		return b
	}
	h := make([]byte, 20+len(p.opt))
	h[0] = 0x40 | byte(len(h)/4)
	h[1] = byte(p.tos)
	binary.BigEndian.PutUint16(h[2:], uint16(len(h)+len(l4)))
	binary.BigEndian.PutUint16(h[4:], 0x4242)
	if p.df {
		h[6] = 0x40
	}
	h[8], h[9] = byte(p.ttl), p.proto
	s, d := p.src.As4(), p.dst.As4()
	copy(h[12:], s[:])
	copy(h[16:], d[:])
	copy(h[20:], p.opt)
	binary.BigEndian.PutUint16(h[10:], csum(h))
	return append(h, l4...)
}

// matchLab is a LAN host and a WAN host, with LAN to WAN denied by default, so a rule is all that
// lets a packet through.
func newMatchLab(t *testing.T) *aliasLab {
	t.Helper()
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	serveAll(t, wan, nil, []int{6000})
	serveAll(t, lan, nil, []int{6001})
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.apply()
	return &aliasLab{b, lan, wan}
}

// arrives sends packets from the LAN host, and counts what reached the far side, by a capture there.
func (l *aliasLab) arrives(t *testing.T, f family, pkts ...rawPkt) int {
	t.Helper()
	// Not by protocol: tcpdump's udp doesn't look past an IPv6 extension header.
	count := pcapCount(t, l.wan.ns, "e0", fmt.Sprintf("%s and dst host %s and not icmp and not icmp6", f.pick("ip", "ip6"), l.wan.addr(f)))
	var raw [][]byte
	for _, p := range pkts {
		raw = append(raw, p.bytes())
	}
	sendRaw(t, l.lan.ns, raw...)
	time.Sleep(200 * time.Millisecond)
	return count()
}

// withRule commits one accept rule from LAN to WAN, and gives back its id, and removes it at the end.
func (l *aliasLab) withRule(t *testing.T, fields obj) string {
	t.Helper()
	x := l.b.Begin()
	all := obj{"from": "LAN", "to": "WAN", "action": "accept"}
	for k, v := range fields {
		all[k] = v
	}
	id := x.Add("/firewall/rule", all)
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("%v: %s", fields, r)
	}
	t.Cleanup(func() { l.dropRule(id) })
	return id
}

// dropRule removes a rule withRule added, if it's still there.
func (l *aliasLab) dropRule(id string) {
	for _, r := range l.b.Rows("/rest/firewall/rule") {
		if strv(r, "id") == id {
			y := l.b.Begin()
			y.Del("/firewall/rule", id)
			y.commitAcked()
		}
	}
}

// T-MATCH-1 for what a packet carries: each match lets through a packet that has it, counted by the
// row's own counter and seen at the far side, and not one differing only in that field. A packet's
// TTL is read after forwarding took one off it, as forward runs after that.
func TestMatchesOnWhatAPacketCarries(t *testing.T) {
	l := newMatchLab(t)
	src := func(f family) string { return l.lan.addr(f) }
	dst := func(f family) string { return l.wan.addr(f) }
	rr := []byte{7, 7, 4, 0, 0, 0, 0, 0} // record route, with room for one address, then the end
	for _, c := range []struct {
		name      string
		fields    obj
		fams      []family
		hit, miss func(*rawPkt)
	}{
		{"ttl lt", obj{"ttl": "lt:10"}, []family{ipv4}, func(p *rawPkt) { p.ttl = 5 }, func(p *rawPkt) { p.ttl = 64 }},
		{"ttl range", obj{"ttl": "30-40"}, []family{ipv4}, func(p *rawPkt) { p.ttl = 36 }, func(p *rawPkt) { p.ttl = 42 }},
		{"ttl ne", obj{"ttl": "ne:63"}, []family{ipv4}, func(p *rawPkt) { p.ttl = 20 }, func(p *rawPkt) { p.ttl = 64 }},
		{"hop-limit gt", obj{"hop-limit": "gt:100"}, []family{ipv6}, func(p *rawPkt) { p.ttl = 200 }, func(p *rawPkt) { p.ttl = 64 }},
		{"packet-size", obj{"packet-size": "1000-1200"}, fams, func(p *rawPkt) { p.size = 1100 }, func(p *rawPkt) { p.size = 1300 }},
		{"packet-size negated", obj{"packet-size": "!1000-1200"}, fams, func(p *rawPkt) { p.size = 1300 }, func(p *rawPkt) { p.size = 1100 }},
		{"src-port", obj{"protocol": []string{"udp"}, "src-port": []string{"5555"}}, fams, func(p *rawPkt) { p.sport = 5555 }, func(p *rawPkt) { p.sport = 5556 }},
		{"dst-port", obj{"protocol": []string{"udp"}, "dst-port": []string{"5555"}}, fams, func(p *rawPkt) { p.dport = 5555 }, func(p *rawPkt) { p.dport = 5556 }},
		// The port the two rows above don't match is not matched by the other: a packet whose other port is 5555 misses.
		{"src-port, not the destination", obj{"protocol": []string{"udp"}, "src-port": []string{"5555"}}, fams, func(p *rawPkt) { p.sport = 5555 }, func(p *rawPkt) { p.dport = 5555 }},
		{"orig-src-address", obj{"orig-src-address": []string{"10.1.0.2", "2001:db8:1001::2"}}, fams, func(p *rawPkt) {}, func(p *rawPkt) {
			p.src = netip.MustParseAddr(map[bool]string{true: "10.1.0.9", false: "2001:db8:1001::9"}[p.src.Is4()])
		}},
		{"ip-header hop", obj{"ip-header": []string{"hop"}}, []family{ipv6}, func(p *rawPkt) { p.ext = []byte{0} }, func(p *rawPkt) { p.ext = []byte{60} }},
		{"ip-header not dst", obj{"ip-header": []string{"!dst"}}, []family{ipv6}, func(p *rawPkt) { p.ext = []byte{0} }, func(p *rawPkt) { p.ext = []byte{60} }},
		{"ipv4-options", obj{"ipv4-options": []string{"rr"}}, []family{ipv4}, func(p *rawPkt) { p.opt = rr }, func(p *rawPkt) {}},
		{"flow-label", obj{"flow-label": 12345}, []family{ipv6}, func(p *rawPkt) { p.flow = 12345 }, func(p *rawPkt) { p.flow = 12346 }},
		// Forwarding sets an IPv4 packet's priority from its TOS: low delay, 0x10, is interactive, 6.
		{"priority", obj{"priority": 6}, []family{ipv4}, func(p *rawPkt) { p.tos = 0x10 }, func(p *rawPkt) { p.tos = 0 }},
		{"connection-direction", obj{"connection-direction": "original"}, fams, func(p *rawPkt) {}, nil},
		{"src-address-type", obj{"src-address-type": "unicast"}, fams, func(p *rawPkt) {}, nil},
		{"sctp-chunk", obj{"protocol": []string{"sctp"}, "sctp-chunk": []string{"init"}}, fams, func(p *rawPkt) { p.proto, p.chunk = 132, 1 }, func(p *rawPkt) { p.proto, p.chunk = 132, 3 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			id := l.withRule(t, c.fields)
			for _, f := range c.fams {
				base := newPkt(src(f), dst(f))
				hit, miss := base, base
				c.hit(&hit)
				before := nftCounter(t, l.b.NS, "c_"+id)
				if n := l.arrives(t, f, hit); n != 1 {
					t.Errorf("%s: the packet that matches: %d arrived", f.name, n)
				}
				after := nftCounter(t, l.b.NS, "c_"+id)
				if after != before+1 {
					t.Errorf("%s: the packet that matches: the row counted %d", f.name, after-before)
				}
				if c.miss == nil {
					// Every other value is a packet the kernel drops before forward, such as a source of
					// this box's own, or one that never reaches forward at all. The listing says the rest.
					continue
				}
				c.miss(&miss)
				if n := l.arrives(t, f, miss); n != 0 {
					t.Errorf("%s: the packet differing only there: %d arrived", f.name, n)
				}
				if got := nftCounter(t, l.b.NS, "c_"+id); got != after {
					t.Errorf("%s: the packet differing only there: the row counted %d", f.name, got-after)
				}
			}
		})
	}
}

// T-MATCH-1 for what picks some packets of many: nth, random, hash-split and symmetric-hash. Each counts
// what the far side saw, and a hash gives the same packets the same answer again.
func TestMatchesThatPickSomePackets(t *testing.T) {
	l := newMatchLab(t)
	burst := func(f family, n int, vary func(i int, p *rawPkt)) []rawPkt {
		var out []rawPkt
		for i := 0; i < n; i++ {
			p := newPkt(l.lan.addr(f), l.wan.addr(f))
			vary(i, &p)
			out = append(out, p)
		}
		return out
	}
	same := func(i int, p *rawPkt) {}
	ports := func(i int, p *rawPkt) { p.sport = uint16(41000 + i) }
	for _, f := range fams {
		t.Run(f.name, func(t *testing.T) {
			// One in three, from the row's own count.
			id := l.withRule(t, obj{"nth": "3:0"})
			before := nftCounter(t, l.b.NS, "c_"+id)
			if n := l.arrives(t, f, burst(f, 9, same)...); n != 3 {
				t.Errorf("nth=3:0: %d of 9 arrived", n)
			}
			if got := nftCounter(t, l.b.NS, "c_"+id) - before; got != 3 {
				t.Errorf("nth=3:0: the row counted %d of 9", got)
			}
			// A third at random: some, and not all.
			l.dropRule(id)
			id = l.withRule(t, obj{"random": 33})
			before = nftCounter(t, l.b.NS, "c_"+id)
			n := l.arrives(t, f, burst(f, 60, ports)...)
			got := nftCounter(t, l.b.NS, "c_"+id) - before
			if n < 5 || n > 40 || got < n {
				t.Errorf("random=33: %d of 60 arrived, and the row counted %d", n, got)
			}
			l.dropRule(id)
			for _, h := range []obj{{"hash-split": "src-port:2:0"}, {"symmetric-hash": "2:0"}} {
				id := l.withRule(t, h)
				first := l.arrives(t, f, burst(f, 16, ports)...)
				again := l.arrives(t, f, burst(f, 16, ports)...)
				if first == 0 || first == 16 || again != first {
					t.Errorf("%v: %d of 16 ports, then %d of the same 16", h, first, again)
				}
				if c := nftCounter(t, l.b.NS, "c_"+id); c < first+again {
					t.Errorf("%v: the row counted %d, and %d arrived", h, c, first+again)
				}
				l.dropRule(id)
			}
		})
	}
}

// T-MATCH-1 for what needs more than one packet built by hand: a reply's direction, a route's realm,
// how the link layer addressed a packet, and who sent it from this box.
func TestMatchesOnWhatTheBoxKnows(t *testing.T) {
	l := newMatchLab(t)
	// connection-direction=reply, in a pair with no established row, so replies reach its rules.
	x := l.b.Begin()
	// The reply row in WAN to LAN is LAN to WAN's, so that's the pair it's turned off in.
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "implicit-established": false})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
	reply := x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "connection-direction": "reply", "name": "replies"})
	x.commitAcked()
	for _, f := range fams {
		before := nftCounter(t, l.b.NS, "c_"+reply)
		wantAnswer(t, l.lan.ns, "udp", joinPort(l.wan.addr(f), 6000), "wan0", "a reply, by connection-direction=reply, "+f.name)
		mid := nftCounter(t, l.b.NS, "c_"+reply)
		if mid <= before {
			t.Errorf("%s: the reply wasn't counted", f.name)
		}
		wantNoAnswer(t, l.wan.ns, "udp", joinPort(l.lan.addr(f), 6001), "a connection starting from WAN, "+f.name)
		if got := nftCounter(t, l.b.NS, "c_"+reply); got != mid {
			t.Errorf("%s: a new connection's first packet counted as a reply", f.name)
		}
	}
	x = l.b.Begin()
	for _, r := range l.b.Rows("/rest/firewall/rule") {
		x.Del("/firewall/rule", strv(r, "id"))
	}
	for _, r := range l.b.Rows("/rest/firewall/policy") {
		x.Del("/firewall/policy", strv(r, "id"))
	}
	x.commitAcked()
	// connection-bytes, on a mangle row, as a rule's pair accepts what's established ahead of its
	// rules. The first packet of a flow has counted nothing yet, which is measured here too, and the
	// later packets of the same flow have their DSCP changed once it's carried more than 2500 bytes.
	x = l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
	heavy := x.Add("/firewall/mangle", obj{"chain": "forward", "action": "change-dscp", "new-dscp": "ef", "connection-bytes": "2500-1000000000"})
	x.commitAcked()
	for _, f := range fams {
		stop := capText(t, l.wan.ns, "e0", fmt.Sprintf("%s and udp and dst port 7100", f.pick("ip", "ip6")))
		var flow [][]byte
		for i := 0; i < 5; i++ {
			p := newPkt(l.lan.addr(f), l.wan.addr(f))
			p.dport, p.size = 7100, 1000
			flow = append(flow, p.bytes())
		}
		sendRaw(t, l.lan.ns, flow...)
		text := stop()
		var marks []bool
		for _, line := range strings.Split(text, "\n") {
			// One line a packet starts with its header, which says a class only if it has one.
			if strings.Contains(line, f.pick(" IP (", " IP6 (")) {
				marks = append(marks, strings.Contains(line, f.pick("tos 0xb8", "class 0xb8")))
			}
		}
		if len(marks) != 5 || marks[0] || !marks[4] {
			t.Errorf("%s: connection-bytes over 2500, by packet of a 1000-byte flow: %v\n%s", f.name, marks, text)
		}
		if nftCounter(t, l.b.NS, "c_"+heavy) == 0 {
			t.Errorf("%s: the mangle row didn't count", f.name)
		}
	}
	x = l.b.Begin()
	for _, r := range l.b.Rows("/rest/firewall/rule") {
		x.Del("/firewall/rule", strv(r, "id"))
	}
	x.Del("/firewall/mangle", heavy)
	x.commitAcked()
	// realm, from a route of the box's own, written by hand, as routes have no realm setting yet.
	l.b.NS.IP("route", "add", "10.2.0.50/32", "dev", "wan0", "realm", "5")
	l.wan.ns.IP("addr", "add", "10.2.0.50/24", "dev", "e0", "noprefixroute")
	id := l.withRule(t, obj{"realm": 5})
	before := nftCounter(t, l.b.NS, "c_"+id)
	toRealm := newPkt(l.lan.addr4, "10.2.0.50")
	count := pcapCount(t, l.wan.ns, "e0", "udp and dst host 10.2.0.50")
	sendRaw(t, l.lan.ns, toRealm.bytes())
	time.Sleep(200 * time.Millisecond)
	if n := count(); n != 1 || nftCounter(t, l.b.NS, "c_"+id) != before+1 {
		t.Errorf("realm=5: a packet by the route with realm 5: %d arrived", n)
	}
	if n := l.arrives(t, ipv4, newPkt(l.lan.addr4, l.wan.addr4)); n != 0 {
		t.Errorf("realm=5: a packet by a route with none: %d arrived", n)
	}
	// packet-type, to the box: a broadcast and a multicast are counted, and unicast to the box isn't.
	x = l.b.Begin()
	bc := x.Add("/firewall/rule", obj{"from": "LAN", "to": "self", "packet-type": "broadcast", "protocol": []string{"icmp"}, "name": "bcast"})
	mc := x.Add("/firewall/rule", obj{"from": "LAN", "to": "self", "packet-type": "multicast", "protocol": []string{"icmp"}, "icmp-type": []string{"echo-request"}, "name": "mcast"})
	x.commitAcked()
	b0, m0 := nftCounter(t, l.b.NS, "c_"+bc), nftCounter(t, l.b.NS, "c_"+mc)
	l.lan.ns.Try("ping", "-b", "-c", "2", "-W", "1", "10.1.0.255")
	l.lan.ns.Try("ping", "-6", "-c", "2", "-W", "1", "ff02::1%e0")
	b1, m1 := nftCounter(t, l.b.NS, "c_"+bc), nftCounter(t, l.b.NS, "c_"+mc)
	if b1 <= b0 || m1 <= m0 {
		t.Errorf("packet-type: broadcast counted %d, multicast %d", b1-b0, m1-m0)
	}
	l.lan.ns.Ping(l.lan.gw4)
	l.lan.ns.Ping(l.lan.gw6)
	if b2, m2 := nftCounter(t, l.b.NS, "c_"+bc), nftCounter(t, l.b.NS, "c_"+mc); b2 != b1 || m2 != m1 {
		t.Errorf("packet-type: unicast to the box counted as broadcast %d, multicast %d", b2-b1, m2-m1)
	}
	// owner-user, on what this box sends: root's packets are counted, and nobody's aren't.
	x = l.b.Begin()
	own := x.Add("/firewall/rule", obj{"from": "self", "to": "WAN", "owner-user": "0", "protocol": []string{"udp"}, "name": "roots"})
	x.commitAcked()
	for _, f := range fams {
		o0 := nftCounter(t, l.b.NS, "c_"+own)
		l.b.NS.Try("sh", "-c", fmt.Sprintf("echo x | nc -u -w 1 %s 6000", l.wan.addr(f)))
		o1 := nftCounter(t, l.b.NS, "c_"+own)
		if o1 <= o0 {
			t.Errorf("%s: owner-user=0: root's packet wasn't counted", f.name)
		}
		l.b.NS.Try("su", "-s", "/bin/sh", "nobody", "-c", fmt.Sprintf("echo x | nc -u -w 1 %s 6000", l.wan.addr(f)))
		if got := nftCounter(t, l.b.NS, "c_"+own); got != o1 {
			t.Errorf("%s: owner-user=0: nobody's packet was counted", f.name)
		}
	}
	// Where a match can't be, it's refused, rather than compiled to match nothing.
	y := l.b.Begin()
	y.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "owner-user": "0"})
	if r := y.CommitRaw(); r.Status == "applied" || !r.hasProblem("E-FW-15", "error") {
		t.Errorf("owner-user on forwarded traffic: %s", r)
	}
	y.Discard()
	text := chainText(t, l.b.NS, "pair_self.WAN")
	if !strings.Contains(text, "meta skuid 0") {
		t.Errorf("the listing: %s", text)
	}
}

// T-MATCH-1 for what keeps state of its own: dst-limit and connection-limit per key, at the edge of
// the limit, and quota, which stops matching at its size, across both families as it's one budget.
func TestMatchesWithStateOfTheirOwn(t *testing.T) {
	l := newMatchLab(t)
	other := func(f family) string { return f.pick("10.1.0.9", "2001:db8:1001::9") }
	for _, f := range fams {
		l.lan.ns.IP(f.flag, "addr", "add", other(f)+f.pick("/24", "/64"), "dev", "e0", f.pick("noprefixroute", "nodad"))
	}
	flood := func(f family, src string, n int) []rawPkt {
		var out []rawPkt
		for i := 0; i < n; i++ {
			p := newPkt(src, l.wan.addr(f))
			p.sport = uint16(42000 + i)
			out = append(out, p)
		}
		return out
	}
	t.Run("dst-limit", func(t *testing.T) {
		id := l.withRule(t, obj{"dst-limit": "1/minute:4,src-address"})
		for _, f := range fams {
			a := l.arrives(t, f, flood(f, l.lan.addr(f), 10)...)
			b := l.arrives(t, f, flood(f, other(f), 10)...)
			again := l.arrives(t, f, flood(f, l.lan.addr(f), 3)...)
			t.Logf("%s: dst-limit=1/minute:4 by source: %d of 10, %d of 10 from another, then %d", f.name, a, b, again)
			// An IPv6 host is its /64 for a dst-limit on its source, so the second address shares the first's.
			wantB := 4
			if f.name == "ipv6" {
				wantB = 0
			}
			if a != 4 || b != wantB || again != 0 {
				t.Errorf("%s: by source, a burst of 4: %d of 10, %d of 10 from another source, then %d more from the first", f.name, a, b, again)
			}
		}
		if n := nftCounter(t, l.b.NS, "c_"+id); n == 0 {
			t.Error("the row counted nothing")
		}
	})
	t.Run("connection-limit", func(t *testing.T) {
		stop := serveStream(t, l.wan.ns, ":6100")
		defer stop()
		held := func(f family, src string) int {
			return len(ctEntries(l.b.NS, f, "src="+src+" dst="+l.wan.addr(f)+" sport="))
		}
		var stops []func()
		open := func(f family, src string, n int) {
			for i := 0; i < n; i++ {
				stops = append(stops, connectAndWait(t, l.lan.ns, src, joinPort(l.wan.addr(f), 6100)))
				time.Sleep(150 * time.Millisecond)
			}
			time.Sleep(time.Second)
		}
		closeAll := func() {
			for _, s := range stops {
				s()
			}
			stops = nil
		}
		for _, c := range []struct {
			limit  string
			shared bool
		}{{"2", false}, {"2,24,64", true}} {
			x := l.b.Begin()
			cl := x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "connection-limit": c.limit, "protocol": []string{"tcp"}, "action": "drop", "name": "too-many"})
			all := x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "the-rest"})
			x.commitAcked()
			for _, f := range fams {
				l.b.NS.Try("conntrack", "-F")
				func() {
					defer closeAll()
					open(f, l.lan.addr(f), 4)
					open(f, other(f), 4)
					a, b := held(f, l.lan.addr(f)), held(f, other(f))
					t.Logf("%s: connection-limit=%s: %d held from one source, %d from another", f.name, c.limit, a, b)
					// An IPv6 host is its /64 unless the setting says otherwise: the two addresses share.
					shared := c.shared || f.name == "ipv6" && c.limit == "2"
					if !shared && (a != 2 || b != 2) {
						t.Errorf("%s: connection-limit=%s by address: %d and %d connections held, wanted 2 each", f.name, c.limit, a, b)
					}
					if shared && a+b != 2 {
						t.Errorf("%s: connection-limit=%s by prefix: %d and %d held from one prefix, wanted 2 in all", f.name, c.limit, a, b)
					}
				}()
			}
			if nftCounter(t, l.b.NS, "c_"+cl) == 0 {
				t.Error("the limit's row dropped nothing")
			}
			l.dropRule(cl)
			l.dropRule(all)
		}
	})
	t.Run("quota", func(t *testing.T) {
		big := func(f family, n int) []rawPkt {
			out := flood(f, l.lan.addr(f), n)
			for i := range out {
				out[i].size = 1000
			}
			return out
		}
		id := l.withRule(t, obj{"quota": "3000"})
		first := l.arrives(t, ipv4, big(ipv4, 6)...)
		more := l.arrives(t, ipv4, big(ipv4, 2)...)
		other := l.arrives(t, ipv6, big(ipv6, 2)...)
		t.Logf("quota=3000 with 1000-byte packets: %d of 6, then %d, then %d on IPv6", first, more, other)
		if first != 3 || more != 0 || other != 0 {
			t.Errorf("quota=3000: %d of six 1000-byte packets, then %d more, and %d on IPv6, which shares it", first, more, other)
		}
		if used, _ := l.b.NS.Try("nft", "list", "quotas", "table", "inet", "flintwall"); !strings.Contains(used, "3000 bytes used 3000 bytes") {
			t.Errorf("the quota object: %s", used)
		}
		// A new size is a new quota, which starts again.
		x := l.b.Begin()
		x.Set("/firewall/rule", id, obj{"quota": "6000"})
		x.commitAcked()
		if n := l.arrives(t, ipv6, big(ipv6, 2)...); n != 2 {
			t.Errorf("after a new size: %d of 2", n)
		}
	})
}

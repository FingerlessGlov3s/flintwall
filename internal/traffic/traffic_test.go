package traffic

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"math/rand"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// Packets are built by hand, byte by byte, from the RFCs, not by code in this package.

func v4(proto byte, flagsFrag uint16, dscp byte, src, dst [4]byte, payload []byte) []byte {
	h := make([]byte, 20)
	h[0] = 0x45
	h[1] = dscp << 2
	binary.BigEndian.PutUint16(h[2:], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(h[6:], flagsFrag)
	h[8], h[9] = 64, proto
	copy(h[12:], src[:])
	copy(h[16:], dst[:])
	return append(h, payload...)
}

func v6(next byte, tclass byte, src, dst [16]byte, payload []byte) []byte {
	h := make([]byte, 40)
	h[0] = 0x60 | tclass>>4
	h[1] = tclass << 4
	binary.BigEndian.PutUint16(h[4:], uint16(len(payload)))
	h[6], h[7] = next, 64
	copy(h[8:], src[:])
	copy(h[24:], dst[:])
	return append(h, payload...)
}

func ports(s, d uint16) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint16(b[0:], s)
	binary.BigEndian.PutUint16(b[2:], d)
	return b
}

var (
	a4  = [4]byte{192, 0, 2, 1}
	b4  = [4]byte{198, 51, 100, 7}
	a6  = [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}
	b6  = [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 2}
	ext = func(next byte, units byte) []byte { // an extension header of (units+1)*8 bytes
		b := make([]byte, (int(units)+1)*8)
		b[0], b[1] = next, units
		return b
	}
)

func TestParseIPv4(t *testing.T) {
	p := Parse(EtherIPv4, v4(ProtoTCP, 0, 46, a4, b4, ports(40000, 443)), -1, 1500, DirTX)
	if p.Family != 4 || p.Src != netip.MustParseAddr("192.0.2.1") || p.Dst != netip.MustParseAddr("198.51.100.7") || p.IPProto != ProtoTCP ||
		p.SPort != 40000 || p.DPort != 443 || !p.HasPorts || p.DSCP != 46 || p.Dir != DirTX || p.Len != 1500 || p.VLAN != -1 {
		t.Errorf("%+v", p)
	}
	p = Parse(EtherIPv4, v4(ProtoICMP, 0, 0, a4, b4, []byte{8, 0, 0, 0}), -1, 84, DirRX)
	if !p.HasICMP || p.ICMPType != 8 || p.HasPorts {
		t.Errorf("icmp: %+v", p)
	}
	// A fragment past the first has no ports, even if its bytes look like some.
	p = Parse(EtherIPv4, v4(ProtoUDP, 185, 0, a4, b4, ports(1, 2)), -1, 100, DirRX)
	if !p.Fragment || p.HasPorts || p.IPProto != ProtoUDP {
		t.Errorf("fragment: %+v", p)
	}
	// The first fragment (offset 0, more fragments) does have them.
	p = Parse(EtherIPv4, v4(ProtoUDP, 0x2000, 0, a4, b4, ports(1, 2)), -1, 100, DirRX)
	if p.Fragment || !p.HasPorts || p.DPort != 2 {
		t.Errorf("first fragment: %+v", p)
	}
	// IP options move the ports.
	h := v4(ProtoUDP, 0, 0, a4, b4, append([]byte{1, 1, 1, 1}, ports(7, 8)...))
	h[0] = 0x46
	if p = Parse(EtherIPv4, h, -1, 100, DirRX); p.SPort != 7 || p.DPort != 8 {
		t.Errorf("options: %+v", p)
	}
	// A header length under 20, or a wrong version, is malformed and left unread.
	for _, bad := range []byte{0x44, 0x65, 0x00} {
		h := v4(ProtoTCP, 0, 0, a4, b4, ports(1, 2))
		h[0] = bad
		if p := Parse(EtherIPv4, h, -1, 60, DirRX); !p.Truncated || p.Family != 0 && bad != 0x44 {
			t.Errorf("0x%x: %+v", bad, p)
		}
	}
}

func TestParseIPv6WithExtensionHeaders(t *testing.T) {
	tcp := ports(51000, 22)
	// Hop-by-hop, then destination options, then TCP.
	chain := append(ext(60, 0), append(ext(ProtoTCP, 1), tcp...)...)
	p := Parse(EtherIPv6, v6(0, 0xb8, a6, b6, chain), -1, 200, DirRX)
	if p.Family != 6 || p.IPProto != ProtoTCP || p.SPort != 51000 || p.DPort != 22 || p.DSCP != 46 || p.Src != netip.MustParseAddr("2001:db8::1") || p.Truncated {
		t.Errorf("chain: %+v", p)
	}
	// The first fragment keeps its ports, a later one has none.
	frag := func(off uint16) []byte {
		f := make([]byte, 8)
		f[0] = ProtoUDP
		binary.BigEndian.PutUint16(f[2:], off<<3|1)
		return append(f, ports(5, 6)...)
	}
	if p = Parse(EtherIPv6, v6(protoFragment, 0, a6, b6, frag(0)), -1, 100, DirRX); !p.HasPorts || p.DPort != 6 || p.Fragment {
		t.Errorf("first fragment: %+v", p)
	}
	if p = Parse(EtherIPv6, v6(protoFragment, 0, a6, b6, frag(10)), -1, 100, DirRX); p.HasPorts || !p.Fragment || p.IPProto != ProtoUDP {
		t.Errorf("later fragment: %+v", p)
	}
	// ESP ends the chain, with no ports; AH is skipped by its own length.
	if p = Parse(EtherIPv6, v6(protoESP, 0, a6, b6, make([]byte, 40)), -1, 100, DirRX); p.IPProto != protoESP || p.HasPorts {
		t.Errorf("esp: %+v", p)
	}
	ah := make([]byte, 12) // (1+2)*4
	ah[0], ah[1] = ProtoUDP, 1
	if p = Parse(EtherIPv6, v6(protoAH, 0, a6, b6, append(ah, ports(9, 10)...)), -1, 100, DirRX); p.DPort != 10 || p.IPProto != ProtoUDP {
		t.Errorf("ah: %+v", p)
	}
	// ICMPv6.
	if p = Parse(EtherIPv6, v6(ProtoICMPv6, 0, a6, b6, []byte{135, 0, 0, 0}), -1, 100, DirRX); !p.HasICMP || p.ICMPType != 135 {
		t.Errorf("icmp6: %+v", p)
	}
	// A chain of hop-by-hop headers longer than the bound is cut and said so, not followed forever.
	var long []byte
	for i := 0; i < 30; i++ {
		long = append(long, ext(0, 0)...)
	}
	if p = Parse(EtherIPv6, v6(0, 0, a6, b6, long), -1, 400, DirRX); !p.Truncated {
		t.Errorf("an endless chain was followed: %+v", p)
	}
	// Twenty headers and then a TCP header: the chain is cut at its bound, so the ports are not read.
	var twenty []byte
	for i := 0; i < 19; i++ {
		twenty = append(twenty, ext(0, 0)...)
	}
	twenty = append(twenty, ext(ProtoTCP, 0)...)
	twenty = append(twenty, ports(1, 2)...)
	if p = Parse(EtherIPv6, v6(0, 0, a6, b6, twenty), -1, 400, DirRX); !p.Truncated || p.HasPorts {
		t.Errorf("a chain past the bound was followed to its ports: %+v", p)
	}
	// Four headers is within it, with the ports read (the control).
	var four []byte
	for i := 0; i < 3; i++ {
		four = append(four, ext(0, 0)...)
	}
	four = append(four, ext(ProtoTCP, 0)...)
	if p = Parse(EtherIPv6, v6(0, 0, a6, b6, append(four, ports(1, 2)...)), -1, 400, DirRX); p.Truncated || !p.HasPorts || p.DPort != 2 {
		t.Errorf("a short chain: %+v", p)
	}
}

func TestParseVLAN(t *testing.T) {
	inner := v4(ProtoUDP, 0, 0, a4, b4, ports(1, 2))
	tag := []byte{0x00, 0x2a, 0x08, 0x00} // VLAN 42, then IPv4
	p := Parse(EtherVLAN, append(tag, inner...), -1, 100, DirRX)
	if p.VLAN != 42 || p.Family != 4 || p.DPort != 2 {
		t.Errorf("inner tag: %+v", p)
	}
	// The kernel's own tag wins over an inner one.
	if p = Parse(EtherVLAN, append(tag, inner...), 7, 100, DirRX); p.VLAN != 7 {
		t.Errorf("both tags: %+v", p)
	}
	if p = Parse(EtherVLAN, []byte{0, 1}, -1, 10, DirRX); !p.Truncated {
		t.Errorf("short tag: %+v", p)
	}
	// Something that isn't IP keeps its ethertype and is not an error.
	if p = Parse(EtherARP, make([]byte, 28), -1, 42, DirRX); p.Family != 0 || p.EtherType != EtherARP || p.Truncated {
		t.Errorf("arp: %+v", p)
	}
}

// Hostile input: every prefix of good packets, and random bytes, with any ethertype. The parser never
// panics or reads past what it was given.
func TestParseNeverPanics(t *testing.T) {
	seeds := [][]byte{
		v4(ProtoTCP, 0, 0, a4, b4, ports(1, 2)), v6(0, 0, a6, b6, append(ext(60, 3), append(ext(ProtoUDP, 0), ports(1, 2)...)...)),
		v6(protoFragment, 0, a6, b6, ext(ProtoTCP, 0)), append([]byte{0, 5, 0x86, 0xdd}, v6(ProtoTCP, 0, a6, b6, ports(1, 2))...),
	}
	for _, s := range seeds {
		for n := 0; n <= len(s); n++ {
			for _, e := range []uint16{EtherIPv4, EtherIPv6, EtherVLAN, EtherQinQ, 0} {
				Parse(e, s[:n], -1, 1, DirRX)
			}
		}
	}
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 300000; i++ {
		b := make([]byte, r.Intn(100))
		r.Read(b)
		if len(b) > 0 && i%2 == 0 {
			b[0] = byte(0x40*(1+r.Intn(2)) | r.Intn(16)) // look like IP more often
			if b[0]>>4 == 0x8 {
				b[0] = 0x60
			}
		}
		e := []uint16{EtherIPv4, EtherIPv6, EtherVLAN, EtherQinQ, uint16(r.Intn(65536))}[r.Intn(5)]
		Parse(e, b, r.Intn(5)-1, r.Intn(100000), DirRX)
	}
}

func TestFilterBothFamilies(t *testing.T) {
	pk4 := Parse(EtherIPv4, v4(ProtoTCP, 0, 10, a4, b4, ports(40000, 443)), -1, 100, DirTX)
	pk6 := Parse(EtherIPv6, v6(ProtoUDP, 0xb8, a6, b6, ports(5000, 53)), 20, 100, DirRX)
	arp := Parse(EtherARP, make([]byte, 28), -1, 42, DirRX)
	for _, c := range []struct {
		name string
		sp   Spec
		want [3]bool // pk4, pk6, arp
	}{
		{"nothing", Spec{}, [3]bool{true, true, true}},
		{"family ipv4", Spec{Family: "ipv4"}, [3]bool{true, false, false}},
		{"family ipv6", Spec{Family: "ipv6"}, [3]bool{false, true, false}},
		{"src prefix v4", Spec{Src: "192.0.2.0/24"}, [3]bool{true, false, false}},
		{"src prefix v6", Spec{Src: "2001:db8::/32"}, [3]bool{false, true, false}},
		{"not src v4", Spec{Src: "!192.0.2.0/24"}, [3]bool{false, true, true}},
		{"dst host v6", Spec{Dst: "2001:db8::2"}, [3]bool{false, true, false}},
		{"either end v4", Spec{Either: "198.51.100.0/24"}, [3]bool{true, false, false}},
		{"not at either end", Spec{Either: "!198.51.100.0/24"}, [3]bool{false, true, true}},
		{"direction tx", Spec{Direction: "tx"}, [3]bool{true, false, false}},
		{"direction rx", Spec{Direction: "rx"}, [3]bool{false, true, true}},
		{"tcp", Spec{IPProtocol: "tcp"}, [3]bool{true, false, false}},
		{"udp", Spec{IPProtocol: "17"}, [3]bool{false, true, false}},
		{"port 443 either end", Spec{Port: 443}, [3]bool{true, false, false}},
		{"port 5000", Spec{Port: 5000}, [3]bool{false, true, false}},
		{"vlan 20", Spec{VLANID: 20, HasVLAN: true}, [3]bool{false, true, false}},
		{"dscp 10", Spec{DSCP: 10, HasDSCP: true}, [3]bool{true, false, false}},
		{"dscp 46 is the IPv6 packet's", Spec{DSCP: 46, HasDSCP: true}, [3]bool{false, true, false}},
		{"dscp 12 is no one's", Spec{DSCP: 12, HasDSCP: true}, [3]bool{false, false, false}},
		{"mac-protocol arp", Spec{MACProtocol: "arp"}, [3]bool{false, false, true}},
		{"mac-protocol ip6", Spec{MACProtocol: "ip6"}, [3]bool{false, true, false}},
	} {
		f, err := NewFilter(c.sp)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		got := [3]bool{f.Match(pk4), f.Match(pk6), f.Match(arp)}
		if got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	// E-TRAFFIC-2 and the other refusals, each beside a control above.
	for name, sp := range map[string]Spec{
		"src v4 with dst v6":      {Src: "192.0.2.1", Dst: "2001:db8::1"},
		"src v6 with family ipv4": {Src: "2001:db8::1", Family: "ipv4"},
		"either v4 with src v6":   {Either: "192.0.2.1", Src: "2001:db8::1"},
		"a bad family":            {Family: "ipx"},
		"a bad direction":         {Direction: "sideways"},
		"a bad prefix":            {Src: "192.0.2.0/33"},
		"a bad protocol":          {IPProtocol: "nope"},
		"port out of range":       {Port: 70000},
		"a bad group-by":          {GroupBy: []string{"colour"}},
	} {
		if _, err := NewFilter(sp); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := NewFilter(Spec{Src: "192.0.2.1", Dst: "198.51.100.1"}); err != nil {
		t.Errorf("same family: %v", err)
	}
	// A negated filter doesn't pin a family, so it can sit beside the other family's.
	if _, err := NewFilter(Spec{Src: "!192.0.2.1", Dst: "2001:db8::1"}); err != nil {
		t.Errorf("negated: %v", err)
	}
	_, err := NewFilter(Spec{Src: "192.0.2.1", Dst: "2001:db8::1"})
	if err == nil || !strings.Contains(err.Error(), "E-TRAFFIC-2") {
		t.Errorf("the code: %v", err)
	}
}

func TestAggregateRatesAndFolding(t *testing.T) {
	f, _ := NewFilter(Spec{MaxFlows: 2})
	a := NewAggregator(f)
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	add := func(src [4]byte, port uint16, n int, dir string, count int) {
		for i := 0; i < count; i++ {
			a.Add(Parse(EtherIPv4, v4(ProtoTCP, 0, 0, src, b4, ports(port, 80)), -1, n, dir), now)
		}
	}
	add([4]byte{192, 0, 2, 1}, 1000, 1000, DirRX, 10) // 10000 bytes rx
	add([4]byte{192, 0, 2, 1}, 1000, 500, DirTX, 4)   // 2000 bytes tx
	add([4]byte{192, 0, 2, 2}, 2000, 1000, DirRX, 5)  // 5000
	add([4]byte{192, 0, 2, 3}, 3000, 100, DirRX, 3)   // 300, folded
	add([4]byte{192, 0, 2, 4}, 4000, 100, DirRX, 2)   // 200, folded
	add([4]byte{192, 0, 2, 5}, 5000, 400, DirTX, 5)   // 2000 sent, folded
	tab := a.Snapshot(now.Add(2*time.Second), 2, 7)
	if len(tab.Flows) != 2 || tab.Flows[0].SrcAddress != "192.0.2.1" || tab.Flows[0].SrcPort != 1000 || tab.Flows[1].SrcAddress != "192.0.2.2" {
		t.Fatalf("flows: %+v", tab.Flows)
	}
	// Bits per second over 2 s: 10000 bytes rx is 40000, 2000 bytes tx is 8000. Written by hand.
	if f0 := tab.Flows[0]; f0.RX != 40000 || f0.TX != 8000 || f0.RXPackets != 5 || f0.TXPackets != 2 {
		t.Errorf("rates: %+v", f0)
	}
	// 500 bytes folded, in 2 flows: 500*8/2 = 2000 b/s, 5 packets over 2 s is 2.
	if tab.FlowsFolded != 3 || tab.Other.RX != 2000 || tab.Other.RXPackets != 2 || tab.Other.TX != 8000 || tab.Other.TXPackets != 2 {
		t.Errorf("other: folded %d %+v", tab.FlowsFolded, tab.Other)
	}
	// The total is every packet the filter let in: 17500 bytes rx and 2000 tx.
	if tab.Total.RX != (10000+5000+300+200)*8/2 || tab.Total.TX != 16000 || tab.FlowsHeld != 5 || tab.DroppedByKernel != 7 {
		t.Errorf("total: %+v held %d dropped %d", tab.Total, tab.FlowsHeld, tab.DroppedByKernel)
	}
	if tab.Flows[0].FirstSeen == "" {
		t.Error("no first-seen")
	}
	// The next interval starts empty, and the control for the fold is an interval within max-flows.
	if next := a.Snapshot(now.Add(4*time.Second), 2, 0); len(next.Flows) != 0 || next.Total.RX != 0 || next.FlowsFolded != 0 {
		t.Errorf("not reset: %+v", next)
	}
	add([4]byte{192, 0, 2, 9}, 9, 100, DirRX, 1)
	if next := a.Snapshot(now.Add(6*time.Second), 2, 0); len(next.Flows) != 1 || next.FlowsFolded != 0 {
		t.Errorf("under the limit: %+v", next)
	}
}

func TestGroupByAndFamilies(t *testing.T) {
	f, _ := NewFilter(Spec{GroupBy: []string{"src-address"}})
	a := NewAggregator(f)
	now := time.Now()
	for _, dst := range []uint16{80, 81, 82} {
		a.Add(Parse(EtherIPv4, v4(ProtoTCP, 0, 0, a4, b4, ports(1, dst)), -1, 100, DirRX), now)
	}
	a.Add(Parse(EtherIPv6, v6(ProtoTCP, 0, a6, b6, ports(1, 80)), -1, 100, DirRX), now)
	tab := a.Snapshot(now, 1, 0)
	if len(tab.Flows) != 2 {
		t.Fatalf("grouped by source only: %+v", tab.Flows)
	}
	var seen [2]string
	for i, fl := range tab.Flows {
		seen[i] = fl.Family + " " + fl.SrcAddress
		if fl.DstAddress != "" || fl.DstPort != 0 || fl.IPProtocol != "" {
			t.Errorf("a field that wasn't grouped by: %+v", fl)
		}
	}
	if !((seen[0] == "ipv4 192.0.2.1" && seen[1] == "ipv6 2001:db8::1") || (seen[1] == "ipv4 192.0.2.1" && seen[0] == "ipv6 2001:db8::1")) {
		t.Errorf("%v", seen)
	}
	// Flows held are bounded: a flood of distinct sources can't grow the table, and the rest is counted.
	f2, _ := NewFilter(Spec{MaxFlows: 1})
	a2 := NewAggregator(f2)
	for i := 0; i < 5000; i++ {
		src := [4]byte{10, byte(i >> 8), byte(i), 1}
		a2.Add(Parse(EtherIPv4, v4(ProtoTCP, 0, 0, src, b4, ports(uint16(i), 80)), -1, 100, DirRX), now)
	}
	if len(a2.cells) > 10 {
		t.Errorf("the table holds %d flows with a hold of 10", len(a2.cells))
	}
	tab = a2.Snapshot(now, 1, 0)
	if len(a2.seen) > 20 || tab.FlowsHeld != 5000 || tab.FlowsFolded != 4999 {
		t.Errorf("held %d folded %d seen %d", tab.FlowsHeld, tab.FlowsFolded, len(a2.seen))
	}
}

// fake is a source that hands over scripted packets, once.
type fake struct {
	packets []Raw
	done    bool
	dropped int64
}

func (f *fake) Poll(deliver func(Raw)) error {
	if !f.done {
		f.done = true
		for _, p := range f.packets {
			deliver(p)
		}
		f.dropped = 3
		return nil
	}
	time.Sleep(20 * time.Millisecond)
	return nil
}
func (f *fake) Dropped() int64 { d := f.dropped; f.dropped = 0; return d }
func (f *fake) Close() error   { return nil }

func TestRunWritesTablesAndEndsAtItsDuration(t *testing.T) {
	src := &fake{}
	for i := 0; i < 4; i++ {
		src.packets = append(src.packets, Raw{Ether: EtherIPv6, Data: v6(ProtoTCP, 0, a6, b6, ports(1, 443)), VLAN: -1, WireLen: 1000, Dir: DirRX})
	}
	// A packet built to be hostile, in the same run: the run goes on.
	src.packets = append(src.packets, Raw{Ether: EtherIPv6, Data: []byte{0x60, 0, 0, 0, 0, 0, 0, 0, 1}, VLAN: -1, WireLen: 9, Dir: DirRX})
	var out bytes.Buffer
	err := Run(context.Background(), Spec{Interface: "x", Interval: 1, Duration: 1, Family: "ipv6"}, src, &out)
	if err != nil {
		t.Fatal(err)
	}
	var tab Table
	dec := json.NewDecoder(&out)
	if err := dec.Decode(&tab); err != nil {
		t.Fatal(err)
	}
	if len(tab.Flows) != 1 || tab.Flows[0].RXPackets == 0 || tab.Flows[0].DstPort != 443 || tab.DroppedByKernel != 3 || tab.Malformed != 1 {
		t.Errorf("%+v", tab)
	}
	// The same run for the other family shows nothing: the filter's control.
	src2 := &fake{packets: src.packets}
	out.Reset()
	if err := Run(context.Background(), Spec{Interface: "x", Interval: 1, Duration: 1, Family: "ipv4"}, src2, &out); err != nil {
		t.Fatal(err)
	}
	tab = Table{}
	json.NewDecoder(&out).Decode(&tab)
	if len(tab.Flows) != 0 || tab.Total.RX != 0 {
		t.Errorf("ipv4 filter over ipv6 packets: %+v", tab)
	}
	// Bad intervals and durations are refused.
	for _, sp := range []Spec{{Interval: 0, Duration: 1}, {Interval: 11, Duration: 1}, {Interval: 1, Duration: 0}, {Interval: 1, Duration: 3601}} {
		if err := Run(context.Background(), sp, &fake{}, &out); err == nil {
			t.Errorf("%+v was accepted", sp)
		}
	}
}

func TestRunStopsOnCancelWithItsLastTable(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	src := &fake{packets: []Raw{{Ether: EtherIPv4, Data: v4(ProtoUDP, 0, 0, a4, b4, ports(1, 2)), VLAN: -1, WireLen: 100, Dir: DirRX}}}
	var out bytes.Buffer
	go func() { time.Sleep(400 * time.Millisecond); cancel() }()
	if err := Run(ctx, Spec{Interval: 10, Duration: 60}, src, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"src-address":"192.0.2.1"`) {
		t.Errorf("the interval going when it stopped was lost: %s", out.String())
	}
}

// A source that fails ends the run with its error.
type failing struct{ fake }

func (f *failing) Poll(func(Raw)) error { return context.DeadlineExceeded }

func TestRunReturnsASourceError(t *testing.T) {
	if err := Run(context.Background(), Spec{Interval: 1, Duration: 5}, &failing{}, &bytes.Buffer{}); err == nil {
		t.Error("a failing source ended the run quietly")
	}
}

// slow is a source whose every poll takes a second, so an interval ends the instant the duration does.
type slow struct{ fake }

func (s *slow) Poll(deliver func(Raw)) error {
	time.Sleep(time.Second)
	for _, p := range s.packets {
		deliver(p)
	}
	return nil
}

// A table for a sliver of an interval, sent when the duration ends just after an interval did, would
// read as a rate over almost no time, and it is the one a caller keeps. The last table is a full one.
func TestRunSendsNoSliverTableAtItsDuration(t *testing.T) {
	src := &slow{}
	src.packets = []Raw{{Ether: EtherIPv6, Data: v6(ProtoTCP, 0, a6, b6, ports(1, 443)), VLAN: -1, WireLen: 1000, Dir: DirRX}}
	var out bytes.Buffer
	if err := Run(context.Background(), Spec{Interface: "x", Interval: 1, Duration: 2}, src, &out); err != nil {
		t.Fatal(err)
	}
	var tabs []Table
	for dec := json.NewDecoder(&out); dec.More(); {
		var tab Table
		if err := dec.Decode(&tab); err != nil {
			t.Fatal(err)
		}
		tabs = append(tabs, tab)
	}
	if len(tabs) != 2 || tabs[1].Seconds < 0.5 {
		t.Errorf("want two full tables, got %d: %+v", len(tabs), tabs)
	}
	// The control: a duration that ends mid-interval still sends its partial table.
	out.Reset()
	if err := Run(context.Background(), Spec{Interface: "x", Interval: 10, Duration: 1}, src, &out); err != nil {
		t.Fatal(err)
	}
	if out.Len() == 0 {
		t.Error("a run shorter than one interval sent nothing")
	}
}

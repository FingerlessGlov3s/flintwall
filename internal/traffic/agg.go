package traffic

import (
	"net/netip"
	"sort"
	"time"
)

// Flow is one row of a table: what the group-by keys name, and the rates over the interval.
type Flow struct {
	Family      string `json:"family,omitempty"`
	SrcAddress  string `json:"src-address,omitempty"`
	DstAddress  string `json:"dst-address,omitempty"`
	SrcPort     int    `json:"src-port,omitempty"`
	DstPort     int    `json:"dst-port,omitempty"`
	IPProtocol  string `json:"ip-protocol,omitempty"`
	MACProtocol string `json:"mac-protocol,omitempty"`
	VLANID      int    `json:"vlan-id,omitempty"`
	HasVLAN     bool   `json:"has-vlan,omitempty"`
	DSCP        int    `json:"dscp,omitempty"`
	HasDSCP     bool   `json:"has-dscp,omitempty"`
	FirstSeen   string `json:"first-seen,omitempty"`
	TX          int64  `json:"tx"`
	RX          int64  `json:"rx"`
	TXPackets   int64  `json:"tx-packets"`
	RXPackets   int64  `json:"rx-packets"`
}

// Totals are the sums of a set of flows, in bits and packets per second.
type Totals struct {
	TX        int64 `json:"tx"`
	RX        int64 `json:"rx"`
	TXPackets int64 `json:"tx-packets"`
	RXPackets int64 `json:"rx-packets"`
}

// Table is one interval's view. Nothing in it is payload: addresses, ports and counts.
type Table struct {
	Time            string  `json:"time"`
	Seconds         float64 `json:"seconds"`
	Flows           []Flow  `json:"flows"`
	Total           Totals  `json:"total"`
	Other           Totals  `json:"other"`
	FlowsFolded     int     `json:"flows-folded"`
	FlowsHeld       int     `json:"flows-held"`
	DroppedByKernel int64   `json:"dropped-by-kernel"`
	Malformed       int64   `json:"malformed"`
	Fragments       int64   `json:"fragments"`
	Panics          int64   `json:"parse-panics,omitempty"`
}

type key struct {
	fam      int
	src, dst netip.Addr
	sp, dp   uint16
	proto    uint8
	hasProto bool
	ether    uint16
	vlan     int
	dscp     uint8
}

type cell struct {
	k        key
	txB, rxB int64
	txP, rxP int64
}

// Aggregator groups packets into flows over an interval.
type Aggregator struct {
	f        *Filter
	by       map[string]bool
	max      int
	hold     int
	cells    map[key]*cell
	seen     map[key]time.Time
	overflow cell
	folded   int
	total    cell
	malf     int64
	frag     int64
	panics   int64
}

// NewAggregator groups by the Spec's group-by, which is src-address, dst-address, port and ip-protocol
// when it gives none.
func NewAggregator(f *Filter) *Aggregator {
	by := map[string]bool{}
	g := f.spec.GroupBy
	if len(g) == 0 {
		g = []string{"src-address", "dst-address", "port", "ip-protocol"}
	}
	for _, k := range g {
		by[k] = true
	}
	max := f.spec.MaxFlows
	if max <= 0 {
		max = DefaultMaxFlows
	}
	return &Aggregator{f: f, by: by, max: max, hold: max * 10, cells: map[key]*cell{}, seen: map[key]time.Time{}}
}

func (a *Aggregator) keyOf(p Packet) key {
	var k key
	if a.by["src-address"] {
		k.src = p.Src
		k.fam = p.Family
	}
	if a.by["dst-address"] {
		k.dst = p.Dst
		k.fam = p.Family
	}
	if a.by["port"] && p.HasPorts {
		k.sp, k.dp = p.SPort, p.DPort
	}
	if a.by["ip-protocol"] {
		k.proto, k.hasProto = p.IPProto, p.HasProto
	}
	if a.by["mac-protocol"] {
		k.ether = p.EtherType
	}
	k.vlan = -1
	if a.by["vlan-id"] {
		k.vlan = p.VLAN
	}
	if a.by["dscp"] {
		k.dscp = p.DSCP
	}
	return k
}

// Add counts a packet, if the filter lets it in.
func (a *Aggregator) Add(p Packet, now time.Time) {
	if p.Truncated {
		a.malf++
	}
	if p.Fragment {
		a.frag++
	}
	if !a.f.Match(p) {
		return
	}
	n := int64(p.Len)
	add := func(c *cell) {
		if p.Dir == DirTX {
			c.txB += n
			c.txP++
		} else {
			c.rxB += n
			c.rxP++
		}
	}
	add(&a.total)
	k := a.keyOf(p)
	c := a.cells[k]
	if c == nil {
		// Traffic made of endless distinct flows can't grow this without bound: past the hold, a new flow
		// is counted in the remainder, and said so.
		if len(a.cells) >= a.hold {
			add(&a.overflow)
			a.folded++
			return
		}
		c = &cell{k: k}
		a.cells[k] = c
		if _, ok := a.seen[k]; !ok {
			if len(a.seen) >= a.hold*2 {
				a.seen = map[key]time.Time{}
			}
			a.seen[k] = now
		}
	}
	add(c)
}

// Panicked counts a packet whose parse failed badly.
func (a *Aggregator) Panicked() { a.panics++ }

// Snapshot makes the table for an interval of seconds, and starts the next. The top flows by bytes
// show, up to max-flows, and the rest are in other.
func (a *Aggregator) Snapshot(now time.Time, secs float64, dropped int64) Table {
	if secs <= 0 {
		secs = 1
	}
	rate := func(n int64) int64 { return int64(float64(n) / secs) }
	t := Table{Time: now.UTC().Format(time.RFC3339), Seconds: secs, Flows: []Flow{}, DroppedByKernel: dropped, Malformed: a.malf, Fragments: a.frag, Panics: a.panics}
	t.Total = Totals{TX: rate(a.total.txB * 8), RX: rate(a.total.rxB * 8), TXPackets: rate(a.total.txP), RXPackets: rate(a.total.rxP)}
	cs := make([]*cell, 0, len(a.cells))
	for _, c := range a.cells {
		cs = append(cs, c)
	}
	sort.Slice(cs, func(i, j int) bool {
		bi, bj := cs[i].txB+cs[i].rxB, cs[j].txB+cs[j].rxB
		if bi != bj {
			return bi > bj
		}
		return flowLess(cs[i].k, cs[j].k)
	})
	t.FlowsHeld = len(cs) + a.folded
	other := a.overflow
	folded := a.folded
	for i, c := range cs {
		if i >= a.max {
			other.txB += c.txB
			other.rxB += c.rxB
			other.txP += c.txP
			other.rxP += c.rxP
			folded++
			continue
		}
		t.Flows = append(t.Flows, a.flow(c, rate))
	}
	t.Other = Totals{TX: rate(other.txB * 8), RX: rate(other.rxB * 8), TXPackets: rate(other.txP), RXPackets: rate(other.rxP)}
	t.FlowsFolded = folded
	// The next interval starts empty; what was seen stays, for first-seen.
	a.cells = map[key]*cell{}
	a.overflow, a.folded, a.total = cell{}, 0, cell{}
	a.malf, a.frag, a.panics = 0, 0, 0
	return t
}

func flowLess(x, y key) bool {
	if c := x.src.Compare(y.src); c != 0 {
		return c < 0
	}
	if c := x.dst.Compare(y.dst); c != 0 {
		return c < 0
	}
	if x.sp != y.sp {
		return x.sp < y.sp
	}
	if x.dp != y.dp {
		return x.dp < y.dp
	}
	return x.proto < y.proto
}

func (a *Aggregator) flow(c *cell, rate func(int64) int64) Flow {
	k := c.k
	f := Flow{TX: rate(c.txB * 8), RX: rate(c.rxB * 8), TXPackets: rate(c.txP), RXPackets: rate(c.rxP)}
	if k.fam != 0 {
		f.Family = map[int]string{4: "ipv4", 6: "ipv6"}[k.fam]
	}
	if k.src.IsValid() {
		f.SrcAddress = k.src.String()
	}
	if k.dst.IsValid() {
		f.DstAddress = k.dst.String()
	}
	f.SrcPort, f.DstPort = int(k.sp), int(k.dp)
	if k.hasProto {
		f.IPProtocol = ProtoName(k.proto)
	}
	if a.by["mac-protocol"] {
		f.MACProtocol = EtherName(k.ether)
	}
	if a.by["vlan-id"] && k.vlan >= 0 {
		f.VLANID, f.HasVLAN = k.vlan, true
	}
	if a.by["dscp"] {
		f.DSCP, f.HasDSCP = int(k.dscp), true
	}
	if t, ok := a.seen[k]; ok {
		f.FirstSeen = t.UTC().Format(time.RFC3339)
	}
	return f
}

var protoByNum = func() map[uint8]string {
	m := map[uint8]string{}
	for name, v := range protoNames {
		if name != "ipv6-icmp" {
			m[v] = name
		}
	}
	return m
}()

var etherByNum = func() map[uint16]string {
	m := map[uint16]string{}
	for name, v := range etherNames {
		if name != "ipv4" && name != "ipv6" {
			m[v] = name
		}
	}
	return m
}()

// ProtoName is a protocol's name, or its number.
func ProtoName(n uint8) string {
	if s, ok := protoByNum[n]; ok {
		return s
	}
	return itoa(int(n))
}

// EtherName is an ethertype's name, or its number in hex.
func EtherName(e uint16) string {
	if s, ok := etherByNum[e]; ok {
		return s
	}
	return "0x" + hex4(e)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func hex4(v uint16) string {
	const d = "0123456789abcdef"
	return string([]byte{d[v>>12&15], d[v>>8&15], d[v>>4&15], d[v&15]})
}

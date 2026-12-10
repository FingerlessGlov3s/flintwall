// Spike: join firewall log messages with conntrack events on the connection id, to get one
// record per connection holding the rule that allowed it, the NAT rule, what mangle did to it,
// and both address pairs. Not product code. Prints one JSON line per connection when it exits.
//
// A rule's log prefix says what it is. A mangle rule logs twice, with "mangle=NAME before" ahead
// of its change and "mangle=NAME after" behind it, so the packets show the real values.
//
// Usage: connlog -group 5 -for 8s
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	nflog "github.com/florianl/go-nflog/v2"
	"github.com/ti-mo/conntrack"
	"github.com/ti-mo/netfilter"
)

// Record is what the operator would see for a connection.
type Record struct {
	ID       uint32   `json:"id"`
	Logs     []string `json:"logs"`
	Mangle   []string `json:"mangle,omitempty"`
	InIf     string   `json:"in_interface,omitempty"`
	OutIf    string   `json:"out_interface,omitempty"`
	Src      string   `json:"src,omitempty"`
	Dst      string   `json:"dst,omitempty"`
	NatSrc   string   `json:"nat_src,omitempty"`
	NatDst   string   `json:"nat_dst,omitempty"`
	Nat      string   `json:"nat"`
	Proto    uint8    `json:"proto,omitempty"`
	Seen     bool     `json:"conntrack_new"`
	Ended    bool     `json:"ended"`
	OrigB    uint64   `json:"orig_bytes"`
	ReplyB   uint64   `json:"reply_bytes"`
	LogFirst bool     `json:"log_before_new"`
	Count    int      `json:"count,omitempty"`
	SynAckMs *float64 `json:"syn_ack_ms,omitempty"`

	first  time.Time
	before map[string]*packet
	orig   string
	reply  [2]string
}

// Attribute numbers from linux/netfilter/nfnetlink_conntrack.h
const (
	ctaTupleOrig  = 1
	ctaTupleReply = 2
	ctaMark       = 8
	ctaID         = 12
	ctaTupleIP    = 1
	ctaTupleProto = 2
	ctaIPv4Src    = 1
	ctaIPv4Dst    = 2
	ctaIPv6Src    = 3
	ctaIPv6Dst    = 4
	ctaProtoNum   = 1
	ctaProtoSrc   = 2
	ctaProtoDst   = 3
)

func attrs(b []byte, fn func(t uint16, v []byte)) {
	for len(b) >= 4 {
		l := int(binary.NativeEndian.Uint16(b[0:2]))
		t := binary.NativeEndian.Uint16(b[2:4]) & 0x3fff
		if l < 4 || l > len(b) {
			return
		}
		fn(t, b[4:l])
		if (l+3)&^3 >= len(b) {
			return
		}
		b = b[(l+3)&^3:]
	}
}

// tuple is one direction of a connection, read from the attributes on a log message.
type tuple struct {
	src, dst net.IP
	proto    uint8
	sp, dp   uint16
}

func parseTuple(b []byte) (t tuple) {
	attrs(b, func(k uint16, v []byte) {
		switch k {
		case ctaTupleIP:
			attrs(v, func(k uint16, v []byte) {
				switch k {
				case ctaIPv4Src, ctaIPv6Src:
					t.src = append(net.IP(nil), v...)
				case ctaIPv4Dst, ctaIPv6Dst:
					t.dst = append(net.IP(nil), v...)
				}
			})
		case ctaTupleProto:
			attrs(v, func(k uint16, v []byte) {
				switch {
				case k == ctaProtoNum && len(v) >= 1:
					t.proto = v[0]
				case k == ctaProtoSrc && len(v) >= 2:
					t.sp = binary.BigEndian.Uint16(v)
				case k == ctaProtoDst && len(v) >= 2:
					t.dp = binary.BigEndian.Uint16(v)
				}
			})
		}
	})
	return t
}

// ctInfo is what a log message's conntrack attributes hold. A denied connection never gets a
// conntrack event, so this is the only place to find its original addresses.
type ctInfo struct {
	id          uint32
	ok          bool
	mark        uint32
	orig, reply tuple
}

func parseCt(b []byte) (c ctInfo) {
	attrs(b, func(t uint16, v []byte) {
		switch {
		case t == ctaID && len(v) >= 4:
			c.id, c.ok = binary.BigEndian.Uint32(v), true
		case t == ctaMark && len(v) >= 4:
			c.mark = binary.BigEndian.Uint32(v)
		case t == ctaTupleOrig:
			c.orig = parseTuple(v)
		case t == ctaTupleReply:
			c.reply = parseTuple(v)
		}
	})
	return c
}

// packet is what the logged packet itself says, as it stood at that point in the ruleset.
type packet struct {
	proto          uint8
	dscp, ttl      uint8
	syn, ack       bool
	mss            uint16
	mark, connMark uint32
}

// parsePacket reads an IPv4 or IPv6 packet. IPv6 has no fixed place for TCP: extension headers
// can come first, so they're walked rather than assumed absent.
func parsePacket(b []byte) *packet {
	if len(b) < 1 {
		return nil
	}
	p := &packet{}
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return nil
		}
		ihl := int(b[0]&0x0f) * 4
		p.dscp, p.ttl, p.proto = b[1]>>2, b[8], b[9]
		if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 || len(b) < ihl {
			return p // A later fragment has no transport header
		}
		l4 = b[ihl:]
	case 6:
		if len(b) < 40 {
			return nil
		}
		p.dscp = uint8(binary.BigEndian.Uint16(b[0:2])>>6) & 0x3f
		p.ttl = b[7]
		next, rest := b[6], b[40:]
	walk:
		for {
			switch next {
			case 0, 43, 60: // Hop-by-hop, routing, destination options
				if len(rest) < 8 {
					return p
				}
				n := (int(rest[1]) + 1) * 8
				if len(rest) < n {
					return p
				}
				next, rest = rest[0], rest[n:]
			case 44: // Fragment
				if len(rest) < 8 || binary.BigEndian.Uint16(rest[2:4])&0xfff8 != 0 {
					p.proto = next
					return p
				}
				next, rest = rest[0], rest[8:]
			default:
				break walk
			}
		}
		p.proto, l4 = next, rest
	default:
		return nil
	}
	if p.proto == 6 && len(l4) >= 20 {
		flags := l4[13]
		p.syn, p.ack = flags&0x02 != 0, flags&0x10 != 0
		off := int(l4[12]>>4) * 4
		if off >= 20 && len(l4) >= off {
			for o := l4[20:off]; len(o) > 0; {
				if o[0] == 0 {
					break
				}
				if o[0] == 1 {
					o = o[1:]
					continue
				}
				if len(o) < 2 || int(o[1]) < 2 || int(o[1]) > len(o) {
					break
				}
				if o[0] == 2 && o[1] == 4 {
					p.mss = binary.BigEndian.Uint16(o[2:4])
				}
				o = o[o[1]:]
			}
		}
	}
	return p
}

// diff describes what a mangle rule really changed, from the packet before and after it. An
// MSS clamp only ever lowers, so a low MSS passes through a clamp rule unchanged.
func diff(name string, a, b *packet) string {
	var out []string
	if b.syn && b.ack {
		name += " reply"
	}
	if a.mss != b.mss {
		out = append(out, fmt.Sprintf("mss %d>%d", a.mss, b.mss))
	}
	if a.dscp != b.dscp {
		out = append(out, fmt.Sprintf("dscp %d>%d", a.dscp, b.dscp))
	}
	if a.ttl != b.ttl {
		out = append(out, fmt.Sprintf("ttl %d>%d", a.ttl, b.ttl))
	}
	if a.mark != b.mark {
		out = append(out, fmt.Sprintf("mark %#x>%#x", a.mark, b.mark))
	}
	if a.connMark != b.connMark {
		out = append(out, fmt.Sprintf("ct-mark %#x>%#x", a.connMark, b.connMark))
	}
	if len(out) == 0 {
		if b.syn && b.mss != 0 {
			return fmt.Sprintf("%s mss %d unchanged", name, b.mss)
		}
		return name + " unchanged"
	}
	return name + " " + strings.Join(out, " ")
}

// ifName resolves an index when the message arrives, because a PPP interface's index changes on
// every reconnect, so it can't be resolved later.
func ifName(i uint32) string {
	if ifi, err := net.InterfaceByIndex(int(i)); err == nil {
		return ifi.Name
	}
	return fmt.Sprintf("if%d", i)
}

// hostPort formats an address. Only some protocols have ports: ICMP doesn't, and printing :0
// would be a lie. JoinHostPort puts brackets around IPv6, as a:b:c:443 would be ambiguous.
func hostPort(ip net.IP, port uint16, proto uint8) string {
	switch proto {
	case 6, 17, 33, 132, 136:
		return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
	}
	return ip.String()
}

func (r *Record) setTuples(src, dst, natSrc, natDst string) {
	r.Src, r.Dst, r.NatSrc, r.NatDst = src, dst, "", ""
	s, d := natSrc != src, natDst != dst
	if s {
		r.NatSrc = natSrc
	}
	if d {
		r.NatDst = natDst
	}
	switch {
	case s && d:
		r.Nat = "both"
	case s:
		r.Nat = "source"
	case d:
		r.Nat = "destination"
	default:
		r.Nat = "none"
	}
}

func main() {
	group := flag.Uint("group", 5, "nflog group")
	dur := flag.Duration("for", 8*time.Second, "how long to run")
	flag.Parse()

	var mu sync.Mutex
	recs := map[uint32]*Record{}
	var noCt []string
	get := func(id uint32) *Record {
		r, ok := recs[id]
		if !ok {
			r = &Record{ID: id, Nat: "none", before: map[string]*packet{}}
			recs[id] = r
		}
		return r
	}

	ctx, cancel := context.WithTimeout(context.Background(), *dur)
	defer cancel()

	nf, err := nflog.Open(&nflog.Config{Group: uint16(*group), Copymode: nflog.CopyPacket, Flags: nflog.FlagConntrack,
		// The kernel holds log messages for up to a second by default, to batch them. Sending each
		// at once shows the real timing here. A product would weigh this against load.
		QThresh: 1})
	if err != nil {
		fmt.Fprintln(os.Stderr, "nflog open:", err)
		os.Exit(1)
	}
	defer nf.Close()
	if err := nf.RegisterWithErrorFunc(ctx, func(a nflog.Attribute) int {
		prefix := ""
		if a.Prefix != nil {
			prefix = strings.TrimRight(*a.Prefix, "\x00 ")
		}
		var pkt *packet
		if a.Payload != nil {
			pkt = parsePacket(*a.Payload)
		}
		mu.Lock()
		defer mu.Unlock()
		if a.Ct == nil {
			noCt = append(noCt, prefix)
			return 0
		}
		ct := parseCt(*a.Ct)
		if !ct.ok {
			noCt = append(noCt, prefix)
			return 0
		}
		r := get(ct.id)
		// Timed from the first log message, as the conntrack event arrives separately, in either order
		if r.first.IsZero() {
			r.first = time.Now()
		}
		if !r.Seen {
			r.LogFirst = true
			// A denied connection never gets a conntrack event, so its addresses come from here.
			// The tuple holds the address the client really used, even after a port forward.
			if ct.orig.src != nil && ct.reply.src != nil {
				p := ct.orig.proto
				r.Proto = p
				r.setTuples(hostPort(ct.orig.src, ct.orig.sp, p), hostPort(ct.orig.dst, ct.orig.dp, p),
					hostPort(ct.reply.dst, ct.reply.dp, p), hostPort(ct.reply.src, ct.reply.sp, p))
			}
		}
		if pkt != nil {
			if a.Mark != nil {
				pkt.mark = *a.Mark
			}
			pkt.connMark = ct.mark
			if pkt.syn && pkt.ack && r.SynAckMs == nil {
				ms := float64(time.Since(r.first).Microseconds()) / 1000
				r.SynAckMs = &ms
			}
		}
		// Mangle rules log before and after their change, so what really changed can be read
		if name, ok := strings.CutPrefix(prefix, "mangle="); ok && pkt != nil {
			switch {
			case strings.HasSuffix(name, " before"):
				r.before[strings.TrimSuffix(name, " before")] = pkt
			case strings.HasSuffix(name, " after"):
				n := strings.TrimSuffix(name, " after")
				if b := r.before[n]; b != nil {
					r.Mangle = append(r.Mangle, diff(n, b, pkt))
					delete(r.before, n)
				}
			}
			return 0
		}
		r.Logs = append(r.Logs, prefix)
		// A rule in forward sees both interfaces. NAT rules see only one.
		if a.InDev != nil && a.OutDev != nil {
			r.InIf, r.OutIf = ifName(*a.InDev), ifName(*a.OutDev)
		}
		return 0
	}, func(e error) int { return 0 }); err != nil {
		fmt.Fprintln(os.Stderr, "nflog register:", err)
		os.Exit(1)
	}

	c, err := conntrack.Dial(nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "conntrack dial:", err)
		os.Exit(1)
	}
	defer c.Close()
	ev := make(chan conntrack.Event, 4096)
	if _, err := c.Listen(ev, 2, netfilter.GroupsCT); err != nil {
		fmt.Fprintln(os.Stderr, "conntrack listen:", err)
		os.Exit(1)
	}

	fmt.Fprintln(os.Stderr, "ready")
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case e := <-ev:
			if e.Flow == nil {
				continue
			}
			f := e.Flow
			mu.Lock()
			r := get(f.ID)
			switch e.Type {
			case conntrack.EventNew:
				r.Seen = true
				o, t := f.TupleOrig, f.TupleReply
				p := o.Proto.Protocol
				r.Proto = p
				ip := func(a interface{ AsSlice() []byte }) net.IP { return net.IP(a.AsSlice()) }
				// What the far side sees is the reply tuple, reversed
				r.setTuples(hostPort(ip(o.IP.SourceAddress), o.Proto.SourcePort, p),
					hostPort(ip(o.IP.DestinationAddress), o.Proto.DestinationPort, p),
					hostPort(ip(t.IP.DestinationAddress), t.Proto.DestinationPort, p),
					hostPort(ip(t.IP.SourceAddress), t.Proto.SourcePort, p))
			case conntrack.EventDestroy:
				r.Ended = true
				r.OrigB, r.ReplyB = f.CountersOrig.Bytes, f.CountersReply.Bytes
			}
			mu.Unlock()
		}
	}

	mu.Lock()
	defer mu.Unlock()
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	// Each retransmitted SYN of a denied connection gets its own id, so they would look like many
	// connections. One attempt is one record, with a count.
	denied := map[string]*Record{}
	for _, r := range recs {
		if r.Seen || len(r.Logs) == 0 {
			continue
		}
		k := strings.Join(r.Logs, "|") + "|" + r.Src + "|" + r.Dst
		if d, ok := denied[k]; ok {
			d.Count++
			delete(recs, r.ID)
		} else {
			r.Count = 1
			denied[k] = r
		}
	}
	for _, r := range recs {
		_ = enc.Encode(r)
	}
	for _, p := range noCt {
		_ = enc.Encode(map[string]string{"log_without_conntrack": p})
	}
}

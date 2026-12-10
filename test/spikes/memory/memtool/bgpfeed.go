package main

import (
	"bufio"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"
)

// bgpfeed is a minimal BGP speaker that sends a synthetic table without holding it. A second BIRD
// holding the same table costs real memory in the machine being measured, and giving it a spread
// of AS paths would need a filter per route.
//
// The table's shape, all of it assumed rather than taken from a real feed:
//   - IPv4: 10.0.0.0/8 only. Lengths are shifted 8 bits longer than a public table's, /24 becoming
//     /32, which keeps a public table's density inside a /8. They go in their own kernel table.
//   - IPv6: 2001:db8::/32, mostly /56.
//   - 1 to 4 prefixes per attribute set, so a mean of 2.5, and each set has its own AS path.
//   - Half the sets carry 1 to 4 communities. ASNs are all private.

type config struct {
	family  int
	count   int
	localAS uint32
	nextHop netip.Addr
	rid     netip.Addr
	salt    uint64
	defOnly bool
	samples string
}

func bgpFeed(args []string) {
	fs := flag.NewFlagSet("bgpfeed", flag.ExitOnError)
	listen := fs.String("listen", "", "address to listen on, port 179")
	family := fs.Int("family", 4, "4 or 6")
	count := fs.Int("count", 1000000, "prefixes to send")
	as := fs.Uint("as", 65001, "local AS, private")
	nh := fs.String("next-hop", "", "next hop to advertise")
	rid := fs.String("router-id", "192.0.2.2", "BGP identifier")
	salt := fs.Uint64("salt", 1, "varies the attributes, not the prefixes, so two peers differ")
	defOnly := fs.Bool("default-only", false, "send only the default route")
	samples := fs.String("samples", "", "file to list every 100,000th prefix in, to check against the table")
	dump := fs.Int("dump", 0, "print the table for this family as static routes, for a BIRD feeder, and exit")
	fs.Parse(args)

	if *dump != 0 {
		g := newGen(*dump)
		w := bufio.NewWriter(os.Stdout)
		defer w.Flush()
		for i := 0; i < *count; i++ {
			fmt.Fprintf(w, "route %s unreachable;\n", g.next())
		}
		return
	}

	cfg := config{family: *family, count: *count, localAS: uint32(*as), salt: *salt, defOnly: *defOnly, samples: *samples}
	var err error
	if cfg.nextHop, err = netip.ParseAddr(*nh); err != nil {
		die("next-hop: %v", err)
	}
	if cfg.rid, err = netip.ParseAddr(*rid); err != nil {
		die("router-id: %v", err)
	}
	if cfg.defOnly {
		cfg.count = 1
	}

	l, err := net.Listen("tcp", net.JoinHostPort(*listen, "179"))
	if err != nil {
		die("listen: %v", err)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			die("accept: %v", err)
		}
		// One session at a time, and a new one starts the table again.
		if err := session(c, cfg); err != nil {
			fmt.Printf("session ended: %v\n", err)
		}
		c.Close()
	}
}

func session(c net.Conn, cfg config) error {
	r := bufio.NewReader(c)
	w := bufio.NewWriterSize(c, 64<<10)
	var mu sync.Mutex
	send := func(b []byte) error {
		mu.Lock()
		defer mu.Unlock()
		_, err := w.Write(b)
		return err
	}
	flush := func() error {
		mu.Lock()
		defer mu.Unlock()
		return w.Flush()
	}

	if err := send(openMsg(cfg)); err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	if t, _, err := readMsg(r); err != nil {
		return err
	} else if t != 1 {
		return fmt.Errorf("expected OPEN, got message type %d", t)
	}
	if err := send(msg(4, nil)); err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}

	done := make(chan error, 1)
	go func() {
		for {
			t, body, err := readMsg(r)
			if err != nil {
				done <- err
				return
			}
			if t == 3 {
				done <- fmt.Errorf("NOTIFICATION from peer, code %v", body)
				return
			}
		}
	}()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if send(msg(4, nil)) == nil {
					flush()
				}
			}
		}
	}()

	start := time.Now()
	sent, sets, err := sendTable(send, cfg)
	if err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	fmt.Printf("sent family=%d prefixes=%d attribute_sets=%d seconds=%.1f\n", cfg.family, sent, sets, time.Since(start).Seconds())
	return <-done
}

func sendTable(send func([]byte) error, cfg config) (sent, sets int, err error) {
	gen := newGen(cfg.family)
	attrs := rng(0xA77 + cfg.salt*1000003)
	var samples io.WriteCloser
	if cfg.samples != "" {
		if f, ferr := os.Create(cfg.samples); ferr == nil {
			samples = f
			defer f.Close()
		}
	}
	for sent < cfg.count {
		k := 1 + int(attrs.next()%4)
		if k > cfg.count-sent {
			k = cfg.count - sent
		}
		var nlri []byte
		for i := 0; i < k; i++ {
			var p netip.Prefix
			if cfg.defOnly {
				p = netip.PrefixFrom(netip.IPv4Unspecified(), 0)
				if cfg.family == 6 {
					p = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
				}
			} else {
				p = gen.next()
			}
			if samples != nil && (sent+i)%100000 == 0 {
				fmt.Fprintln(samples, p)
			}
			nlri = appendPrefix(nlri, p)
		}
		if err := send(updateMsg(cfg, &attrs, nlri)); err != nil {
			return sent, sets, err
		}
		sent += k
		sets++
	}
	// End of RIB
	if cfg.family == 4 {
		err = send(msg(2, []byte{0, 0, 0, 0}))
	} else {
		err = send(msg(2, []byte{0, 0, 0, 6, 0x80, 15, 3, 0, 2, 1}))
	}
	return sent, sets, err
}

// gen yields distinct prefixes in a repeatable order. Its seen-prefix bitmaps are a few MiB.
type gen struct {
	family int
	r      rng
	seen   map[int][]uint64
	lens   []lenWeight
}

type lenWeight struct{ bits, weight int }

func newGen(family int) *gen {
	g := &gen{family: family, seen: map[int][]uint64{}}
	if family == 4 {
		g.r = 0x10
		g.lens = []lenWeight{{32, 600}, {31, 100}, {30, 110}, {29, 60}, {28, 50}, {27, 30}, {26, 20}, {25, 15}, {24, 15}}
	} else {
		g.r = 0x60
		g.lens = []lenWeight{{56, 800}, {52, 100}, {48, 100}}
	}
	return g
}

func (g *gen) next() netip.Prefix {
	for {
		v := g.r.next()
		w := int(v % 1000)
		bits := 0
		for _, l := range g.lens {
			if w < l.weight {
				bits = l.bits
				break
			}
			w -= l.weight
		}
		host := v >> 32
		var a netip.Addr
		var idx uint64
		if g.family == 4 {
			room := bits - 8
			idx = (host & (1<<24 - 1)) >> (24 - room)
			addr := uint32(10)<<24 | uint32(idx)<<(24-room)
			a = netip.AddrFrom4([4]byte{byte(addr >> 24), byte(addr >> 16), byte(addr >> 8), byte(addr)})
		} else {
			room := bits - 32
			idx = (host & (1<<24 - 1)) >> (24 - room)
			b := [16]byte{0x20, 0x01, 0x0d, 0xb8}
			binary.BigEndian.PutUint32(b[4:8], uint32(idx)<<(32-room))
			a = netip.AddrFrom16(b)
		}
		bm, ok := g.seen[bits]
		if !ok {
			size := uint64(1) << (bits - 8)
			if g.family == 6 {
				size = uint64(1) << (bits - 32)
			}
			bm = make([]uint64, size/64+1)
			g.seen[bits] = bm
		}
		if bm[idx/64]&(1<<(idx%64)) != 0 {
			continue
		}
		bm[idx/64] |= 1 << (idx % 64)
		return netip.PrefixFrom(a, bits)
	}
}

func appendPrefix(b []byte, p netip.Prefix) []byte {
	n := (p.Bits() + 7) / 8
	b = append(b, byte(p.Bits()))
	return append(b, p.Addr().AsSlice()[:n]...)
}

func updateMsg(cfg config, r *rng, nlri []byte) []byte {
	a := []byte{0x40, 1, 1, 0} // ORIGIN IGP

	// AS_PATH: the peer's own AS, then 1 to 5 private ASNs, a fifth of them above 16 bits
	hops := 1 + int(r.next()%5)
	path := []byte{2, byte(hops + 1)}
	path = binary.BigEndian.AppendUint32(path, cfg.localAS)
	for i := 0; i < hops; i++ {
		v := r.next()
		// Below 65000, which is the receiver's AS: a path holding it is a loop, and gets dropped
		asn := uint32(64512 + v%488)
		if (v>>32)%5 == 0 {
			asn = uint32(4200000000 + (v>>40)%94967294)
		}
		path = binary.BigEndian.AppendUint32(path, asn)
	}
	a = append(a, 0x40, 2, byte(len(path)))
	a = append(a, path...)

	if v := r.next(); v%2 == 0 {
		n := 1 + int((v>>8)%4)
		var cm []byte
		for i := 0; i < n; i++ {
			cm = binary.BigEndian.AppendUint32(cm, 65000<<16|uint32(r.next()%65535))
		}
		a = append(a, 0xC0, 8, byte(len(cm)))
		a = append(a, cm...)
	}

	var body []byte
	if cfg.family == 4 {
		nh := cfg.nextHop.As4()
		a = append(a, 0x40, 3, 4)
		a = append(a, nh[:]...)
		body = binary.BigEndian.AppendUint16(body, 0)
		body = binary.BigEndian.AppendUint16(body, uint16(len(a)))
		body = append(body, a...)
		body = append(body, nlri...)
	} else {
		nh := cfg.nextHop.As16()
		mp := []byte{0, 2, 1, 16}
		mp = append(mp, nh[:]...)
		mp = append(mp, 0)
		mp = append(mp, nlri...)
		a = append(a, 0x80, 14, byte(len(mp)))
		a = append(a, mp...)
		body = binary.BigEndian.AppendUint16(body, 0)
		body = binary.BigEndian.AppendUint16(body, uint16(len(a)))
		body = append(body, a...)
	}
	return msg(2, body)
}

func openMsg(cfg config) []byte {
	// Capabilities: multiprotocol for this family, and 4-byte ASNs
	afi := byte(1)
	if cfg.family == 6 {
		afi = 2
	}
	caps := []byte{1, 4, 0, afi, 0, 1, 65, 4}
	caps = binary.BigEndian.AppendUint32(caps, cfg.localAS)
	opt := append([]byte{2, byte(len(caps))}, caps...)

	as2 := uint16(cfg.localAS)
	if cfg.localAS > 65535 {
		as2 = 23456
	}
	b := []byte{4}
	b = binary.BigEndian.AppendUint16(b, as2)
	b = binary.BigEndian.AppendUint16(b, 240)
	id := cfg.rid.As4()
	b = append(b, id[:]...)
	b = append(b, byte(len(opt)))
	b = append(b, opt...)
	return msg(1, b)
}

func msg(t byte, body []byte) []byte {
	out := make([]byte, 19, 19+len(body))
	for i := 0; i < 16; i++ {
		out[i] = 0xFF
	}
	binary.BigEndian.PutUint16(out[16:], uint16(19+len(body)))
	out[18] = t
	return append(out, body...)
}

func readMsg(r io.Reader) (byte, []byte, error) {
	h := make([]byte, 19)
	if _, err := io.ReadFull(r, h); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(h[16:]))
	if n < 19 || n > 65535 {
		return 0, nil, fmt.Errorf("bad message length %d", n)
	}
	body := make([]byte, n-19)
	_, err := io.ReadFull(r, body)
	return h[18], body, err
}

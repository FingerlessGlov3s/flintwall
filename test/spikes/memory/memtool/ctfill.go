package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// ctfill sends one packet per flow out of an interface, so each creates one conntrack entry in the
// router on the other side. It writes whole frames, as the sources are made up.
//
// Half are TCP SYNs, and half UDP. No replies come back: an entry is the same size either way.
func ctFill(args []string) {
	fs := flag.NewFlagSet("ctfill", flag.ExitOnError)
	ifname := fs.String("if", "", "interface to send on")
	dstMAC := fs.String("dst-mac", "", "router's MAC")
	count := fs.Int("count", 100000, "packets to send")
	rate := fs.Int("rate", 40000, "packets per second")
	v6pct := fs.Int("v6-percent", 30, "percentage that are IPv6")
	src4 := fs.String("src4", "", "IPv4 source prefix")
	dst4 := fs.String("dst4", "", "IPv4 destination prefix")
	src6 := fs.String("src6", "", "IPv6 source prefix, /64 or shorter")
	dst6 := fs.String("dst6", "", "IPv6 destination prefix, /64 or shorter")
	seed := fs.Uint64("seed", 1, "changes which flows are sent")
	fs.Parse(args)

	ifi, err := net.InterfaceByName(*ifname)
	if err != nil {
		die("%v", err)
	}
	mac, err := net.ParseMAC(*dstMAC)
	if err != nil {
		die("dst-mac: %v", err)
	}
	s4, d4 := netip.MustParsePrefix(*src4), netip.MustParsePrefix(*dst4)
	s6, d6 := netip.MustParsePrefix(*src6), netip.MustParsePrefix(*dst6)

	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
	if err != nil {
		die("socket: %v", err)
	}
	sa := &syscall.SockaddrLinklayer{Ifindex: ifi.Index, Halen: 6}
	copy(sa.Addr[:], mac)

	r := rng(*seed * 0x51)
	frame := make([]byte, 0, 128)
	n4, n6 := 0, 0
	start := time.Now()
	for i := 0; i < *count; i++ {
		v := r.next()
		v2 := r.next()
		tcp := v&1 == 0
		frame = frame[:0]
		frame = append(frame, mac...)
		frame = append(frame, ifi.HardwareAddr...)
		if int((v>>8)%100) < *v6pct {
			frame = append(frame, 0x86, 0xDD)
			frame = appendV6(frame, randIn(s6, v2), randIn(d6, v2>>17), tcp, uint16(v>>16), uint16(v>>32))
			n6++
		} else {
			frame = append(frame, 0x08, 0x00)
			frame = appendV4(frame, randIn(s4, v2), randIn(d4, v2>>17), tcp, uint16(v>>16), uint16(v>>32))
			n4++
		}
		for {
			err := syscall.Sendto(fd, frame, 0, sa)
			if err == nil {
				break
			}
			if err != syscall.ENOBUFS {
				die("send: %v", err)
			}
			time.Sleep(time.Millisecond)
		}
		if i%1024 == 0 {
			want := time.Duration(i) * time.Second / time.Duration(*rate)
			if d := want - time.Since(start); d > 0 {
				time.Sleep(d)
			}
		}
	}
	fmt.Printf("sent ipv4=%d ipv6=%d seconds=%.1f\n", n4, n6, time.Since(start).Seconds())
}

// randIn returns an address inside p, with the host bits taken from v.
func randIn(p netip.Prefix, v uint64) netip.Addr {
	if p.Addr().Is4() {
		b := p.Addr().As4()
		x := binary.BigEndian.Uint32(b[:])
		mask := uint32(1)<<(32-p.Bits()) - 1
		binary.BigEndian.PutUint32(b[:], x&^mask|uint32(v)&mask)
		return netip.AddrFrom4(b)
	}
	a := p.Addr().As16()
	binary.BigEndian.PutUint64(a[8:], v)
	return netip.AddrFrom16(a)
}

func appendV4(f []byte, src, dst netip.Addr, tcp bool, sport, dport uint16) []byte {
	proto := byte(17)
	l4 := l4Header(tcp, sport, dport)
	if tcp {
		proto = 6
	}
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(l4)))
	ip[8] = 64
	ip[9] = proto
	s, d := src.As4(), dst.As4()
	copy(ip[12:], s[:])
	copy(ip[16:], d[:])
	binary.BigEndian.PutUint16(ip[10:], csum(ip, 0))
	pseudo := uint32(proto) + uint32(len(l4)) + sum(s[:]) + sum(d[:])
	setL4Checksum(l4, tcp, csum(l4, pseudo))
	f = append(f, ip...)
	return append(f, l4...)
}

func appendV6(f []byte, src, dst netip.Addr, tcp bool, sport, dport uint16) []byte {
	proto := byte(17)
	l4 := l4Header(tcp, sport, dport)
	if tcp {
		proto = 6
	}
	ip := make([]byte, 40)
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:], uint16(len(l4)))
	ip[6] = proto
	ip[7] = 64
	s, d := src.As16(), dst.As16()
	copy(ip[8:], s[:])
	copy(ip[24:], d[:])
	pseudo := uint32(proto) + uint32(len(l4)) + sum(s[:]) + sum(d[:])
	setL4Checksum(l4, tcp, csum(l4, pseudo))
	f = append(f, ip...)
	return append(f, l4...)
}

func l4Header(tcp bool, sport, dport uint16) []byte {
	sport |= 0x8000
	dport = dport%60000 + 1024
	if tcp {
		h := make([]byte, 20)
		binary.BigEndian.PutUint16(h[0:], sport)
		binary.BigEndian.PutUint16(h[2:], dport)
		binary.BigEndian.PutUint32(h[4:], uint32(sport)<<16|uint32(dport))
		h[12] = 5 << 4
		h[13] = 0x02 // SYN
		binary.BigEndian.PutUint16(h[14:], 64240)
		return h
	}
	h := make([]byte, 8+4)
	binary.BigEndian.PutUint16(h[0:], sport)
	binary.BigEndian.PutUint16(h[2:], dport)
	binary.BigEndian.PutUint16(h[4:], uint16(len(h)))
	return h
}

func setL4Checksum(l4 []byte, tcp bool, c uint16) {
	if tcp {
		binary.BigEndian.PutUint16(l4[16:], c)
		return
	}
	if c == 0 {
		c = 0xFFFF
	}
	binary.BigEndian.PutUint16(l4[6:], c)
}

func sum(b []byte) uint32 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	return s
}

func csum(b []byte, init uint32) uint16 {
	s := init + sum(b)
	for s>>16 != 0 {
		s = s&0xFFFF + s>>16
	}
	return ^uint16(s)
}

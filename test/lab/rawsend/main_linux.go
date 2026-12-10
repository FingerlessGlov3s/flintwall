//go:build linux

// rawsend sends one kind of hand-made frame from an interface, for the container lab (T-CT-7): echo
// requests from any source address, ARP, unsolicited neighbour advertisements and router
// advertisements. It runs inside a container that holds CAP_NET_RAW, or in a namespace as the
// genuine peer, and it is the lab's own tool: nothing of the product's code is in it, so a frame is
// what this file says it is.
//
//	rawsend -i eth0 [-m dst-mac] [-smac src-mac] [-vlan id] [-c n] MODE args
//
//	ping4 SRC DST            echo request over IPv4 (the dst MAC is -m)
//	ping6 SRC DST            echo request over IPv6 (the dst MAC is -m)
//	arp OP SENDER TARGET     OP is request, reply or gratuitous; the sender's MAC is the source MAC
//	na TARGET [SRC]          unsolicited neighbour advertisement for TARGET, to ff02::1, with the
//	                         source MAC as its link-layer option; SRC defaults to the link-local
//	ra [PREFIX/64] [SRC]     router advertisement to ff02::1 with a prefix, a lifetime of 1800 s
//	raw 0xTYPE               a frame of an Ethernet type no protocol here speaks
//
// -smac replaces the Ethernet source (and the MAC an ARP or advertisement announces); -vlan wraps
// the frame in an 802.1Q tag.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func csum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// linkLocal is the EUI-64 link-local a MAC gives.
func linkLocal(mac net.HardwareAddr) netip.Addr {
	var b [16]byte
	b[0], b[1] = 0xfe, 0x80
	b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15] = mac[0]^2, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]
	return netip.AddrFrom16(b)
}

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "rawsend: "+f+"\n", a...)
	os.Exit(1)
}

func addr(s string, v4 bool) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Is4() != v4 {
		die("bad address %q", s)
	}
	return a
}

// icmp6 makes an IPv6 packet carrying an ICMPv6 message with its checksum.
func icmp6(src, dst netip.Addr, hop byte, msg []byte) []byte {
	ph := make([]byte, 0, 40+len(msg))
	s, d := src.As16(), dst.As16()
	ph = append(ph, s[:]...)
	ph = append(ph, d[:]...)
	ph = binary.BigEndian.AppendUint32(ph, uint32(len(msg)))
	ph = append(ph, 0, 0, 0, 58)
	ph = append(ph, msg...)
	binary.BigEndian.PutUint16(msg[2:], csum(ph))
	ip := make([]byte, 40, 40+len(msg))
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:], uint16(len(msg)))
	ip[6], ip[7] = 58, hop
	copy(ip[8:], s[:])
	copy(ip[24:], d[:])
	return append(ip, msg...)
}

func main() {
	iface := flag.String("i", "eth0", "interface")
	dstMAC := flag.String("m", "", "destination MAC (the default is broadcast, or the multicast group)")
	srcMAC := flag.String("smac", "", "source MAC, instead of the interface's")
	vlan := flag.Int("vlan", 0, "802.1Q VLAN id")
	count := flag.Int("c", 3, "frames to send")
	flag.Parse()
	args := flag.Args()
	if len(args) < 1 {
		die("usage: rawsend -i eth0 [-m mac] [-smac mac] [-vlan id] [-c n] ping4|ping6|arp|na|ra|raw ...")
	}
	ifc, err := net.InterfaceByName(*iface)
	if err != nil {
		die("%v", err)
	}
	src := ifc.HardwareAddr
	if *srcMAC != "" {
		if src, err = net.ParseMAC(*srcMAC); err != nil {
			die("%v", err)
		}
	}
	dst := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	if *dstMAC != "" {
		if dst, err = net.ParseMAC(*dstMAC); err != nil {
			die("%v", err)
		}
	}
	var etype uint16
	var payload []byte
	need := func(n int) {
		if len(args) < n+1 {
			die("%s wants %d arguments", args[0], n)
		}
	}
	switch args[0] {
	case "ping4":
		need(2)
		s, d := addr(args[1], true).As4(), addr(args[2], true).As4()
		icmp := []byte{8, 0, 0, 0, 0x52, 0x57, 0, 1, 'f', 'l', 'i', 'n', 't', 'w', 'a', 'l', 'l'}
		binary.BigEndian.PutUint16(icmp[2:], csum(icmp))
		ip := make([]byte, 20, 20+len(icmp))
		ip[0], ip[8], ip[9] = 0x45, 64, 1
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(icmp)))
		binary.BigEndian.PutUint16(ip[4:], 0x5257)
		copy(ip[12:], s[:])
		copy(ip[16:], d[:])
		binary.BigEndian.PutUint16(ip[10:], csum(ip))
		etype, payload = 0x0800, append(ip, icmp...)
	case "ping6":
		need(2)
		icmp := []byte{128, 0, 0, 0, 0x52, 0x57, 0, 1, 'f', 'l', 'i', 'n', 't', 'w', 'a', 'l', 'l'}
		etype, payload = 0x86dd, icmp6(addr(args[1], false), addr(args[2], false), 64, icmp)
	case "arp":
		need(3)
		op := map[string]uint16{"request": 1, "reply": 2, "gratuitous": 1}[args[1]]
		if op == 0 {
			die("arp OP is request, reply or gratuitous")
		}
		s, t := addr(args[2], true).As4(), addr(args[3], true).As4()
		p := make([]byte, 28)
		binary.BigEndian.PutUint16(p[0:], 1)
		binary.BigEndian.PutUint16(p[2:], 0x0800)
		p[4], p[5] = 6, 4
		binary.BigEndian.PutUint16(p[6:], op)
		copy(p[8:], src)
		copy(p[14:], s[:])
		if args[1] != "request" {
			if *dstMAC != "" {
				copy(p[18:], dst)
			}
		}
		copy(p[24:], t[:])
		if args[1] == "gratuitous" {
			copy(p[24:], s[:])
		}
		etype, payload = 0x0806, p
	case "na":
		need(1)
		target := addr(args[1], false).As16()
		from := linkLocal(src)
		if len(args) > 2 {
			from = addr(args[2], false)
		}
		msg := make([]byte, 32)
		msg[0] = 136
		msg[4] = 0x20 // override
		copy(msg[8:], target[:])
		msg[24], msg[25] = 2, 1 // target link-layer address
		copy(msg[26:], src)
		etype, payload = 0x86dd, icmp6(from, netip.MustParseAddr("ff02::1"), 255, msg)
		if *dstMAC == "" {
			dst = net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}
		}
	case "ra":
		prefix := netip.MustParseAddr("2001:db8:66::")
		if len(args) > 1 {
			pf, err := netip.ParsePrefix(args[1])
			if err != nil || !pf.Addr().Is6() {
				die("bad prefix %q", args[1])
			}
			prefix = pf.Addr()
		}
		from := linkLocal(src)
		if len(args) > 2 {
			from = addr(args[2], false)
		}
		msg := make([]byte, 16, 16+8+32)
		msg[0], msg[4] = 134, 64
		binary.BigEndian.PutUint16(msg[6:], 1800)
		msg = append(msg, 1, 1)
		msg = append(msg, src...)
		pi := make([]byte, 32)
		pi[0], pi[1], pi[2], pi[3] = 3, 4, 64, 0xc0 // on-link, autonomous
		binary.BigEndian.PutUint32(pi[4:], 86400)
		binary.BigEndian.PutUint32(pi[8:], 14400)
		p := prefix.As16()
		copy(pi[16:], p[:])
		msg = append(msg, pi...)
		etype, payload = 0x86dd, icmp6(from, netip.MustParseAddr("ff02::1"), 255, msg)
		if *dstMAC == "" {
			dst = net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}
		}
	case "raw":
		need(1)
		var e uint16
		if _, err := fmt.Sscanf(args[1], "0x%x", &e); err != nil {
			die("raw wants an Ethernet type such as 0x88b5")
		}
		etype, payload = e, []byte("flintwall raw frame, no protocol")
	default:
		die("unknown: %s", args[0])
	}
	frame := append(append([]byte{}, dst...), src...)
	if *vlan != 0 {
		frame = binary.BigEndian.AppendUint16(frame, 0x8100)
		frame = binary.BigEndian.AppendUint16(frame, uint16(*vlan))
	}
	frame = binary.BigEndian.AppendUint16(frame, etype)
	frame = append(frame, payload...)
	for len(frame) < 60 {
		frame = append(frame, 0)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		die("socket: %v", err)
	}
	defer unix.Close(fd)
	sa := &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifc.Index}
	for i := 0; i < *count; i++ {
		if err := unix.Sendto(fd, frame, 0, sa); err != nil {
			die("send: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

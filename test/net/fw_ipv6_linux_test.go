//go:build linux

package nettest

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestHelperRaw sends packets exactly as given, from a namespace.
//
//	FLINTWALL_RAW=hex,hex...
func TestHelperRaw(t *testing.T) {
	spec := envOrSkip(t, "FLINTWALL_RAW")
	for _, h := range strings.Split(spec, ",") {
		pkt, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		if pkt[0]>>4 == 6 {
			fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
			if err != nil {
				t.Fatal(err)
			}
			var a syscall.SockaddrInet6
			copy(a.Addr[:], pkt[24:40])
			if err := syscall.Sendto(fd, pkt, 0, &a); err != nil {
				t.Fatal("sendto: ", err)
			}
			syscall.Close(fd)
		} else {
			fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
			if err != nil {
				t.Fatal(err)
			}
			syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1)
			var a syscall.SockaddrInet4
			copy(a.Addr[:], pkt[16:20])
			if err := syscall.Sendto(fd, pkt, 0, &a); err != nil {
				t.Fatal("sendto: ", err)
			}
			syscall.Close(fd)
		}
		time.Sleep(10 * time.Millisecond)
	}
	fmt.Println("SENT")
}

func sendRaw(t testing.TB, n *NS, pkts ...[]byte) {
	t.Helper()
	var hexes []string
	for _, p := range pkts {
		hexes = append(hexes, hex.EncodeToString(p))
	}
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", n.Name, self, "-test.run=^TestHelperRaw$", "-test.v")
	cmd.Env = append(os.Environ(), "FLINTWALL_RAW="+strings.Join(hexes, ","))
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "SENT") {
		t.Fatalf("sending raw packets: %v\n%s", err, out)
	}
}

func csum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// l4Sum fills in a TCP or UDP checksum, over the pseudo header of either family.
func l4Sum(src, dst netip.Addr, proto byte, l4 []byte, at int) {
	var ph []byte
	if src.Is4() {
		s, d := src.As4(), dst.As4()
		ph = append(append(ph, s[:]...), d[:]...)
		ph = append(ph, 0, proto, byte(len(l4)>>8), byte(len(l4)))
	} else {
		s, d := src.As16(), dst.As16()
		ph = append(append(ph, s[:]...), d[:]...)
		ph = binary.BigEndian.AppendUint32(ph, uint32(len(l4)))
		ph = append(ph, 0, 0, 0, proto)
	}
	binary.BigEndian.PutUint16(l4[at:], 0)
	binary.BigEndian.PutUint16(l4[at:], csum(append(ph, l4...)))
}

func synSegment(src, dst netip.Addr, sport, dport uint16) []byte {
	s := make([]byte, 20)
	binary.BigEndian.PutUint16(s[0:], sport)
	binary.BigEndian.PutUint16(s[2:], dport)
	binary.BigEndian.PutUint32(s[4:], 1000)
	s[12] = 5 << 4
	s[13] = 0x02
	binary.BigEndian.PutUint16(s[14:], 8192)
	l4Sum(src, dst, 6, s, 16)
	return s
}

func udpSegment(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	s := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(s[0:], sport)
	binary.BigEndian.PutUint16(s[2:], dport)
	binary.BigEndian.PutUint16(s[4:], uint16(len(s)))
	copy(s[8:], payload)
	l4Sum(src, dst, 17, s, 6)
	return s
}

// ip6Packet puts headers and a payload together, chaining next-header values.
func ip6Packet(src, dst netip.Addr, next byte, rest []byte) []byte {
	p := make([]byte, 40, 40+len(rest))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], uint16(len(rest)))
	p[6] = next
	p[7] = 64
	s, d := src.As16(), dst.As16()
	copy(p[8:], s[:])
	copy(p[24:], d[:])
	return append(p, rest...)
}

// options is a hop-by-hop or destination options header, of padding only.
func options(next byte) []byte { return []byte{next, 0, 1, 4, 0, 0, 0, 0} }

// ipv4Fragment builds one fragment of a datagram.
func ipv4Fragment(src, dst netip.Addr, proto byte, id uint16, offset int, more bool, payload []byte) []byte {
	p := make([]byte, 20, 20+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(p[4:], id)
	fo := uint16(offset / 8)
	if more {
		fo |= 0x2000
	}
	binary.BigEndian.PutUint16(p[6:], fo)
	p[8] = 64
	p[9] = proto
	s, d := src.As4(), dst.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	binary.BigEndian.PutUint16(p[10:], csum(p[:20]))
	return append(p, payload...)
}

// ipv6Fragment builds one fragment, with a fragment header ahead of its part of the datagram.
func ipv6Fragment(src, dst netip.Addr, proto byte, id uint32, offset int, more bool, payload []byte) []byte {
	h := make([]byte, 8)
	h[0] = proto
	fo := uint16(offset)
	if more {
		fo |= 1
	}
	binary.BigEndian.PutUint16(h[2:], fo)
	binary.BigEndian.PutUint32(h[4:], id)
	return ip6Packet(src, dst, 44, append(h, payload...))
}

func fragments(f family, src, dst netip.Addr, proto byte, id int, parts ...[]byte) [][]byte {
	var out [][]byte
	off := 0
	for i, p := range parts {
		more := i < len(parts)-1
		if f.v == 4 {
			out = append(out, ipv4Fragment(src, dst, proto, uint16(id), off, more, p))
		} else {
			out = append(out, ipv6Fragment(src, dst, proto, uint32(id), off, more, p))
		}
		off += len(p)
	}
	return out
}

// Port rules still apply when extension headers come before TCP, on real packets, read from a pcap
// at the far side. T-IPv6: fragments and extension headers.
func TestExtensionHeadersBeforeTCP(t *testing.T) {
	l := newAliasLab(t)
	x := l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "web"})
	x.apply()
	src, _ := netip.ParseAddr(l.lan.addr6)
	dst, _ := netip.ParseAddr(l.wan.addr6)
	send := func(port uint16, chain ...byte) int {
		t.Helper()
		count := pcapCount(t, l.wan.ns, "e0", fmt.Sprintf("ip6 and src host %s", l.lan.addr6))
		seg := synSegment(src, dst, 40000+port, port)
		rest := seg
		next := byte(6)
		for i := len(chain) - 1; i >= 0; i-- {
			rest = append(options(next), rest...)
			next = chain[i]
		}
		sendRaw(t, l.lan.ns, ip6Packet(src, dst, next, rest))
		time.Sleep(200 * time.Millisecond)
		return count()
	}
	if n := send(443); n == 0 {
		t.Fatal("control: a plain SYN to an allowed port didn't arrive, so nothing here means anything")
	}
	if n := send(22); n != 0 {
		t.Errorf("a plain SYN to a denied port arrived: %d", n)
	}
	// Destination options, hop-by-hop, and both, ahead of TCP.
	for name, chain := range map[string][]byte{"destination options": {60}, "hop-by-hop": {0}, "both": {0, 60}} {
		if n := send(443, chain...); n == 0 {
			t.Errorf("%s, then TCP to an allowed port: didn't arrive", name)
		}
		if n := send(22, chain...); n != 0 {
			t.Errorf("%s, then TCP to a denied port: %d arrived. The port rule was skipped", name, n)
		}
	}
}

// A fragmented first packet can't get past a rule, on either family, in a stateful pair and a stateless
// one. A whole datagram in fragments is judged as one, and half of one goes nowhere.
func TestFragmentsCantGetPastARule(t *testing.T) {
	for _, tracking := range []string{"stateful", "stateless"} {
		tracking := tracking
		t.Run(tracking, func(t *testing.T) {
			b := newFWBox(t, "fw")
			lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
			b.Start()
			x := b.Begin()
			lan.addrRows(x)
			wan.addrRows(x)
			x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
			x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
			x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "tracking": tracking})
			x.Add("/firewall/policy", obj{"from": "WAN", "to": "LAN", "tracking": tracking})
			x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"5000"}, "name": "allowed"})
			x.apply()
			for _, f := range fams {
				src, _ := netip.ParseAddr(lan.addr(f))
				dst, _ := netip.ParseAddr(wan.addr(f))
				flt := fmt.Sprintf("src host %s and (udp or ip[6:2] & 0x3fff != 0 or ip6[6] == 44)", lan.addr(f))
				if f.v == 6 {
					flt = fmt.Sprintf("src host %s and (udp or ip6[6] == 44)", lan.addr(f))
				}
				datagram := func(port uint16) []byte {
					return udpSegment(src, dst, 40000, port, []byte(strings.Repeat("x", 240)))
				}
				count := func(id int, pkts [][]byte) int {
					t.Helper()
					c := pcapCount(t, wan.ns, "e0", flt)
					sendRaw(t, lan.ns, pkts...)
					time.Sleep(300 * time.Millisecond)
					return c()
				}
				good := datagram(5000)
				bad := datagram(5001)
				whole := ip6Packet
				if f.v == 4 { // At offset 0 with no more to come: an ordinary packet
					whole = func(s, d netip.Addr, proto byte, p []byte) []byte { return ipv4Fragment(s, d, proto, 1, 0, false, p) }
				}
				// The first packet can go while a neighbour is still being found.
				sendRaw(t, lan.ns, whole(src, dst, 17, good))
				time.Sleep(300 * time.Millisecond)
				if n := count(1, [][]byte{whole(src, dst, 17, good)}); n == 0 {
					t.Errorf("%s: control: a whole datagram to the allowed port didn't arrive", f.name)
				}
				if n := count(2, fragments(f, src, dst, 17, 2, good[:104], good[104:])); n == 0 {
					t.Errorf("%s: control: an allowed datagram in two fragments didn't arrive", f.name)
				}
				if n := count(3, fragments(f, src, dst, 17, 3, bad[:104], bad[104:])); n != 0 {
					t.Errorf("%s: a denied datagram in two fragments: %d arrived", f.name, n)
				}
				// Its first half alone never completes, so nothing is forwarded, on any port.
				if n := count(4, fragments(f, src, dst, 17, 4, bad[:104], bad[104:])[:1]); n != 0 {
					t.Errorf("%s: the first fragment alone, to a denied port: %d arrived", f.name, n)
				}
				if n := count(5, fragments(f, src, dst, 17, 5, good[:104], good[104:])[:1]); n != 0 {
					t.Errorf("%s: the first fragment alone, to an allowed port: %d arrived with no second half", f.name, n)
				}
				// The second half alone has no port to judge it by, and it doesn't pass either.
				if n := count(6, fragments(f, src, dst, 17, 6, bad[:104], bad[104:])[1:]); n != 0 {
					t.Errorf("%s: a later fragment alone: %d arrived", f.name, n)
				}
				// A first fragment too small to hold a port. Reassembly judges the whole thing.
				if n := count(7, fragments(f, src, dst, 17, 7, bad[:8], bad[8:])); n != 0 {
					t.Errorf("%s: a tiny first fragment, to a denied port: %d arrived", f.name, n)
				}
			}
		})
	}
}

// Packet Too Big gets through a stateful pair, or path MTU discovery breaks silently. An echo record
// has no ports. Neighbour discovery works with default policies, and needs no rule.
func TestICMPv6WithDefaultPolicies(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan, far := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2), addHost(t, b, "far0", 3)
	_ = far
	serveBulk(t, wan.ns, joinPort(wan.addr6, 7000), 200000)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	far.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
	x.apply()
	// Neighbour discovery with no rule at all: the host can resolve the box, with the box's own zones.
	lan.ns.Try("ip", "-6", "neigh", "flush", "all")
	lan.ns.Try("ping", "-6", "-c", "1", "-W", "1", wan.addr6)
	out := lan.ns.IP("-6", "neigh", "show", lan.gw6)
	if !strings.Contains(out, "lladdr") {
		t.Errorf("neighbour discovery with default policies: %q", out)
	}
	// A big reply through a small link: only Packet Too Big makes this complete.
	b.NS.IP("link", "set", "lan0", "mtu", "1300")
	if got := fetchBulk(t, lan.ns, lan.addr6, joinPort(wan.addr6, 7000)); got != 200000 {
		t.Errorf("a transfer that needs Packet Too Big got %d of 200000", got)
	}
	if n := nftCounter(t, b.NS, "p_WAN.LAN.established"); n == 0 {
		t.Error("the reply row counted nothing, so this didn't go through the pair")
	}
	// An echo's record: plain addresses, as a port would be false.
	x = b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "dst-service": []string{"ping"}, "name": "ping"})
	x.apply()
	b.NS.Try("conntrack", "-F")
	if !lan.ns.Ping(wan.addr6) {
		t.Error("a ping didn't get through")
	}
	eventually(t, 3*time.Second, "an echo's record", func() bool {
		for _, r := range logRecords(b, "") {
			if strv(r, "protocol") == "ipv6-icmp" && strv(r, "dst") == wan.addr6 && strv(r, "src") == lan.addr6 {
				return true
			}
		}
		return false
	})
	// Link-local traffic is never forwarded, whatever a rule says.
	ll := strings.Fields(wan.ns.IP("-6", "-o", "addr", "show", "dev", "e0", "scope", "link"))
	if len(ll) > 3 {
		addr := strings.Split(ll[3], "/")[0]
		wantNoAnswer(t, lan.ns, "tcp", "["+addr+"%e0]:7000", "a far host's link-local address")
	}
}

// An address in a rule is one value, however it's written (D-76, T-SCHEMA-5): upper case and expanded
// is no diff, and a mapped address isn't folded into IPv4.
func TestAddressSpellingsInFirewallRows(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	id := x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "dst-address": []string{"2001:DB8:0::1"}, "name": "spelt"})
	x.apply()
	row := b.Get("/rest/firewall/rule/" + id)
	if got := fmt.Sprint(row["dst-address"]); got != "[2001:db8::1]" {
		t.Errorf("stored as %s", got)
	}
	y := b.Begin()
	y.Set("/firewall/rule", id, obj{"dst-address": []string{"2001:db8:0:0::1"}})
	if r := y.CommitRaw(); r.Status != "no-change" {
		t.Errorf("a respelling is a diff: %s", r.Status)
	}
	y = b.Begin()
	code, _ := b.do("PATCH", "/rest/firewall/rule/"+id, y.id, obj{"dst-address": []string{"fe80::1%eth0"}})
	if code < 300 {
		t.Error("a zone in a rule's address was taken")
	}
	y.Discard()
	y = b.Begin()
	y.Set("/firewall/rule", id, obj{"dst-address": []string{"::ffff:192.0.2.1"}})
	y.apply()
	if !strings.Contains(chainText(t, b.NS, "pair_LAN.WAN"), "ip6 daddr ::ffff:192.0.2.1") {
		t.Errorf("a mapped address should stay IPv6: %s", chainText(t, b.NS, "pair_LAN.WAN"))
	}
}

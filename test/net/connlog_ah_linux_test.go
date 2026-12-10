//go:build linux

package nettest

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// T-CONNLOG-6 (IPv6 only: the walk of extension headers has no IPv4 counterpart): a forwarded
// IPv6 TCP SYN that carries an authentication header is in the connection log as the same flow
// without one. Sent raw from the LAN host through a hop-limit change that matches on addresses alone
// (nftables does not look past an authentication header for TCP, so a rule with a port or a TCP match
// never sees such a packet; that is what the last check reads, and why the change is on addresses
// alone). The record's protocol and ports come from conntrack, the hop limit it says it set from the
// packet the log copied and parsed, compared with what a capture at the WAN host reads. The control
// is the same SYN with no extension header, which must give the same fields; a third packet has a
// destination-options header before the authentication header.
func TestConnectionLogIPv6AuthHeader(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	serveAll(t, wan, []int{8081, 8082, 8083}, nil)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "dst-port": []string{"25"}, "protocol": []string{"tcp"}, "action": "drop", "name": "deny-smtp"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
	x.Add("/firewall/mangle", obj{"chain": "forward", "family": "ipv6", "action": "change-hop-limit", "new-hop-limit": "set:33", "name": "hops"})
	x.apply()

	for _, c := range []struct {
		mode string
		port int
	}{{"plain", 8081}, {"ah", 8082}, {"dstopts-ah", 8083}} {
		cs := capText(t, wan.ns, "e0", "ip6 and src host "+lan.addr6)
		sendRawSYN(t, lan, wan, c.mode, c.port)
		wire := cs()
		r := recordFor(b, 5*time.Second, map[string]string{"dst": joinPort(wan.addr6, c.port)})
		if r == nil {
			t.Errorf("%s: no record of the SYN: %v", c.mode, logRecords(b, ""))
			continue
		}
		if c.mode != "plain" && !strings.Contains(wire, "AH(") {
			t.Errorf("%s: the capture shows no authentication header, so this isn't the case it names:\n%s", c.mode, wire)
		}
		if !strings.Contains(wire, "hlim 33") || !strings.Contains(wire, fmt.Sprintf("%d: Flags [S]", c.port)) {
			t.Errorf("%s: the wire doesn't show the SYN at hop limit 33:\n%s", c.mode, wire)
		}
		if strv(r, "protocol") != "tcp" || strv(r, "verdict") != "accepted" || strv(r, "src") != joinPort(lan.addr6, 51515) || num(r["ttl-set"]) != 33 {
			t.Errorf("%s: the record: protocol %v, verdict %v, src %v, ttl-set %v: %v", c.mode, r["protocol"], r["verdict"], r["src"], r["ttl-set"], r)
		} else {
			t.Logf("%s: record ok: %v %v %v ttl-set %v", c.mode, r["protocol"], r["src"], r["dst"], r["ttl-set"])
		}
	}

	// What nftables does not see: a port rule against the same SYN to port 25. Plain is dropped and
	// not forwarded, the control. With an authentication header the answer is read and said, not
	// asserted either way: nftables cannot read TCP behind an authentication header (as it cannot
	// behind ESP or a header it does not know), so no port rule matches it and the pair's later rule
	// decides, here one that accepts anything. That is the rules' own order at work, and it is in the
	// open questions (AH-1).
	for _, mode := range []string{"plain", "ah"} {
		cs := capText(t, wan.ns, "e0", "ip6 and src host "+lan.addr6)
		sendRawSYN(t, lan, wan, mode, 25)
		wire := cs()
		forwarded := strings.Contains(wire, "25: Flags [S]")
		t.Logf("%s SYN to the denied port 25 forwarded: %v", mode, forwarded)
		if mode == "plain" && forwarded {
			t.Errorf("control: the plain SYN to a denied port was forwarded:\n%s", wire)
		}
	}
}

func sendRawSYN(t *testing.T, lan, wan *fwHost, mode string, port int) {
	t.Helper()
	self, _ := os.Executable()
	cmd := exec.Command("ip", "netns", "exec", lan.ns.Name, self, "-test.run=^TestHelperRawSYN$", "-test.v")
	cmd.Env = append(os.Environ(), fmt.Sprintf("FLINTWALL_RAWSYN=%s,%s,%s,%d,%d", mode, lan.addr6, wan.addr6, 51515, port))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", mode, err, out)
	}
}

// TestHelperRawSYN sends one TCP SYN with an MSS option as a raw IPv6 packet, in the namespace it is
// run in. FLINTWALL_RAWSYN is mode,src,dst,sport,dport: plain, ah (an authentication header with a
// 12-byte ICV) or dstopts-ah (destination options, then the authentication header).
func TestHelperRawSYN(t *testing.T) {
	spec := envOrSkip(t, "FLINTWALL_RAWSYN")
	var mode, src, dst string
	var sport, dport int
	f := strings.Split(spec, ",")
	mode, src, dst = f[0], f[1], f[2]
	fmt.Sscan(f[3], &sport)
	fmt.Sscan(f[4], &dport)

	tcp := make([]byte, 24)
	binary.BigEndian.PutUint16(tcp[0:], uint16(sport))
	binary.BigEndian.PutUint16(tcp[2:], uint16(dport))
	binary.BigEndian.PutUint32(tcp[4:], 0x01020304)
	tcp[12] = 6 << 4
	tcp[13] = 0x02
	binary.BigEndian.PutUint16(tcp[14:], 64240)
	copy(tcp[20:], []byte{2, 4, 1400 >> 8, 1400 & 0xff})
	s6, d6 := net.ParseIP(src).To16(), net.ParseIP(dst).To16()
	// The checksum is over the pseudo-header, whose next-header is TCP's whatever sits before it.
	sum := uint32(0)
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
	}
	add(s6)
	add(d6)
	sum += uint32(len(tcp)) + 6
	add(tcp)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(tcp[16:], ^uint16(sum))

	ah := func(next byte) []byte {
		a := []byte{next, 4, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1}
		return append(a, make([]byte, 12)...)
	}
	var proto int
	var payload []byte
	switch mode {
	case "plain":
		proto, payload = unix.IPPROTO_TCP, tcp
	case "ah":
		proto, payload = unix.IPPROTO_AH, append(ah(6), tcp...)
	case "dstopts-ah":
		proto = unix.IPPROTO_DSTOPTS
		payload = append([]byte{51, 0, 1, 4, 0, 0, 0, 0}, ah(6)...) // PadN fills the 8 bytes
		payload = append(payload, tcp...)
	default:
		t.Fatalf("mode %q", mode)
	}
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW, proto)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	var to unix.SockaddrInet6
	copy(to.Addr[:], d6)
	if err := unix.Sendto(fd, payload, 0, &to); err != nil {
		t.Fatalf("send: %v", err)
	}
}

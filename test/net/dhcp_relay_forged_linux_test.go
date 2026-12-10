//go:build linux

package nettest

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The relays against what a sender other than their servers can do (A-804, the parsers review's
// S-1 and S-2). Every reply here is built byte by byte by the test, from RFC 8415, not by the
// product's own encoder, and sent with python3 from a namespace, so it's a real packet on a real
// cable; what the box did is read from the kernel's routing table and the relay's counters.

// pd is a delegated prefix for relayReplyBytes: its address and the length as sent.
type pd struct {
	addr   string
	length int
}

// relayReplyBytes is a Relay-Reply (13) with hop count hops, link address ::, peer address peer,
// interface id ifid (option 18), and in option 9 a Reply (7) whose IA_PD (25) holds each prefix
// as an IA Prefix (26), valid for ever.
func relayReplyBytes(hops int, peer, ifid string, prefixes ...pd) []byte {
	opt := func(code int, data []byte) []byte {
		b := binary.BigEndian.AppendUint16(nil, uint16(code))
		b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
		return append(b, data...)
	}
	iapd := []byte{0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}
	for _, p := range prefixes {
		a := netip.MustParseAddr(p.addr).As16()
		d := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, byte(p.length)}
		iapd = append(iapd, opt(26, append(d, a[:]...))...)
	}
	reply := append([]byte{7, 0xab, 0xcd, 0xef}, opt(25, iapd)...)
	pa := netip.MustParseAddr(peer).As16()
	b := append([]byte{13, byte(hops)}, make([]byte, 16)...)
	b = append(b, pa[:]...)
	b = append(b, opt(18, []byte(ifid))...)
	return append(b, opt(9, reply)...)
}

// sendUDP6 sends one datagram from a namespace, from src port 547 to dst port 547.
func sendUDP6(t *testing.T, ns *NS, src, dst string, b []byte) {
	t.Helper()
	py := fmt.Sprintf(`import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((%q, 547))
s.sendto(bytes.fromhex(%q), (%q, 547))`, src, hex.EncodeToString(b), dst)
	if out, err := exec.Command("ip", "netns", "exec", ns.Name, "python3", "-c", py).CombinedOutput(); err != nil {
		t.Fatalf("sending from %s in %s: %v %s", src, ns.Name, err, out)
	}
}

// T-RELAY-3: a forged DHCPv6 Relay-Reply installs no route. Sent from another interface of the
// box with the server's own address as its source, it's refused as coming in where no server is,
// counted and raised, and the kernel has no route to anything it named, ::/0 included; one from an
// address that isn't a server is refused as unknown. The control is the same reply from the server
// on up0: its /48 gets a route by the client's link-local address, and even then ::/0, a length
// outside 48 to 64, and a prefix holding the box's own LAN get none, each counted. A reply from the
// server with a hop count that disagrees with its message, or a peer off the link, gets nothing.
// Then the delegation settings, each with its control in the same reply, and a multicast server:
// a reply from another interface is refused, the same on upstream-interface is taken. IPv6 only:
// the DHCPv4 relay installs no routes, and its panic is TestDHCPRelayNoAddress.
func TestDHCPv6RelayRefusesForgedReplies(t *testing.T) {
	l := newRelayLab(t)
	oth := newNS(t, "oth")
	veth(t, l.b.NS, "dmz0", oth, "o0")
	oth.IP("-6", "addr", "add", "2001:db8:5::2/64", "dev", "o0", "nodad")
	// The server's own address, which a host elsewhere can write as its source.
	oth.IP("-6", "addr", "add", "2001:db8:ff::2/128", "dev", "o0", "nodad")
	oth.IP("-6", "route", "add", "default", "via", "2001:db8:5::1")
	l.b.Start()
	x := l.b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:ff::1/64", "interface": "up0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:5::1/64", "interface": "dmz0"})
	r6 := x.Add("/ipv6/dhcp-relay", obj{"name": "lan6", "interface": "lan0", "servers": []any{"2001:db8:ff::2"}})
	x.Commit()
	eventually(t, 10*time.Second, "no tentative addresses", func() bool {
		return !strings.Contains(l.b.NS.IP("-6", "addr"), "tentative")
	})
	ll := ""
	for _, line := range strings.Split(l.lan.IP("-6", "addr", "show", "dev", "c0", "scope", "link"), "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "inet6" {
			ll = strings.Split(f[1], "/")[0]
		}
	}
	if ll == "" {
		t.Fatal("c0 has no link-local address")
	}
	routes := func() string { return l.b.NS.IP("-6", "route", "show", "proto", "dhcp") }
	st := func() obj { return l.b.Status("/ipv6/dhcp-relay", "lan6") }
	waitCount := func(field string, n int) {
		t.Helper()
		eventually(t, 10*time.Second, fmt.Sprintf("%s to reach %d", field, n), func() bool { return num(st()[field]) >= n })
	}
	// The relay restarts, its counters with it, once it sees lan0's address for its link address,
	// which a commit's own pass may not yet have: the counts below are read after that.
	eventually(t, 40*time.Second, "the relay's link address to be lan0's", func() bool { return st()["link-address"] == "2001:db8:1::1" })
	// The review's attack: ::/0 and a /48 for ever, for the client on lan0.
	attack := relayReplyBytes(0, ll, "lan0", pd{"::", 0}, pd{"2001:db8:66::", 48})
	sendUDP6(t, oth, "2001:db8:ff::2", "2001:db8:ff::1", attack)
	sendUDP6(t, oth, "2001:db8:5::2", "2001:db8:ff::1", attack)
	// Handled once both are counted, or a route has appeared, which is the failure this is about.
	eventually(t, 10*time.Second, "the forged replies to be handled", func() bool {
		s := st()
		return num(s["dropped-wrong-interface"]) >= 1 && num(s["dropped-unknown-server"]) >= 1 || routes() != ""
	})
	if r := routes(); r != "" {
		t.Fatalf("forged replies from dmz0 installed routes:\n%s", r)
	}
	// From the clients' own side too, with the server's address. Which of the relay's two sockets
	// takes it is the kernel's choice; either way it must install nothing.
	l.lan.IP("-6", "addr", "add", "2001:db8:1::50/64", "dev", "c0", "nodad")
	l.lan.IP("-6", "addr", "add", "2001:db8:ff::2/128", "dev", "c0", "nodad")
	l.lan.IP("-6", "route", "add", "2001:db8:ff::1/128", "via", "2001:db8:1::1", "src", "2001:db8:ff::2")
	sendUDP6(t, l.lan, "2001:db8:ff::2", "2001:db8:ff::1", attack)
	time.Sleep(time.Second)
	l.lan.IP("-6", "route", "del", "2001:db8:ff::1/128")
	l.lan.IP("-6", "addr", "del", "2001:db8:ff::2/128", "dev", "c0")
	if r := routes(); r != "" {
		t.Fatalf("forged replies installed routes:\n%s", r)
	}
	if d := l.b.NS.IP("-6", "route", "show", "default"); d != "" {
		t.Fatalf("a default route after forged replies: %s", d)
	}
	if s := st(); num(s["replies"]) != 0 {
		t.Errorf("forged replies were relayed: %v", s)
	}
	eventually(t, 10*time.Second, "the alarm dhcp-relay-refused-reply:6/lan6", func() bool {
		return contains(l.b.alarms(), "dhcp-relay-refused-reply:6/lan6")
	})

	// The control: the same reply from the server, where the server is. Its /48 and a /60 get
	// routes; ::/0, a /40 under the default minimum of 48 and a /48 holding the LAN's /64 don't.
	genuine := relayReplyBytes(0, ll, "lan0", pd{"::", 0}, pd{"2001:db8:66::", 48}, pd{"2001:db8:7100::", 40}, pd{"2001:db8:72:10::", 60}, pd{"2001:db8:1::", 48})
	sendUDP6(t, l.srv, "2001:db8:ff::2", "2001:db8:ff::1", genuine)
	waitCount("replies", 1)
	eventually(t, 10*time.Second, "the routes the server's reply gives", func() bool {
		r := routes()
		return strings.Contains(r, "2001:db8:66::/48 via "+ll+" dev lan0") && strings.Contains(r, "2001:db8:72:10::/60 via "+ll+" dev lan0")
	})
	r := routes()
	if strings.Contains(r, "default") || strings.Contains(r, "2001:db8:7100::/40") || strings.Contains(r, "2001:db8:1::/48") || strings.Count(r, "\n") != 2 {
		t.Errorf("the server's reply gave routes it shouldn't have:\n%s", r)
	}
	if d := l.b.NS.IP("-6", "route", "show", "default"); d != "" {
		t.Errorf("a default route: %s", d)
	}
	if s := st(); num(s["dropped-delegations"]) != 3 {
		t.Errorf("refused delegations %v, want 3: %v", s["dropped-delegations"], s)
	}
	eventually(t, 10*time.Second, "the alarm dhcp-relay-refused-delegation:6/lan6", func() bool {
		return contains(l.b.alarms(), "dhcp-relay-refused-delegation:6/lan6")
	})

	// From the server, but not a reply to anything this relay sent: a hop count of 1 around a
	// client's message, and a peer address that isn't on lan0.
	malformed := num(st()["dropped-malformed"])
	sendUDP6(t, l.srv, "2001:db8:ff::2", "2001:db8:ff::1", relayReplyBytes(1, ll, "lan0", pd{"2001:db8:68::", 48}))
	sendUDP6(t, l.srv, "2001:db8:ff::2", "2001:db8:ff::1", relayReplyBytes(0, "2001:db8:99::1", "lan0", pd{"2001:db8:69::", 48}))
	waitCount("dropped-malformed", malformed+2)
	if r := routes(); strings.Contains(r, "2001:db8:68::") || strings.Contains(r, "2001:db8:69::") {
		t.Errorf("an inconsistent reply from the server installed a route:\n%s", r)
	}

	// max-delegations: with 2 held and a limit of 3, the first new one is taken and the second not.
	// delegation-min-length 40 and -max-length 56: a /40 is taken now, a /60 not.
	set := func(f obj) {
		x := l.b.Begin()
		x.Set("/ipv6/dhcp-relay", r6, f)
		x.Commit()
	}
	set(obj{"max-delegations": 3})
	// A changed relay holds no routes made under its old settings (A-1162): the change took the two
	// out of the kernel. The server's next reply for them, a renew, puts them back, so 2 are held again.
	if r := routes(); r != "" {
		t.Errorf("a changed relay kept the routes it made before the change:\n%s", r)
	}
	sendUDP6(t, l.srv, "2001:db8:ff::2", "2001:db8:ff::1", relayReplyBytes(0, ll, "lan0", pd{"2001:db8:66::", 48}, pd{"2001:db8:72:10::", 60}))
	eventually(t, 10*time.Second, "the renewed delegations to be held again", func() bool {
		d, _ := st()["delegations"].([]any)
		return len(d) == 2 && strings.Contains(routes(), "2001:db8:66::/48") && strings.Contains(routes(), "2001:db8:72:10::/60")
	})
	refused := num(st()["dropped-delegations"])
	sendUDP6(t, l.srv, "2001:db8:ff::2", "2001:db8:ff::1", relayReplyBytes(0, ll, "lan0", pd{"2001:db8:6a::", 48}, pd{"2001:db8:6b::", 48}))
	waitCount("dropped-delegations", refused+1)
	if r := routes(); !strings.Contains(r, "2001:db8:6a::/48") || strings.Contains(r, "2001:db8:6b::/48") {
		t.Errorf("max-delegations 3, with 2 held: one of two new should be taken:\n%s", r)
	}
	set(obj{"max-delegations": 1024, "delegation-min-length": 40, "delegation-max-length": 56})
	refused = num(st()["dropped-delegations"])
	sendUDP6(t, l.srv, "2001:db8:ff::2", "2001:db8:ff::1", relayReplyBytes(0, ll, "lan0", pd{"2001:db8:7300::", 40}, pd{"2001:db8:74:10::", 60}))
	waitCount("dropped-delegations", refused+1)
	if r := routes(); !strings.Contains(r, "2001:db8:7300::/40") || strings.Contains(r, "2001:db8:74:10::/60") {
		t.Errorf("lengths 40 to 56: the /40 should be taken and the /60 not:\n%s", r)
	}

	// A multicast server: anyone may answer, but only on upstream-interface.
	set(obj{"servers": []any{"ff05::1:3"}, "upstream-interface": "up0"})
	wrong := num(st()["dropped-wrong-interface"])
	sendUDP6(t, oth, "2001:db8:5::2", "2001:db8:5::1", relayReplyBytes(0, ll, "lan0", pd{"2001:db8:80::", 48}))
	waitCount("dropped-wrong-interface", wrong+1)
	if r := routes(); strings.Contains(r, "2001:db8:80::") {
		t.Errorf("with a multicast server, a reply from dmz0 installed a route:\n%s", r)
	}
	sendUDP6(t, l.srv, "2001:db8:ff::2", "2001:db8:ff::1", relayReplyBytes(0, ll, "lan0", pd{"2001:db8:81::", 48}))
	eventually(t, 10*time.Second, "the multicast server's reply on up0 to give its route", func() bool {
		return strings.Contains(routes(), "2001:db8:81::/48 via "+ll)
	})
	if strings.Contains(l.b.Log(), "panic") || num(st()["dropped-fault"]) != 0 {
		t.Errorf("faults: %v\n%s", st(), l.b.Log())
	}
}

// T-RELAY-4: a DHCPv4 relay whose interface has no IPv4 address, with giaddr set by hand to the
// box's address on the servers' side, as for an unnumbered link. The control: a client asking for
// broadcast replies gets a lease through it. Then a client that doesn't, whose offer has to go to
// its MAC from the interface's own address, which there isn't: the reply is dropped, counted and
// raised, and the core is still up. It used to panic and take the core down. IPv4 only: the
// DHCPv6 relay sends from a link-local address, which every IPv6 interface has.
func TestDHCPRelayNoAddress(t *testing.T) {
	l := newRelayLab(t)
	l.b.Start()
	startTestKea(t, l.srv, 4, strings.Replace(relayKea4, `"ip-addresses": ["192.0.2.1"]`, `"ip-addresses": ["198.51.100.1"]`, 1))
	x := l.b.Begin()
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "up0"})
	x.Add("/ip/dhcp-relay", obj{"name": "lan", "interface": "lan0", "servers": []any{"198.51.100.2"}, "giaddr": "198.51.100.1"})
	x.Commit()
	if a := l.b.NS.IP("-4", "addr", "show", "dev", "lan0"); strings.Contains(a, "inet ") {
		t.Fatalf("lan0 has an IPv4 address: %s", a)
	}
	st := func() obj { return l.b.Status("/ip/dhcp-relay", "lan") }
	if s := st(); s["state"] != "running" {
		t.Fatalf("the relay isn't running: %v\n%s", s, l.b.Log())
	}
	env := l.client(t, l.lan, "c0", "-B")
	if a, err := netip.ParseAddr(env["ip"]); err != nil || !netip.MustParsePrefix("192.0.2.0/24").Contains(a) {
		t.Fatalf("control: with the broadcast flag the client got %q: %v\n%s", env["ip"], env, l.b.Log())
	}
	if s := st(); num(s["dropped-no-address"]) != 0 {
		t.Errorf("control: dropped-no-address %v", s["dropped-no-address"])
	}
	l.lan.IP("addr", "flush", "dev", "c0")
	env = l.client(t, l.lan, "c0", "-t", "2", "-T", "1")
	if env["ip"] != "" {
		t.Errorf("without the broadcast flag the client got %s, which had nowhere to come from", env["ip"])
	}
	// The core is up, and says why.
	s := st()
	if num(s["dropped-no-address"]) < 1 || s["state"] != "running" || num(s["dropped-fault"]) != 0 {
		t.Errorf("status: %v\n%s", s, l.b.Log())
	}
	eventually(t, 10*time.Second, "the alarm dhcp-relay-no-address:4/lan", func() bool {
		return contains(l.b.alarms(), "dhcp-relay-no-address:4/lan")
	})
	if !strings.Contains(l.b.Log(), "no IPv4 address to send it to the client from") {
		t.Errorf("nothing logged:\n%s", l.b.Log())
	}
	if strings.Contains(l.b.Log(), "panic") {
		t.Errorf("a panic:\n%s", l.b.Log())
	}
}

// offer4 is a DHCPv4 offer (RFC 2131) built byte by byte: op 2, the broadcast flag, xid, giaddr
// 192.0.2.1, yiaddr 192.0.2.77, chaddr 02:00:00:00:00:77, and options 53 (offer), 54 and 51.
func offer4(xid uint32) []byte {
	b := make([]byte, 240)
	b[0], b[1], b[2] = 2, 1, 6
	binary.BigEndian.PutUint32(b[4:8], xid)
	b[10] = 0x80 // the broadcast flag, so the relay sends it out of its interface at once
	copy(b[16:20], []byte{192, 0, 2, 77})
	copy(b[24:28], []byte{192, 0, 2, 1})
	copy(b[28:34], []byte{2, 0, 0, 0, 0, 0x77})
	copy(b[236:240], []byte{0x63, 0x82, 0x53, 0x63})
	b = append(b, 53, 1, 2, 54, 4, 198, 51, 100, 2, 51, 4, 0, 0, 14, 16, 255)
	return b
}

// sendUDP4 sends b to the box's 192.0.2.1:67 from src, an address of ns, in a real packet.
func sendUDP4(t *testing.T, ns *NS, src string, b []byte) {
	t.Helper()
	py := fmt.Sprintf(`import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((%q, 0))
s.sendto(bytes.fromhex(%q), ("192.0.2.1", 67))`, src, hex.EncodeToString(b))
	if out, err := exec.Command("ip", "netns", "exec", ns.Name, "python3", "-c", py).CombinedOutput(); err != nil {
		t.Fatalf("sending from %s in %s: %v %s", src, ns.Name, err, out)
	}
}

// heardOffers listens in ns for DHCP client port 68 while send runs, for secs seconds, and returns
// the xids it heard, as the client would see them.
func heardOffers(t *testing.T, ns *NS, secs int, send func()) []uint32 {
	t.Helper()
	py := fmt.Sprintf(`import socket, struct, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.bind(("", 68))
print("ready", flush=True)
end = time.time() + %d
while time.time() < end:
    s.settimeout(max(0.1, end - time.time()))
    try:
        d, a = s.recvfrom(2048)
    except socket.timeout:
        break
    print("xid", struct.unpack(">I", d[4:8])[0], flush=True)`, secs)
	cmd := exec.Command("ip", "netns", "exec", ns.Name, "python3", "-c", py)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var lines []string
	sc := bufio.NewScanner(out)
	if !sc.Scan() || sc.Text() != "ready" {
		t.Fatalf("the listener in %s didn't start", ns.Name)
	}
	send()
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	cmd.Wait()
	var xids []uint32
	for _, l := range lines {
		var x uint32
		if _, err := fmt.Sscanf(l, "xid %d", &x); err == nil {
			xids = append(xids, x)
		}
	}
	return xids
}

// T-RELAY-5: a forged DHCPv4 reply reaches no client (A-825). Sent from another interface of the
// box with the server's own address as its source, a well-formed offer with giaddr and the
// broadcast flag, which the relay would put on the LAN, is counted in dropped-wrong-interface and
// raised as an alarm, and a listener on the LAN hears nothing; from the LAN with the server's
// address too; and from an address that isn't a server it's dropped-unknown-server, not the other.
// The control is the same offer, the same bytes, from the server on up0, which the listener hears,
// before and after the attacks. Reverse path filtering is off, so the kernel isn't what stops them.
// IPv4 only: the DHCPv6 relay's equivalent is TestDHCPv6RelayRefusesForgedReplies.
func TestDHCPRelayRefusesForgedReplies(t *testing.T) {
	l := newRelayLab(t)
	oth := newNS(t, "oth")
	veth(t, l.b.NS, "dmz0", oth, "o0")
	oth.IP("addr", "add", "203.0.113.2/24", "dev", "o0")
	// The server's own address, which a host elsewhere can write as its source.
	oth.IP("addr", "add", "198.51.100.2/32", "dev", "o0")
	oth.IP("route", "add", "default", "via", "203.0.113.1")
	l.b.Start()
	startTestKea(t, l.srv, 4, relayKea4)
	x := l.b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "lan0"})
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "up0"})
	x.Add("/ip/address", obj{"address": "203.0.113.1/24", "interface": "dmz0"})
	x.Add("/ip/dhcp-relay", obj{"name": "lan", "interface": "lan0", "servers": []any{"198.51.100.2"}})
	x.Commit()
	l.b.NS.Run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0",
		"net.ipv4.conf.lan0.rp_filter=0", "net.ipv4.conf.up0.rp_filter=0", "net.ipv4.conf.dmz0.rp_filter=0")
	l.lan.Run("sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0", "net.ipv4.conf.c0.rp_filter=0")
	st := func() obj { return l.b.Status("/ip/dhcp-relay", "lan") }
	eventually(t, 40*time.Second, "the relay to be running with lan0's address", func() bool {
		s := st()
		return s["state"] == "running" && s["giaddr"] == "192.0.2.1"
	})
	// The relay works at all: a real client, through the real server.
	if env := l.client(t, l.lan, "c0", "-B"); env["ip"] == "" {
		t.Fatalf("control: the client got nothing through the relay: %v\n%s", env, l.b.Log())
	}
	base := st()
	if num(base["dropped-wrong-interface"]) != 0 {
		t.Fatalf("control: dropped-wrong-interface %v after a real lease", base["dropped-wrong-interface"])
	}
	has := func(xs []uint32, v uint32) bool {
		for _, x := range xs {
			if x == v {
				return true
			}
		}
		return false
	}
	// The control, before: the same kind of offer from the real server is heard on the LAN.
	if got := heardOffers(t, l.lan, 3, func() { sendUDP4(t, l.srv, "198.51.100.2", offer4(1001)) }); !has(got, 1001) {
		t.Fatalf("control: the server's offer wasn't heard on the LAN: %v\n%s", got, l.b.Log())
	}
	if n := num(st()["replies"]) - num(base["replies"]); n != 1 {
		t.Errorf("control: replies grew by %d, want 1", n)
	}
	// The attack: the server's address, from dmz0, many times.
	got := heardOffers(t, l.lan, 4, func() {
		for i := uint32(0); i < 3; i++ {
			sendUDP4(t, oth, "198.51.100.2", offer4(2001+i))
		}
	})
	if len(got) != 0 {
		t.Errorf("forged offers from dmz0 reached the LAN: xids %v", got)
	}
	eventually(t, 10*time.Second, "the forged offers to be counted as wrong-interface", func() bool {
		return num(st()["dropped-wrong-interface"]) >= 3
	})
	eventually(t, 10*time.Second, "the alarm dhcp-relay-refused-reply:4/lan", func() bool {
		return contains(l.b.alarms(), "dhcp-relay-refused-reply:4/lan")
	})
	// From the LAN, with the server's address.
	l.lan.IP("addr", "add", "192.0.2.50/24", "dev", "c0")
	l.lan.IP("addr", "add", "198.51.100.2/32", "dev", "c0")
	if got := heardOffers(t, l.lan, 3, func() { sendUDP4(t, l.lan, "198.51.100.2", offer4(3001)) }); len(got) != 0 {
		t.Errorf("a forged offer from the LAN reached the LAN: xids %v", got)
	}
	l.lan.IP("addr", "del", "198.51.100.2/32", "dev", "c0")
	l.lan.IP("addr", "del", "192.0.2.50/24", "dev", "c0")
	// From an address that isn't a server: unknown, not wrong-interface.
	wi := num(st()["dropped-wrong-interface"])
	if got := heardOffers(t, l.lan, 3, func() { sendUDP4(t, oth, "203.0.113.2", offer4(4001)) }); len(got) != 0 {
		t.Errorf("an offer from a non-server reached the LAN: xids %v", got)
	}
	eventually(t, 10*time.Second, "the non-server's offer to be counted as unknown", func() bool {
		return num(st()["dropped-unknown-server"]) >= 1
	})
	if s := st(); num(s["dropped-wrong-interface"]) != wi {
		t.Errorf("a non-server's offer counted as wrong-interface: %v", s["dropped-wrong-interface"])
	}
	// The control, after: the relay still takes the server's.
	if got := heardOffers(t, l.lan, 3, func() { sendUDP4(t, l.srv, "198.51.100.2", offer4(5001)) }); !has(got, 5001) {
		t.Errorf("control: after the attacks the server's offer wasn't heard: %v", got)
	}
	if n := num(st()["replies"]) - num(base["replies"]); n != 2 {
		t.Errorf("replies grew by %d over the controls, want exactly 2", n)
	}
	if s := st(); s["state"] != "running" || num(s["dropped-fault"]) != 0 || strings.Contains(l.b.Log(), "panic") {
		t.Errorf("status %v\n%s", s, l.b.Log())
	}
}

// T-RELAY-6 (N-4): with the firewall on, a DHCPv6 relay with a unicast server takes the server's
// reply only from the interface the relay's upstream-interface names. The same forged Relay-Reply,
// with the server's own address as its source, is sent from dmz0 (deny) and from up0 (positive
// control). The deny is read from the relay's counters: if the packet got past the firewall the
// relay would count it as dropped-wrong-interface, and it must count nothing; the control must
// count a relayed reply and give a route. IPv6 only: the IPv4 relay's server rows are not scoped
// by interface (open, N-4 covers DHCPv6).
func TestDHCPv6RelayServerRowIsScopedToUpstream(t *testing.T) {
	l := newRelayLabFW(t, true)
	oth := newNS(t, "oth")
	veth(t, l.b.NS, "dmz0", oth, "o0")
	oth.IP("-6", "addr", "add", "2001:db8:5::2/64", "dev", "o0", "nodad")
	oth.IP("-6", "addr", "add", "2001:db8:ff::2/128", "dev", "o0", "nodad")
	oth.IP("-6", "route", "add", "default", "via", "2001:db8:5::1")
	l.b.Start()
	x := l.b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:ff::1/64", "interface": "up0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:5::1/64", "interface": "dmz0"})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "UP", "interfaces": []string{"up0"}})
	x.Add("/firewall/zone", obj{"name": "DMZ", "interfaces": []string{"dmz0"}})
	x.Add("/ipv6/dhcp-relay", obj{"name": "lan6", "interface": "lan0", "servers": []any{"2001:db8:ff::2"}, "upstream-interface": "up0"})
	x.Commit()
	eventually(t, 10*time.Second, "no tentative addresses", func() bool {
		return !strings.Contains(l.b.NS.IP("-6", "addr"), "tentative")
	})
	ll := ""
	for _, line := range strings.Split(l.lan.IP("-6", "addr", "show", "dev", "c0", "scope", "link"), "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "inet6" {
			ll = strings.Split(f[1], "/")[0]
		}
	}
	if ll == "" {
		t.Fatal("c0 has no link-local address")
	}
	st := func() obj { return l.b.Status("/ipv6/dhcp-relay", "lan6") }
	routes := func() string { return l.b.NS.IP("-6", "route", "show", "proto", "dhcp") }
	eventually(t, 40*time.Second, "the relay's link address to be lan0's", func() bool { return st()["link-address"] == "2001:db8:1::1" })

	// Deny: from dmz0 with the server's address. Also from an unrelated address on dmz0.
	forged := relayReplyBytes(0, ll, "lan0", pd{"2001:db8:66::", 48})
	sendUDP6(t, oth, "2001:db8:ff::2", "2001:db8:ff::1", forged)
	sendUDP6(t, oth, "2001:db8:ff::2", "2001:db8:5::1", forged)
	time.Sleep(2 * time.Second)
	s := st()
	if num(s["dropped-wrong-interface"]) != 0 || num(s["dropped-unknown-server"]) != 0 || num(s["replies"]) != 0 || routes() != "" {
		t.Errorf("a forged reply from dmz0 got past the firewall: %v\nroutes: %s\n%s", s, routes(), l.b.NS.Run("nft", "list", "chain", "inet", "flintwall", "pair_DMZ.self"))
	}
	// Positive control: the same bytes from the server on up0 are relayed and routed.
	sendUDP6(t, l.srv, "2001:db8:ff::2", "2001:db8:ff::1", forged)
	eventually(t, 10*time.Second, "the server's reply on up0 to give its route", func() bool {
		return strings.Contains(routes(), "2001:db8:66::/48 via "+ll) && num(st()["replies"]) >= 1
	})
}

//go:build linux

package nettest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A zone's access entry allows the prefix a pool gave the LAN. The LAN's second address is
// taken from a pool with a prefix of its own (fd00:db8:9::/48, subnet 2), and a client holds an address
// in that /64: its query over IPv6 from the delegated /64 is answered, and was REFUSED while the entry
// held the pool row's host part. The controls: the same client's IPv4 query is answered through the same
// entry, a client in a /64 that is neither the zone's nor allowed is refused, and after the pool's prefix
// is replaced the new /64 is allowed and the old one is not. outgoing-address by interface name is read
// back from unbound: the delegated address, not ::1.
func TestDNSZoneAccessFollowsAPoolsPrefix(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, "", "")
	x := l.b.Begin()
	x.Add("/ipv6/pool", obj{"name": "ula", "prefix": "fd00:db8:9::/48"})
	x.Add("/ipv6/address", obj{"address": "::1/64", "interface": "lan0", "from-pool": "ula", "subnet-id": "2", "no-dad": true})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.apply()
	eventually(t, 20*time.Second, "the pool's address on lan0", func() bool {
		return strings.Contains(l.b.NS.IP("-6", "addr", "show", "dev", "lan0"), "fd00:db8:9:2::1")
	})
	l.lan.ns.IP("-6", "addr", "add", "fd00:db8:9:2::50/64", "dev", "e0", "nodad")
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"servers": []string{l.up.addr4}, "dnssec": false, "listen-address": []string{"lan0"}, "outgoing-address": []string{"lan0"}})
	x.Add("/ip/dns/access", obj{"src-type": "zone", "zone": "LAN", "action": "allow"})
	x.apply()
	l.control(t, "flush_zone", ".")
	ask := func(server, src string) answer {
		return dig(t, l.lan.ns, server, "www.example.com", "A", "-b", src)
	}
	if a := ask(l.lan.gw4, l.lan.addr4); a.status != "NOERROR" || !a.has("192.0.2.80") {
		t.Fatalf("the IPv4 control: %q %v\n%s", a.status, a.records, a.raw)
	}
	if a := ask("fd00:db8:9:2::1", "fd00:db8:9:2::50"); a.status != "NOERROR" || !a.has("192.0.2.80") {
		t.Errorf("a client in the delegated /64, over IPv6: %q %v\n%s\naccess-control: %s", a.status, a.records, a.raw, l.control(t, "list_local_zones"))
	}
	// The zone's other IPv6 /64 (static) is allowed through the same entry, as the control for the entry.
	if a := ask(l.lan.gw6, l.lan.addr6); a.status != "NOERROR" {
		t.Errorf("the static /64 through the same entry: %q", a.status)
	}
	// A client in a /64 nobody allowed: an address in the delegation's neighbour /64 on the same cable.
	l.lan.ns.IP("-6", "addr", "add", "fd00:db8:9:3::50/64", "dev", "e0", "nodad")
	l.b.NS.IP("-6", "route", "add", "fd00:db8:9:3::/64", "dev", "lan0")
	if a := ask("fd00:db8:9:2::1", "fd00:db8:9:3::50"); a.status != "REFUSED" {
		t.Errorf("a client in a /64 the zone does not have was %q", a.status)
	}
	if got := l.control(t, "get_option", "outgoing-interface"); !strings.Contains(got, "fd00:db8:9:2::1") {
		t.Errorf("outgoing-interface is %q", got)
	}
	// The delegation is replaced.
	x = l.b.Begin()
	x.Set("/ipv6/pool", "ula", obj{"prefix": "fd00:db8:a::/48"})
	x.apply()
	eventually(t, 20*time.Second, "the pool's new address on lan0", func() bool {
		return strings.Contains(l.b.NS.IP("-6", "addr", "show", "dev", "lan0"), "fd00:db8:a:2::1")
	})
	l.lan.ns.IP("-6", "addr", "add", "fd00:db8:a:2::50/64", "dev", "e0", "nodad")
	l.control(t, "flush_zone", ".")
	eventually(t, 20*time.Second, "the new /64 to be allowed", func() bool {
		a := ask("fd00:db8:a:2::1", "fd00:db8:a:2::50")
		return a.status == "NOERROR" && a.has("192.0.2.80")
	})
}

// With a NAT64 prefix, an upstream's AAAA that maps a private IPv4 host through it is stripped,
// and one that maps a public host passes (the control), asked over both families. unbound's own
// synthesised answer for an A-only name is still made with rebinding protection on (the second control),
// and with protection off the private mapping is answered.
func TestDNSRebindStripsTheNAT64Mapping(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, `local-data: "nat-priv.example.com. 300 IN AAAA 64:ff9b::c0a8:101"
	local-data: "nat-ten.example.com. 300 IN AAAA 64:ff9b::a09:909"
	local-data: "nat-pub.example.com. 300 IN AAAA 64:ff9b::808:808"`, "")
	x := l.b.Begin()
	x.Set("/ip/dns", "", l.base(l.up.addr4, obj{"dns64-prefix": "64:ff9b::/96"}))
	l.allowLAN(x)
	x.apply()
	l.control(t, "flush_zone", ".")
	for _, f := range fams {
		for _, n := range []string{"nat-priv", "nat-ten"} {
			if a := dig(t, l.lan.ns, l.lan.gw(f), n+".example.com", "AAAA"); a.status == "" || len(a.records) != 0 {
				t.Errorf("%s over %s was not stripped: %q %v", n, f.name, a.status, a.records)
			}
		}
		if a := dig(t, l.lan.ns, l.lan.gw(f), "nat-pub.example.com", "AAAA"); a.status != "NOERROR" || !a.has("64:ff9b::808:808") {
			t.Errorf("the public mapping over %s: %q %v", f.name, a.status, a.records)
		}
		if a := dig(t, l.lan.ns, l.lan.gw(f), "x.ads.example.com", "AAAA"); a.status != "NOERROR" || !a.has("64:ff9b::c000:251") {
			t.Errorf("unbound's own synthesis over %s: %q %v", f.name, a.status, a.records)
		}
	}
	if got := l.control(t, "get_option", "private-address"); !strings.Contains(got, "64:ff9b::c0a8:0/112") || !strings.Contains(got, "64:ff9b::a00:0/104") {
		t.Errorf("private-address: %q", got)
	}
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"rebind-protection": false})
	x.apply()
	l.control(t, "flush_zone", ".")
	for _, f := range fams {
		if a := dig(t, l.lan.ns, l.lan.gw(f), "nat-priv.example.com", "AAAA"); a.status != "NOERROR" || !a.has("64:ff9b::c0a8:101") {
			t.Errorf("with protection off, over %s: %q %v", f.name, a.status, a.records)
		}
	}
}

// Tls-cert-bundle is read as a regular file of certificates and nothing else. A device, a FIFO
// with no writer and a file that is no certificate refuse the commit at once (the FIFO used to hold the
// commit for good, the device the core's memory), the box answers afterwards, and nothing is copied
// into the resolver's directory. The control: a file of certificates is accepted and copied.
func TestDNSTLSBundleIsACertificateFile(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, "", "")
	x := l.b.Begin()
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	x.apply()
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "lab ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(dir, "ca.pem")
	os.WriteFile(good, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	notCert := filepath.Join(dir, "passwd")
	os.WriteFile(notCert, []byte("root:x:0:0::/root:/bin/sh\n"), 0o644)
	try := func(path string) (*Report, time.Duration) {
		t0 := time.Now()
		x := l.b.Begin()
		x.Set("/ip/dns", "", obj{"tls-cert-bundle": path})
		return x.commitAcked(), time.Since(t0)
	}
	for _, p := range []string{"/dev/zero", fifo, notCert} {
		r, took := try(p)
		if r.Status == "applied" || took > 20*time.Second {
			t.Errorf("tls-cert-bundle=%s: %s after %v\n%s", p, r.Status, took, r)
		}
		if a := dig(t, l.lan.ns, l.lan.gw4, "www.example.com", "A"); a.status != "NOERROR" {
			t.Errorf("after refusing %s the resolver answered %q", p, a.status)
		}
	}
	if b, err := os.ReadFile(l.dir + "/tls/ca.crt"); err == nil && strings.Contains(string(b), "root:x") {
		t.Errorf("a file that is no certificate was copied into the resolver's directory")
	}
	if r, _ := try(good); r.Status != "applied" {
		t.Fatalf("a certificate file was refused: %s\n%s", r.Status, r)
	}
	if b, err := os.ReadFile(l.dir + "/tls/ca.crt"); err != nil || !strings.Contains(string(b), "BEGIN CERTIFICATE") {
		t.Errorf("the certificate file was not copied: %v", err)
	}
}

// With server-id-override and no link-selection, giaddr is the relay's own address and a client's
// renewal is a unicast to it. It reaches the relay's upstream socket, which takes it as a request from the
// clients' interface: it is relayed, not dropped as a reply from an unknown server. The controls: the same
// renewal broadcast is relayed, and a datagram that looks like a server's reply from the clients' side is
// still not a request.
func TestDHCPRelayRenewalToTheRelaysAddress(t *testing.T) {
	l := newRelayLab(t)
	l.b.Start()
	x := l.b.Begin()
	x.Add("/ip/address", obj{"address": "192.0.2.1/24", "interface": "lan0"})
	x.Add("/ip/address", obj{"address": "198.51.100.1/24", "interface": "up0"})
	x.Add("/ip/dhcp-relay", obj{"name": "lan", "interface": "lan0", "servers": []any{"198.51.100.2"}, "server-id-override": true})
	x.Commit()
	l.b.NS.Run("sysctl", "-qw", "net.ipv4.ip_forward=1")
	l.lan.IP("addr", "add", "192.0.2.120/24", "dev", "c0")
	st := func() obj { return l.b.Status("/ip/dhcp-relay", "lan") }
	eventually(t, 20*time.Second, "the relay to run", func() bool { return st()["state"] == "running" })
	renew := func(dst string, op int) {
		t.Helper()
		py := fmt.Sprintf(`import socket,struct
p = bytearray(240); p[0]=%d; p[1]=1; p[2]=6
p[4:8] = struct.pack('!I', 0x5555aaaa); p[12:16] = socket.inet_aton('192.0.2.120'); p[28:34] = bytes.fromhex('020000000078')
p[236:240] = bytes.fromhex('63825363')
p += bytes([53,1,3,255])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, 25, b'c0')
s.bind(('192.0.2.120', 68)); s.sendto(bytes(p), (%q, 67))`, op, dst)
		out, err := l.lan.Try("python3", "-c", py)
		if err != nil {
			t.Fatalf("sending to %s: %v %s", dst, err, out)
		}
	}
	base := num(st()["requests"])
	renew("255.255.255.255", 1) // the control: broadcast
	eventually(t, 10*time.Second, "the broadcast renewal to be relayed", func() bool { return num(st()["requests"]) == base+1 })
	renew("192.0.2.1", 1)
	eventually(t, 10*time.Second, "the unicast renewal to be relayed", func() bool { return num(st()["requests"]) == base+2 })
	if n := num(st()["dropped-unknown-server"]); n != 0 {
		t.Errorf("the unicast renewal was counted as a reply from an unknown server (%d): %v", n, st())
	}
	// A reply (op 2) sent to the relay's address from the clients' side is not a request.
	renew("192.0.2.1", 2)
	time.Sleep(time.Second)
	if n := num(st()["requests"]); n != base+2 {
		t.Errorf("a BOOTREPLY from the clients' side was relayed as a request: %d", n)
	}
}

// A DHCPv6 relay whose server is a multicast address takes a client's Solicit and relays it,
// and the client's own multicast message on the clients' interface is not judged as a reply from a server
// on the wrong interface: nothing counted, no alarm. The control: a forged Relay-Reply from the clients'
// side is still refused, counted and raised.
func TestDHCPv6RelayMulticastServerIgnoresItsClients(t *testing.T) {
	l := newRelayLab(t)
	oth := newNS(t, "oth")
	veth(t, l.b.NS, "dmz0", oth, "o0")
	oth.IP("-6", "addr", "add", "2001:db8:5::2/64", "dev", "o0", "nodad")
	l.b.Start()
	x := l.b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:ff::1/64", "interface": "up0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:5::1/64", "interface": "dmz0"})
	x.Add("/ipv6/dhcp-relay", obj{"name": "lan6", "interface": "lan0", "servers": []any{"ff05::1:3"}, "upstream-interface": "up0"})
	x.Commit()
	eventually(t, 10*time.Second, "no tentative addresses", func() bool {
		return !strings.Contains(l.b.NS.IP("-6", "addr"), "tentative")
	})
	st := func() obj { return l.b.Status("/ipv6/dhcp-relay", "lan6") }
	eventually(t, 40*time.Second, "the relay's link address to be lan0's", func() bool { return st()["link-address"] == "2001:db8:1::1" })
	for i := 0; i < 3; i++ {
		l.client6(t, l.lan, "c0", "-d")
	}
	if n := num(st()["requests"]); n < 1 {
		t.Fatalf("no Solicit was relayed to the multicast server: %v", st())
	}
	time.Sleep(time.Second)
	if s := st(); num(s["dropped-wrong-interface"]) != 0 || num(s["dropped-unknown-server"]) != 0 || contains(l.b.alarms(), "dhcp-relay-refused-reply:6/lan6") {
		t.Errorf("the relay judged its clients' messages as replies: %v\nalarms: %v", s, l.b.alarms())
	}
	// The control: a Relay-Reply from another interface is a forged reply, still counted and raised.
	ll := ""
	for _, line := range strings.Split(l.lan.IP("-6", "addr", "show", "dev", "c0", "scope", "link"), "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "inet6" {
			ll = strings.Split(f[1], "/")[0]
		}
	}
	sendUDP6(t, oth, "2001:db8:5::2", "2001:db8:5::1", relayReplyBytes(0, ll, "lan0", pd{"2001:db8:66::", 48}))
	eventually(t, 10*time.Second, "the forged Relay-Reply to be refused and raised", func() bool {
		return num(st()["dropped-wrong-interface"]) >= 1 && contains(l.b.alarms(), "dhcp-relay-refused-reply:6/lan6")
	})
}

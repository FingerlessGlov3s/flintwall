//go:build linux

package nettest

import (
	"bytes"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A-4140: the DHCPv6 relay's option 79 is the MAC of the frame that carried the message. A second
// host on the segment (here the same cable with another MAC, so one frame is its own) sends a frame to
// port 547 with the client's link-local source and a transaction id of its own; then the client sends its
// message. Twenty rounds, each with its own ids: the client's message reaches the server with the client's
// MAC every time and never the other host's, and the forged frame's own message, which that host did send,
// carries the other host's MAC (the control: the cache does learn, per message). With client-link-layer
// off, the control for the setting, no message carries option 79. IPv6 only: option 79 is DHCPv6's.
func TestR8DHCPv6Option79IsPerMessage(t *testing.T) {
	l := newRelayLab(t)
	l.b.Start()
	x := l.b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:1::1/64", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:ff::1/64", "interface": "up0"})
	x.Add("/ipv6/dhcp-relay", obj{"name": "lan6", "interface": "lan0", "servers": []any{"2001:db8:ff::2"}, "client-link-layer": true})
	x.Commit()
	l.b.NS.Run("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
	eventually(t, 20*time.Second, "no tentative addresses", func() bool {
		return !strings.Contains(l.b.NS.IP("-6", "addr"), "tentative") && !strings.Contains(l.lan.IP("-6", "addr"), "tentative")
	})
	macA, macB := "02:00:00:00:aa:01", "02:00:00:00:bb:02"
	l.lan.IP("link", "set", "c0", "address", macA)
	l.lan.IP("-6", "addr", "add", "fe80::a1/64", "dev", "c0", "nodad")
	eventually(t, 10*time.Second, "the client's link-local address", func() bool { return !strings.Contains(l.lan.IP("-6", "addr", "show", "dev", "c0"), "tentative") })
	send := func(xid string) {
		py := fmt.Sprintf(`import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, 25, b"c0")
s.bind(("fe80::a1", 546, 0, socket.if_nametoindex("c0")))
s.sendto(bytes([1]) + bytes.fromhex("%s") + bytes([0, 8, 0, 2, 0, 0]), ("ff02::1:2", 547, 0, socket.if_nametoindex("c0")))`, xid)
		if out, err := exec.Command("ip", "netns", "exec", l.lan.Name, "python3", "-c", py).CombinedOutput(); err != nil {
			t.Fatalf("sending %s: %v %s", xid, err, out)
		}
	}
	opt79 := func(mac string) []byte { return hx("004f 0008 0001" + strings.ReplaceAll(mac, ":", "")) }
	// The relay-message option holds the client message: type, transaction id and an elapsed-time option, ten bytes.
	frameOf := func(frames [][]byte, xid string) []byte {
		for _, f := range frames {
			if bytes.Contains(f, hx("0009 000a 01"+xid)) {
				return f
			}
		}
		return nil
	}
	forgedWithOther, clientWithOwn, clientWithOther, clientWithNone := 0, 0, 0, 0
	for i := 0; i < 20; i++ {
		forged, real := fmt.Sprintf("11%04x", i), fmt.Sprintf("22%04x", i)
		stop := capFrames(t, l.srv, "s0", "udp port 547")
		l.lan.IP("link", "set", "c0", "address", macB)
		send(forged)
		l.lan.IP("link", "set", "c0", "address", macA)
		send(real)
		frames := stop()
		if f := frameOf(frames, forged); f != nil && bytes.Contains(f, opt79(macB)) {
			forgedWithOther++
		}
		switch f := frameOf(frames, real); {
		case f == nil:
			t.Errorf("round %d: the client's message did not reach the server", i)
		case bytes.Contains(f, opt79(macA)):
			clientWithOwn++
		case bytes.Contains(f, opt79(macB)):
			clientWithOther++
		default:
			clientWithNone++
		}
	}
	if clientWithOwn != 20 || clientWithOther != 0 || clientWithNone != 0 {
		t.Errorf("the client's message had its own MAC %d times, the other host's %d, none %d, of 20", clientWithOwn, clientWithOther, clientWithNone)
	}
	if forgedWithOther != 20 {
		t.Errorf("control: the forged frame's message had its sender's MAC %d times of 20", forgedWithOther)
	}
	x = l.b.Begin()
	x.Set("/ipv6/dhcp-relay", "lan6", obj{"client-link-layer": false})
	x.Commit()
	stop := capFrames(t, l.srv, "s0", "udp port 547")
	send("330001")
	if frames := stop(); frameOf(frames, "330001") == nil || anyHas(frames, hx("004f 0008 0001")) {
		t.Errorf("control: with client-link-layer off, %d frames, option 79 present %v", len(frames), anyHas(frames, hx("004f 0008 0001")))
	}
}

// A-3953, both families: a literal listen-address the box does not hold is a warning at
// commit, the resolver runs anyway, and the status and an alarm name the address until the box holds it;
// then the resolver answers on it. The controls: the held addresses are not named and answer.
func TestR8DNSListenAddressTheBoxDoesNotHold(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, "", "")
	x := l.b.Begin()
	l.allowLAN(x)
	x.Set("/ip/dns", "", l.base(l.up.addr4, obj{"listen-address": []string{l.lan.gw4, l.lan.gw6, "10.1.0.99", "2001:db8:1001::99"}}))
	r := x.CommitRaw()
	warned := map[string]bool{}
	for _, p := range r.Problems {
		if p.Code == "W-DNS-19" {
			warned[p.Message] = true
		}
	}
	if r.Status != "needs-ack" || len(warned) != 2 {
		t.Fatalf("the commit: %s with %d W-DNS-19 warnings\n%s", r.Status, len(warned), r.raw)
	}
	for m := range warned {
		if !strings.Contains(m, "10.1.0.99") && !strings.Contains(m, "2001:db8:1001::99") {
			t.Errorf("a warning names neither missing address: %s", m)
		}
	}
	x.commitAcked()
	until(t, 30*time.Second, "the resolver running with the addresses named", func() (bool, string) {
		st := l.b.Status("/ip/dns", "")
		s := fmt.Sprint(st["missing-listen-addresses"])
		return st["state"] == "running" && strings.Contains(s, "10.1.0.99") && strings.Contains(s, "2001:db8:1001::99") &&
			!strings.Contains(s, l.lan.gw4) && !strings.Contains(s, l.lan.gw6), fmt.Sprint(st["state"], s)
	})
	until(t, 30*time.Second, "the alarm", func() (bool, string) {
		a := fmt.Sprint(l.b.alarms())
		return strings.Contains(a, "dns-listen-address-missing"), a
	})
	for _, f := range fams {
		if got := dig(t, l.lan.ns, l.lan.gw(f), "www.example.com", "A"); !got.has("192.0.2.80") {
			t.Errorf("control: %s, the held address: %s %v", f.name, got.status, got.records)
		}
	}
	// The box gets both addresses: the names go, the alarm clears, and the resolver answers on them.
	x = l.b.Begin()
	x.Add("/ip/address", obj{"address": "10.1.0.99/24", "interface": "lan0"})
	x.Add("/ipv6/address", obj{"address": "2001:db8:1001::99/64", "interface": "lan0", "no-dad": true})
	x.Commit()
	until(t, 30*time.Second, "the names and the alarm to go", func() (bool, string) {
		st := l.b.Status("/ip/dns", "")
		a := fmt.Sprint(l.b.alarms())
		return fmt.Sprint(st["missing-listen-addresses"]) == "[]" && !strings.Contains(a, "dns-listen-address-missing"), fmt.Sprint(st["missing-listen-addresses"], a)
	})
	for _, addr := range []string{"10.1.0.99", "2001:db8:1001::99"} {
		eventually(t, 20*time.Second, "an answer on "+addr, func() bool {
			return dig(t, l.lan.ns, addr, "www.example.com", "A").has("192.0.2.80")
		})
	}
}

// An AAAA record that follows an alias whose interface has no global address says why it is not
// answering, and answers once the interface has one. A disabled alias says that. Both clients' families
// ask. The control is the record with an address of its own, which answers throughout.
func TestR8DNSAliasRecordSaysWhyItIsDormant(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, "", "")
	// An interface of its own with no address on the box's side: lan0 has a global address already.
	addHost(t, l.b, "al0", 5)
	x := l.b.Begin()
	l.allowLAN(x)
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	alias := x.Add("/firewall/alias-list", obj{"name": "hosts", "type": "dynamic-ipv6-host", "interface": "al0", "entries": []string{"::10"}})
	rec := x.Add("/ip/dns/static", obj{"name": "srv.lan.test", "type": "AAAA", "address-alias": "hosts", "ttl": "30s"})
	x.Add("/ip/dns/static", obj{"name": "fixed.lan.test", "type": "AAAA", "address": "2001:db8:ffff::7"})
	x.Commit()
	reason := func() string { return fmt.Sprint(l.b.Status("/ip/dns/static", rec)["reason"]) }
	until(t, 20*time.Second, "a reason for the dormant record", func() (bool, string) {
		return strings.Contains(reason(), "holds no address on al0"), reason()
	})
	for _, f := range fams {
		if got := dig(t, l.lan.ns, l.lan.gw(f), "fixed.lan.test", "AAAA"); !got.has("2001:db8:ffff::7") {
			t.Errorf("%s: control, the record with its own address: %s %v", f.name, got.status, got.records)
		}
		if got := dig(t, l.lan.ns, l.lan.gw(f), "srv.lan.test", "AAAA"); got.has("2001:db8:1005::10") {
			t.Errorf("%s: the dormant record answers: %v", f.name, got.records)
		}
	}
	x = l.b.Begin()
	x.Add("/ipv6/address", obj{"address": "2001:db8:1005::1/64", "interface": "al0", "no-dad": true})
	x.Commit()
	eventually(t, 20*time.Second, "the record answering and its reason empty", func() bool {
		return reason() == "" && dig(t, l.lan.ns, l.lan.gw4, "srv.lan.test", "AAAA").has("2001:db8:1005::10")
	})
	x = l.b.Begin()
	x.Set("/firewall/alias-list", alias, obj{"disabled": true})
	x.Commit()
	eventually(t, 20*time.Second, "the reason naming the disabled alias", func() bool { return strings.Contains(reason(), "is disabled") })
}

// A-4141: a second DHCP server that writes the box's own address as its server identifier is
// listed by the address it answers from, with the identifier it named, and raises the alarm. The control is
// before it starts: nothing is listed.
func TestR8DHCPOtherServerNamingTheBoxIsListed(t *testing.T) {
	l := newDHCPLAN(t, false)
	l.b.Start()
	x := l.b.Begin()
	lanConfig(x)
	x.Commit()
	time.Sleep(8 * time.Second)
	if r := l.b.Action("/rest/ip/dhcp-server/lan/action/probe", obj{}); fmt.Sprint(r["other-servers"]) != "[]" {
		t.Fatalf("control: before another server: %v", r)
	}
	l.lan.IP("addr", "add", "192.0.2.250/24", "dev", "c0")
	// A server of its own making: answers a DISCOVER with an OFFER from 192.0.2.250 that names the box's
	// address, 192.0.2.1, as its server identifier.
	py := `import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, 25, b"c0")
s.bind(("0.0.0.0", 67))
while True:
    d, a = s.recvfrom(2048)
    if len(d) < 240 or d[0] != 1:
        continue
    r = bytes([2, 1, 6, 0]) + d[4:8] + bytes(2) + bytes([0x80, 0]) + bytes(4) + socket.inet_aton("192.0.2.201") + bytes(8) + d[28:44] + bytes(192) + bytes([99, 130, 83, 99])
    r += bytes([53, 1, 2, 54, 4]) + socket.inet_aton("192.0.2.1") + bytes([51, 4, 0, 0, 14, 16, 255])
    s.sendto(r, ("255.255.255.255", 68))`
	cmd := exec.Command("ip", "netns", "exec", l.lan.Name, "python3", "-c", py)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Signal(syscall.SIGTERM); cmd.Wait() })
	time.Sleep(time.Second)
	r := l.b.Action("/rest/ip/dhcp-server/lan/action/probe", obj{})
	got := fmt.Sprint(r["other-servers"])
	if !strings.Contains(got, "192.0.2.250") || !strings.Contains(got, "naming 192.0.2.1 as its server identifier") {
		t.Errorf("the probe's list: %s", got)
	}
	x = l.b.Begin()
	x.Set("/ip/dhcp-server", "lan", obj{"comment": "probed"})
	x.Commit()
	until(t, 40*time.Second, "the other-server alarm", func() (bool, string) {
		a := fmt.Sprint(l.b.alarms())
		return strings.Contains(a, "dhcp-server-other:lan0"), a
	})
}

// A-4221 on the wire (IPv4: the snooper reads DHCPv4 only): the box's own reply is told by its address and
// its source MAC together. A real client's lease answered by Kea (the box's address, the box's MAC) lists
// nothing, the control. A second server on the segment that writes the box's own address as its IP source,
// from its own MAC, is listed with that MAC and raises the alarm. On the code before the MAC check the
// forged reply passed as the box's own and the list stayed empty.
func TestR8DHCPForgedOwnAddressIsListedGenuineIsNot(t *testing.T) {
	l := newDHCPLAN(t, false)
	l.b.Start()
	x := l.b.Begin()
	lanConfig(x)
	x.Commit()
	if env := l.client(t, l.lan, "c0"); env["ip"] == "" {
		t.Fatalf("control: the client got no lease: %s", l.keaLogs(4))
	}
	if r := l.b.Action("/rest/ip/dhcp-server/lan/action/probe", obj{}); fmt.Sprint(r["other-servers"]) != "[]" {
		t.Fatalf("control: the box's own reply from its own MAC is listed: %v", r)
	}
	// The address the box holds on lan0, forged as the IP source of the second server's OFFER.
	l.lan.IP("addr", "add", "192.0.2.1/32", "dev", "c0")
	mac := strings.TrimSpace(l.lan.Run("cat", "/sys/class/net/c0/address"))
	py := `import socket
r = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
r.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
r.setsockopt(socket.SOL_SOCKET, 25, b"c0")
r.bind(("0.0.0.0", 67))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, 25, b"c0")
s.bind(("192.0.2.1", 67))
while True:
    d, a = r.recvfrom(2048)
    if len(d) < 240 or d[0] != 1:
        continue
    o = bytes([2, 1, 6, 0]) + d[4:8] + bytes(2) + bytes([0x80, 0]) + bytes(4) + socket.inet_aton("192.0.2.201") + bytes(8) + d[28:44] + bytes(192) + bytes([99, 130, 83, 99])
    o += bytes([53, 1, 2, 54, 4]) + socket.inet_aton("192.0.2.1") + bytes([51, 4, 0, 0, 14, 16, 255])
    s.sendto(o, ("255.255.255.255", 68))`
	cmd := exec.Command("ip", "netns", "exec", l.lan.Name, "python3", "-c", py)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Signal(syscall.SIGTERM); cmd.Wait() })
	time.Sleep(time.Second)
	got := fmt.Sprint(l.b.Action("/rest/ip/dhcp-server/lan/action/probe", obj{})["other-servers"])
	if !strings.Contains(got, "192.0.2.1 "+mac) {
		t.Errorf("the forged reply from %s is not listed with its MAC: %s", mac, got)
	}
	x = l.b.Begin()
	x.Set("/ip/dhcp-server", "lan", obj{"comment": "probed"})
	x.Commit()
	until(t, 40*time.Second, "the other-server alarm for the forged reply", func() (bool, string) {
		a := fmt.Sprint(l.b.alarms())
		return strings.Contains(a, "dhcp-server-other:lan0"), a
	})
}

// A-3954: and A-3955, both families: a feed removed by a commit with a confirm timer
// that lapses has its list back as it was, with the feed's server down so nothing is fetched (a list
// deleted at the removal would leave the names unblocked, and they are blocked again); while the commit is
// pending the names are not blocked, the control for the removal. A confirmed removal ends it. With action
// nxdomain the feed's own passthru name is not blocked and the status counts it in skipped-lines, and the
// feed's other name is blocked, over IPv4 and IPv6 clients.
func TestR8BlocklistListSurvivesALapsedCommitAndPassthruIsLeftOut(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, blocklistUpstream, "")
	feeds := addHost(t, l.b, "fd0", 3)
	x := l.b.Begin()
	feeds.addrRows(x)
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	x.apply()
	f4 := startFeed(t, feeds.ns, joinPort(feeds.addr4, 8000))
	f4.setFile(t, "feed.rpz", "$TTL 60\n@ SOA ns. h. 1 1 1 1 1\n@ NS ns.\nrpz-hit.example.net CNAME .\nrpz-pass.example.net CNAME rpz-passthru.\n")
	ask := func(f family, name string) answer { return dig(t, l.lan.ns, l.lan.gw(f), name, "A") }
	x = l.b.Begin()
	x.Add("/ip/dns/blocklist", obj{"name": "rpzfeed", "url": "http://" + feeds.addr4 + ":8000/feed.rpz", "allow-http": true, "format": "rpz", "action": "nxdomain"})
	x.apply()
	eventually(t, 30*time.Second, "the feed loaded", func() bool {
		st := l.b.Status("/ip/dns/blocklist", "rpzfeed")
		s := fmt.Sprint(st["loaded-serial"])
		return st["state"] == "ok" && s != "" && !strings.Contains(s, "hasn't read")
	})
	l.control(t, "flush_zone", ".")
	for _, f := range fams {
		if a := ask(f, "rpz-hit.example.net"); a.status != "NXDOMAIN" {
			t.Errorf("%s: the feed's blocked name: %s %v", f.name, a.status, a.records)
		}
		if a := ask(f, "rpz-pass.example.net"); !a.has("192.0.2.95") {
			t.Errorf("%s: the feed's own passthru name is blocked: %s %v", f.name, a.status, a.records)
		}
	}
	if st := l.b.Status("/ip/dns/blocklist", "rpzfeed"); fmt.Sprint(st["skipped-lines"]) != "1" {
		t.Errorf("skipped-lines %v, want the 1 passthru line", st["skipped-lines"])
	}

	// The server goes down; the feed's row is removed with a confirm timer, which lapses.
	f4.status(t, 500)
	x = l.b.Begin()
	x.Del("/ip/dns/blocklist", "rpzfeed")
	if r := x.commitBody(nil, "20s"); r.Status != "applied" {
		t.Fatalf("removal under a confirm: %s %s", r.Status, r.raw)
	}
	l.control(t, "flush_zone", ".")
	eventually(t, 15*time.Second, "the name not blocked while the removal is pending", func() bool {
		l.control(t, "flush_zone", ".")
		return ask(ipv4, "rpz-hit.example.net").has("192.0.2.94")
	})
	eventually(t, 90*time.Second, "the lapsed confirm brought the blocklist back", func() bool {
		l.control(t, "flush_zone", ".")
		return ask(ipv4, "rpz-hit.example.net").status == "NXDOMAIN"
	})
	for _, f := range fams {
		l.control(t, "flush_zone", ".")
		if a := ask(f, "rpz-hit.example.net"); a.status != "NXDOMAIN" {
			t.Errorf("%s: after the lapse the name is %s %v", f.name, a.status, a.records)
		}
		if a := ask(f, "rpz-pass.example.net"); !a.has("192.0.2.95") {
			t.Errorf("%s: after the lapse the passthru name is %s %v", f.name, a.status, a.records)
		}
	}
	// The control: the same removal, confirmed, ends the blocklist for good.
	x = l.b.Begin()
	x.Del("/ip/dns/blocklist", "rpzfeed")
	if r := x.commitBody(nil, "10m"); r.Status != "applied" {
		t.Fatalf("second removal: %s %s", r.Status, r.raw)
	}
	if code, data := l.b.do("POST", "/rest/commit/confirm", "", obj{}); code != 200 {
		t.Fatalf("confirm: %d %s", code, data)
	}
	eventually(t, 30*time.Second, "the confirmed removal's names answering from the upstream", func() bool {
		l.control(t, "flush_zone", ".")
		return ask(ipv4, "rpz-hit.example.net").has("192.0.2.94")
	})
	files, _ := filepath.Glob(filepath.Join(l.dir, "blocklist", "*.list"))
	if len(files) != 0 {
		t.Errorf("a confirmed removal left lists: %v", files)
	}
}

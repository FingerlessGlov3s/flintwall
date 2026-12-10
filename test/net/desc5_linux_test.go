//go:build linux

package nettest

// Help texts traced to the kernel: what management-src-alias, hairpin, record-connections and the
// conntrack stats-error counter really do, read from traffic, nft, conntrack and the connection log
// (A-2640 to A-2643). Each check that something is refused has a control that passes.

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Unset, management-src-alias lets in any source that arrives on the zone's interfaces, not only
// the zone's own subnet. Set, it narrows the built-in management access only: a rule of the
// operator's own to the box still lets in whoever it says (A-2640).
func TestManagementSourceAliasTraced(t *testing.T) {
	z := newThreeZones(t)
	far := map[int]string{4: "198.51.100.7", 6: "2001:db8:5170::7"}
	x := z.b.Begin()
	x.Set("/firewall/zone", "LAN", obj{"management": []string{"ssh"}})
	for _, f := range fams {
		// A source from beyond the LAN host, routed through it: in the zone, not in its subnet.
		z.lan.ns.IP(f.flag, "addr", "add", far[f.v]+f.pick("/32", "/128"), "dev", "e0")
		x.Add(f.route(), obj{"dst-address": far[f.v] + f.pick("/32", "/128"), "gateway": []string{z.lan.addr(f)}})
	}
	x.apply()
	for _, f := range fams {
		serve(t, z.b.NS, "tcp", joinPort(z.lan.gw(f), 22), "ssh")
		serve(t, z.b.NS, "tcp", joinPort(z.wan.gw(f), 22), "ssh")
	}
	for _, f := range fams {
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.lan.gw(f), 22), "ssh", "unset, the zone's own host, "+f.name)
		if got := ask(t, z.lan.ns, "tcp", joinPort(z.lan.gw(f), 22), far[f.v], 0); got != "ssh" {
			t.Errorf("unset, %s: a source outside the zone's subnet that arrives on its interface got %q, wanted ssh: unset is any source on the zone's interfaces", f.name, got)
		}
		wantNoAnswer(t, z.wan.ns, "tcp", joinPort(z.wan.gw(f), 22), "a zone with no management, "+f.name)
	}

	x = z.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "admins", "type": "host", "entries": []string{z.lan.addr4, z.lan.addr6}})
	x.Set("/firewall/zone", "LAN", obj{"management-src-alias": "admins"})
	x.apply()
	z.b.NS.Try("conntrack", "-F")
	for _, f := range fams {
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.lan.gw(f), 22), "ssh", "set, a source in the alias, "+f.name)
		if got := ask(t, z.lan.ns, "tcp", joinPort(z.lan.gw(f), 22), far[f.v], 0); got != "" {
			t.Errorf("set, %s: a source not in the alias got %q", f.name, got)
		}
	}

	// The alias narrows the built-in access only: an accept rule to the box still lets in anyone.
	x = z.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "self", "protocol": []string{"tcp"}, "dst-port": []string{"22"}, "name": "own-ssh"})
	x.apply()
	z.b.NS.Try("conntrack", "-F")
	for _, f := range fams {
		if got := ask(t, z.lan.ns, "tcp", joinPort(z.lan.gw(f), 22), far[f.v], 0); got != "ssh" {
			t.Errorf("set, with a rule of one's own, %s: a source not in the alias got %q, wanted ssh: the alias doesn't limit rules", f.name, got)
		}
	}
}

// hairpinLab is a client and a server on one subnet behind the box, as a hairpin really is: the LAN
// host's cable goes through a bridge in its namespace, with the server on the bridge too.
type hairpinLab struct {
	b             *Box
	lan, wan, dmz *fwHost
	srv           *NS
	srvAddr       map[int]string
	pub           map[int]string
}

func newHairpinLab(t *testing.T) *hairpinLab {
	t.Helper()
	b := newFWBox(t, "fw")
	lan, wan, dmz := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2), addHost(t, b, "dmz0", 3)
	srv := newNS(t, "hpsrv")
	veth(t, lan.ns, "e1", srv, "e0")
	lan.ns.IP("link", "add", "br0", "type", "bridge", "forward_delay", "0")
	lan.ns.IP("link", "set", "e0", "master", "br0")
	lan.ns.IP("link", "set", "e1", "master", "br0")
	lan.ns.IP("link", "set", "br0", "up")
	lan.ns.IP("addr", "flush", "dev", "e0")
	lan.ns.IP("addr", "add", lan.addr4+"/24", "dev", "br0")
	lan.ns.IP("-6", "addr", "add", lan.addr6+"/64", "dev", "br0", "nodad")
	lan.ns.IP("route", "replace", "default", "via", lan.gw4)
	lan.ns.IP("-6", "route", "replace", "default", "via", lan.gw6)
	h := &hairpinLab{b: b, lan: lan, wan: wan, dmz: dmz, srv: srv,
		srvAddr: map[int]string{4: "10.1.0.3", 6: "2001:db8:1001::3"},
		pub:     map[int]string{4: "203.0.113.10", 6: "2001:db8:113::10"}}
	srv.IP("addr", "add", h.srvAddr[4]+"/24", "dev", "e0")
	srv.IP("-6", "addr", "add", h.srvAddr[6]+"/64", "dev", "e0", "nodad")
	srv.IP("route", "add", "default", "via", lan.gw4)
	srv.IP("-6", "route", "add", "default", "via", lan.gw6)
	for _, f := range fams {
		serve(t, srv, "tcp", joinPort(h.srvAddr[f.v], 8080), "hpsrv")
		wan.ns.IP(f.flag, "route", "add", h.pub[f.v]+f.pick("/32", "/128"), "via", wan.gw(f))
	}
	b.Start()
	x := b.Begin()
	for _, hh := range []*fwHost{lan, wan, dmz} {
		hh.addrRows(x)
	}
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/zone", obj{"name": "DMZ", "interfaces": []string{"dmz0"}})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "LAN", "default-action": "accept"})
	x.Add("/firewall/policy", obj{"from": "DMZ", "to": "LAN", "default-action": "accept"})
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "protocol": []string{"tcp"}, "dst-port": []string{"8080"}, "name": "fwd-in"})
	for _, f := range fams {
		x.Add("/ipv6/address", obj{"address": h.pub[f.v] + f.pick("/32", "/128"), "interface": "lo", "no-dad": f.v == 6})
	}
	x.apply()
	return h
}

// forward is the port forward's row, with or without in-interface.
func (h *hairpinLab) forward(f family, hairpin string, inIface bool) obj {
	r := obj{"family": f.name, "action": "dest-nat", "dst-address": []string{h.pub[f.v]}, "protocol": []string{"tcp"}, "dst-port": []string{"8080"},
		"to-addresses": h.srvAddr[f.v], "hairpin": hairpin, "name": "fwd-" + f.name}
	if inIface {
		r["in-interface"] = "wan0"
	}
	return r
}

// hairpin=auto: hosts in the zone the forward's target is in reach it through the public address,
// and the server sees the box's address. Hosts in other zones don't. off, with in-interface set,
// is no forward from the inside; off with no in-interface or in-zone translates the inside's
// traffic all the same, and on one subnet the server's reply skips the box, so the connection
// fails (A-2641).
func TestHairpinTraced(t *testing.T) {
	h := newHairpinLab(t)
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			pub := joinPort(h.pub[f.v], 8080)
			x := h.b.Begin()
			row := x.Add("/firewall/nat", h.forward(f, "no", true))
			x.apply()
			h.b.NS.Try("conntrack", "-F")
			wantAnswer(t, h.wan.ns, "tcp", pub, "hpsrv", "control: the forward from outside")
			wantNoAnswer(t, h.lan.ns, "tcp", pub, "hairpin=no, from the inside")

			x = h.b.Begin()
			x.Set("/firewall/nat", row, obj{"hairpin": "auto"})
			x.apply()
			h.b.NS.Try("conntrack", "-F")
			wantAnswer(t, h.lan.ns, "tcp", pub, "hpsrv", "hairpin=auto, from the inside")
			// The kernel's own record: the reply comes back to the box, so the server saw the box.
			var seen []string
			for _, l := range ctEntries(h.b.NS, f, "dport=8080") {
				if strings.Contains(l, "src="+h.lan.addr(f)+" ") {
					seen = append(seen, l)
				}
			}
			if len(seen) == 0 || !strings.Contains(seen[0], "src="+h.srvAddr[f.v]+" dst="+h.lan.gw(f)+" ") {
				t.Errorf("hairpin=auto: the server should have answered the box's %s, as its source was rewritten: %v", h.lan.gw(f), seen)
			}
			wantAnswer(t, h.dmz.ns, "tcp", joinPort(h.srvAddr[f.v], 8080), "hpsrv", "control: DMZ reaches the server directly")
			wantNoAnswer(t, h.dmz.ns, "tcp", pub, "hairpin=auto, from another zone")

			// No in-interface, hairpin off: translated all the same, and the reply skips the box.
			x = h.b.Begin()
			x.Del("/firewall/nat", row)
			row = x.Add("/firewall/nat", h.forward(f, "no", false))
			x.apply()
			h.b.NS.Try("conntrack", "-F")
			wantAnswer(t, h.wan.ns, "tcp", pub, "hpsrv", "control: no in-interface, from outside")
			wantNoAnswer(t, h.lan.ns, "tcp", pub, "no in-interface, hairpin=no, from the inside")
			var translated []string
			for _, l := range ctEntries(h.b.NS, f, "dport=8080") {
				if strings.Contains(l, "src="+h.lan.addr(f)+" ") && strings.Contains(l, "src="+h.srvAddr[f.v]+" dst="+h.lan.addr(f)+" ") {
					translated = append(translated, l)
				}
			}
			if len(translated) == 0 {
				t.Errorf("no in-interface, hairpin=no: the inside's connection should have been translated to the server, with its reply to the client itself: %v", ctEntries(h.b.NS, f, "dport=8080"))
			}
			x = h.b.Begin()
			x.Del("/firewall/nat", row)
			x.apply()
		})
	}
}

// record-connections: inherit follows connection-log-send, start and both don't, no records nothing.
// A pair in connection-log-drop-noise has no records of denied connections, but its accepted
// connections are recorded as any other pair's are (A-2662): the denied probe before the pair is
// listed is the positive control, and the accepted connection after it is the other half.
func TestLogConnectionTraced(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	serveAll(t, wan, []int{6001, 6002, 6003, 6004}, nil)
	// Ports 6005 and 6006 have a drop rule and nothing listening: a denied attempt either way.
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	rules := map[int]string{6001: "inherit", 6002: "start", 6003: "both", 6004: "no"}
	for port, mode := range rules {
		x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{strconv.Itoa(port)}, "name": "lc-" + mode, "record-connections": mode})
	}
	for _, p := range []string{"6005", "6006"} {
		x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "action": "drop", "protocol": []string{"tcp"}, "dst-port": []string{p}, "name": "lc-deny-" + p})
	}
	x.Set("/firewall/settings", "", obj{"connection-log-send": "start"})
	x.apply()

	// denied is whether one attempt at a dropped port left a connection-denied record.
	denied := func(f family, port string) bool {
		t.Helper()
		wantNoAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), atoi(port)), "denied port "+port+", "+f.name)
		return recordFor(b, 3*time.Second, map[string]string{"rule": "lc-deny-" + port, "dst": joinPort(wan.addr(f), atoi(port)), "event": "connection-denied"}) != nil
	}

	// count is how many records match, so a check sees only the records its own connection left.
	count := func(m map[string]string) int {
		n := 0
		for _, r := range logRecords(b, "") {
			ok := true
			for k, v := range m {
				if fmt.Sprint(r[k]) != v {
					ok = false
					break
				}
			}
			if ok {
				n++
			}
		}
		return n
	}
	grew := func(m map[string]string, before int, wait time.Duration) bool {
		deadline := time.Now().Add(wait)
		for {
			if count(m) > before {
				return true
			}
			if time.Now().After(deadline) {
				return false
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	// One connection, ended at once, and the new records it left: start, end.
	run := func(f family, port int) (start, end bool) {
		t.Helper()
		ms := map[string]string{"rule": "lc-" + rules[port], "dst": joinPort(wan.addr(f), port), "event": "connection-start"}
		me := map[string]string{"rule": "lc-" + rules[port], "dst": joinPort(wan.addr(f), port), "event": "connection-end"}
		s0, e0 := count(ms), count(me)
		wantAnswer(t, lan.ns, "tcp", joinPort(wan.addr(f), port), "wan0", fmt.Sprintf("port %d, %s", port, f.name))
		time.Sleep(300 * time.Millisecond)
		b.NS.Try("conntrack", "-D", "-f", f.pick("ipv4", "ipv6"), "-p", "tcp", "--dport", strconv.Itoa(port))
		return grew(ms, s0, 3*time.Second), grew(me, e0, 4*time.Second)
	}
	check := func(f family, send string, port int, wantStart, wantEnd bool) {
		t.Helper()
		s, e := run(f, port)
		if s != wantStart || e != wantEnd {
			t.Errorf("%s, connection-log-send=%s, record-connections=%s: start record %v, end record %v; wanted %v, %v", f.name, send, rules[port], s, e, wantStart, wantEnd)
		}
	}
	for _, f := range fams {
		check(f, "start", 6001, true, false)
		check(f, "start", 6002, true, false)
		check(f, "start", 6003, true, true)
		check(f, "start", 6004, false, false)
	}
	y := b.Begin()
	y.Set("/firewall/settings", "", obj{"connection-log-send": "both"})
	y.apply()
	b.NS.Try("conntrack", "-F")
	for _, f := range fams {
		check(f, "both", 6001, true, true)
		check(f, "both", 6002, true, false)
	}
	// Positive control: with the pair not on the list a denied attempt is recorded.
	for _, f := range fams {
		if !denied(f, "6005") {
			t.Errorf("%s: a denied attempt on a pair that is not in connection-log-drop-noise left no record", f.name)
		}
	}
	// The noise list: the denied attempt leaves no record, and the accepted connection that was
	// recorded above still is.
	y = b.Begin()
	y.Set("/firewall/settings", "", obj{"connection-log-drop-noise": []string{"LAN>WAN"}})
	y.apply()
	b.NS.Try("conntrack", "-F")
	for _, f := range fams {
		if denied(f, "6006") {
			t.Errorf("%s: a denied attempt on a pair in connection-log-drop-noise left a record", f.name)
		}
		check(f, "both, with the pair in connection-log-drop-noise", 6003, true, true)
	}
}

// ctErrorStat is the kernel's error counter, summed over CPUs, from conntrack -S itself.
func ctErrorStat(t *testing.T, n *NS) uint64 {
	t.Helper()
	var sum uint64
	for _, m := range regexp.MustCompile(`\berror=(\d+)`).FindAllStringSubmatch(n.Run("conntrack", "-S"), -1) {
		v, _ := strconv.ParseUint(m[1], 10, 64)
		sum += v
	}
	return sum
}

// icmpError is an ICMP or ICMPv6 destination unreachable (port unreachable) from src to dst,
// quoting a UDP packet from qsrc:qsport to qdst:qdport, as the host that got it would send.
func icmpError(src, dst, qsrc, qdst netip.Addr, qsport, qdport uint16) []byte {
	if src.Is4() {
		quoted := ipv4Fragment(qsrc, qdst, 17, 7, 0, false, udpSegment(qsrc, qdst, qsport, qdport, []byte("q")))
		icmp := append([]byte{3, 3, 0, 0, 0, 0, 0, 0}, quoted...)
		binary.BigEndian.PutUint16(icmp[2:], csum(icmp))
		return ipv4Fragment(src, dst, 1, 8, 0, false, icmp)
	}
	quoted := ip6Packet(qsrc, qdst, 17, udpSegment(qsrc, qdst, qsport, qdport, []byte("q")))
	icmp := append([]byte{1, 4, 0, 0, 0, 0, 0, 0}, quoted...)
	l4Sum(src, dst, 58, icmp, 2)
	return ip6Packet(src, dst, 58, icmp)
}

// icmpEcho is an echo request, with its checksum right or broken.
func icmpEcho(src, dst netip.Addr, broken bool) []byte {
	if src.Is4() {
		icmp := []byte{8, 0, 0, 0, 0x12, 0x34, 0, 1, 'p', 'i', 'n', 'g'}
		binary.BigEndian.PutUint16(icmp[2:], csum(icmp))
		if broken {
			icmp[2] ^= 0xff
		}
		return ipv4Fragment(src, dst, 1, 9, 0, false, icmp)
	}
	icmp := []byte{128, 0, 0, 0, 0x12, 0x34, 0, 1, 'p', 'i', 'n', 'g'}
	l4Sum(src, dst, 58, icmp, 2)
	if broken {
		icmp[2] ^= 0xff
	}
	return ip6Packet(src, dst, 58, icmp)
}

// stats-error counts ICMP and ICMPv6 that conntrack's error check turned away: an error quoting no
// tracked connection, and a bad checksum, whatever the type. An error quoting a real connection and
// a good echo are not counted. The product's status is the kernel's own count (A-2643).
func TestConntrackErrorCounterTraced(t *testing.T) {
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "default-action": "accept"})
	x.Add("/firewall/policy", obj{"from": "WAN", "to": "LAN", "default-action": "accept"})
	x.apply()
	delta := func(what string, send func()) uint64 {
		t.Helper()
		before := ctErrorStat(t, b.NS)
		send()
		time.Sleep(500 * time.Millisecond)
		got := ctErrorStat(t, b.NS) - before
		t.Logf("%s: error counter +%d", what, got)
		return got
	}
	for _, f := range fams {
		l, _ := netip.ParseAddr(lan.addr(f))
		w, _ := netip.ParseAddr(wan.addr(f))
		sport := uint16(40000 + f.v)
		// A real connection for the matching error to quote, and the kernel's word that it's there.
		udp := udpSegment(l, w, sport, 33333, []byte("hello"))
		if f.v == 4 {
			sendRaw(t, lan.ns, ipv4Fragment(l, w, 17, 5, 0, false, udp))
		} else {
			sendRaw(t, lan.ns, ip6Packet(l, w, 17, udp))
		}
		time.Sleep(300 * time.Millisecond)
		if len(ctEntries(b.NS, f, fmt.Sprintf("sport=%d", sport))) == 0 {
			t.Fatalf("%s: the UDP flow the error quotes isn't tracked, so the control means nothing", f.name)
		}
		if d := delta(f.name+", an error quoting a tracked connection", func() { sendRaw(t, wan.ns, icmpError(w, l, l, w, sport, 33333)) }); d != 0 {
			t.Errorf("%s: an error quoting a tracked connection moved the counter by %d", f.name, d)
		}
		if d := delta(f.name+", a good echo", func() { sendRaw(t, wan.ns, icmpEcho(w, l, false)) }); d != 0 {
			t.Errorf("%s: a good echo request moved the counter by %d", f.name, d)
		}
		if d := delta(f.name+", an error quoting no connection", func() { sendRaw(t, wan.ns, icmpError(w, l, l, w, sport+100, 33333)) }); d < 1 {
			t.Errorf("%s: an error quoting no tracked connection didn't count", f.name)
		}
		if d := delta(f.name+", an echo with a bad checksum", func() { sendRaw(t, wan.ns, icmpEcho(w, l, true)) }); d < 1 {
			t.Errorf("%s: an echo with a bad checksum didn't count", f.name)
		}
	}
	// The status field is the kernel's count, read between two readings of it.
	k1 := ctErrorStat(t, b.NS)
	got := uint64(num(b.Status("/firewall/conntrack", "")["stats-error"]))
	k2 := ctErrorStat(t, b.NS)
	if got < k1 || got > k2 || k1 == 0 {
		t.Errorf("stats-error is %d; the kernel says %d then %d", got, k1, k2)
	}
}

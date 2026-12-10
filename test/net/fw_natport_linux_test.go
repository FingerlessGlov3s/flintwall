//go:build linux

package nettest

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// natLab is a LAN host with many addresses, so each can be a client, and a WAN host with many, so
// each can be a destination, answering UDP on port 6000. The NAT pools are routed to the box by the
// far side's default route, as an ISP's would be.
type natLab struct {
	b        *Box
	lan, wan *fwHost
}

func (l *natLab) client(f family, i int) string {
	return f.pick(fmt.Sprintf("10.1.0.%d", 10+i), fmt.Sprintf("2001:db8:1001::%x", 0x10+i))
}

func (l *natLab) dest(f family, i int) string {
	return f.pick(fmt.Sprintf("10.2.0.%d", 10+i), fmt.Sprintf("2001:db8:1002::%x", 0x10+i))
}

func newNATLab(t *testing.T) *natLab {
	t.Helper()
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	l := &natLab{b, lan, wan}
	var dests []string
	for i := 0; i < 8; i++ {
		for _, f := range fams {
			lan.ns.IP(f.flag, "addr", "add", l.client(f, i)+f.pick("/24", "/64"), "dev", "e0", f.pick("noprefixroute", "nodad"))
			wan.ns.IP(f.flag, "addr", "add", l.dest(f, i)+f.pick("/24", "/64"), "dev", "e0", f.pick("noprefixroute", "nodad"))
			dests = append(dests, l.dest(f, i))
		}
	}
	serveMany(t, wan.ns, "far", dests, nil, []int{6000})
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
	x.apply()
	return l
}

// natSeen is one UDP exchange from a client address and port to a destination, and what the far end
// saw it come from, read from a capture there. The reply has to come back, or the address used is one
// replies can't reach, so that's a failure here.
func (l *natLab) natSeen(t *testing.T, f family, from string, sport int, to string) netip.AddrPort {
	t.Helper()
	stop := capText(t, l.wan.ns, "e0", fmt.Sprintf("udp and dst port 6000 and dst host %s", to))
	got := ask(t, l.lan.ns, "udp", joinPort(to, 6000), joinPort(from, sport), 0)
	text := stop()
	if got != "far" {
		t.Errorf("%s: no reply to %s:%d by way of NAT, so its address can't take replies", f.name, from, sport)
	}
	for _, m := range seenRE.FindAllStringSubmatch(text, -1) {
		a, err := netip.ParseAddr(m[1])
		p, _ := strconv.Atoi(m[2])
		if err == nil && m[3] == to {
			return netip.AddrPortFrom(a, uint16(p))
		}
	}
	t.Fatalf("%s: the far end saw nothing from %s:%d:\n%s", f.name, from, sport, text)
	return netip.AddrPort{}
}

var seenRE = regexp.MustCompile(`([0-9a-f.:]+)\.(\d+) > ([0-9a-f.:]+)\.6000:`)

// ctReplyPort reads conntrack for one client's connection: the port replies go to, which is the port
// the far side sees.
func ctReplyPort(t *testing.T, b *Box, f family, client string, sport int) int {
	t.Helper()
	want, _ := netip.ParseAddr(client)
	for _, l := range ctEntries(b.NS, f, "dport=6000") {
		var srcs, ports []string
		for _, w := range strings.Fields(l) {
			if v, ok := strings.CutPrefix(w, "src="); ok {
				srcs = append(srcs, v)
			}
			if v, ok := strings.CutPrefix(w, "dport="); ok {
				ports = append(ports, v)
			}
		}
		if len(srcs) < 2 || len(ports) < 2 || !strings.Contains(l, fmt.Sprintf("sport=%d ", sport)) {
			continue
		}
		if a, err := netip.ParseAddr(srcs[0]); err == nil && a == want {
			n, _ := strconv.Atoi(ports[1])
			return n
		}
	}
	t.Errorf("%s: no conntrack entry for %s:%d", f.name, client, sport)
	return 0
}

// T-NAT-3 and A-110, on both families, read from conntrack and a capture at the far end, against what
// firewall.md measured: the kernel keeps a port unless it clashes, random changes every port, a range
// or a CIDR spreads clients by a hash of client and destination, or of the client alone with persistent.
func TestNATPortsAndRanges(t *testing.T) {
	l := newNATLab(t)
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) { natPortsOn(t, l, f) })
	}
}

func natPortsOn(t *testing.T, l *natLab, f family) {
	pool := func(s string) string { return f.pick("203.0.113."+s, "2001:db8:ff00::"+s) }
	use := func(fields obj) string {
		t.Helper()
		x := l.b.Begin()
		for _, r := range l.b.Rows("/rest/firewall/nat") {
			x.Del("/firewall/nat", strv(r, "id"))
		}
		fields["family"], fields["out-interface"] = f.name, "wan0"
		id := x.Add("/firewall/nat", fields)
		if r := x.commitAcked(); r.Status != "applied" {
			t.Fatalf("%v: %s", fields, r)
		}
		l.b.NS.Try("conntrack", "-F")
		return id
	}
	portsChanged := func(id string, want int) {
		t.Helper()
		got := 0
		eventually(t, 3*time.Second, "ports-changed", func() bool {
			got = num(l.b.Status("/firewall/nat", id)["ports-changed"])
			return got >= want
		})
		if got != want {
			t.Errorf("ports-changed is %d, wanted %d", got, want)
		}
	}
	dst := l.dest(f, 0)
	// static-port=yes, the default, on source NAT to one address and on masquerade.
	for _, c := range []struct {
		name   string
		fields obj
		addr   string
	}{
		{"source-nat", obj{"action": "source-nat", "to-addresses": pool("1")}, pool("1")},
		{"masquerade", obj{"action": "masquerade"}, l.wan.gw(f)},
	} {
		id := use(c.fields)
		a := l.natSeen(t, f, l.client(f, 0), 40001, dst)
		if a.Addr().String() != c.addr || a.Port() != 40001 {
			t.Errorf("%s, %s: the first client's port should be kept: the far end saw %s", f.name, c.name, a)
		}
		if p := ctReplyPort(t, l.b, f, l.client(f, 0), 40001); p != 40001 {
			t.Errorf("%s, %s: conntrack has the first client's port as %d", f.name, c.name, p)
		}
		b := l.natSeen(t, f, l.client(f, 1), 40001, dst)
		if b.Addr().String() != c.addr || b.Port() == 40001 {
			t.Errorf("%s, %s: a second client on the same port can't keep it, and the far end saw %s", f.name, c.name, b)
		}
		if p := ctReplyPort(t, l.b, f, l.client(f, 1), 40001); p == 40001 || p != int(b.Port()) {
			t.Errorf("%s, %s: conntrack has the second client's port as %d, and the far end saw %d", f.name, c.name, p, b.Port())
		}
		// The control: a port nobody has is kept, and isn't counted.
		if got := l.natSeen(t, f, l.client(f, 2), 40002, dst); got.Port() != 40002 {
			t.Errorf("%s, %s: a port with no clash was changed: %s", f.name, c.name, got)
		}
		portsChanged(id, 1)
	}
	// static-port=no: every port is random, though none clashes.
	id := use(obj{"action": "masquerade", "static-port": false})
	for i := 0; i < 3; i++ {
		got := l.natSeen(t, f, l.client(f, i), 40011+i, dst)
		if got.Port() == uint16(40011+i) {
			t.Errorf("%s: static-port=no kept port %d", f.name, 40011+i)
		}
	}
	_ = id
	// A range and a CIDR, each with persistent off and on.
	for _, c := range []struct {
		name, to   string
		first, end int
	}{{"a range", pool("1") + "-" + pool("4"), 1, 4}, {"a CIDR", pool("8") + f.pick("/30", "/126"), 8, 11}} {
		in := func(a netip.Addr) bool {
			lo, _ := netip.ParseAddr(pool(strconv.Itoa(c.first)))
			hi, _ := netip.ParseAddr(pool(strconv.Itoa(c.end)))
			if f.v == 6 {
				lo, _ = netip.ParseAddr(pool(strconv.FormatInt(int64(c.first), 16)))
				hi, _ = netip.ParseAddr(pool(strconv.FormatInt(int64(c.end), 16)))
			}
			return !a.Less(lo) && !hi.Less(a)
		}
		for _, persistent := range []bool{false, true} {
			use(obj{"action": "source-nat", "to-addresses": c.to, "persistent": persistent})
			// Clients spread over the addresses, each one of them.
			used := map[netip.Addr]bool{}
			for i := 0; i < 8; i++ {
				a := l.natSeen(t, f, l.client(f, i), 40100, dst).Addr()
				if !in(a) {
					t.Errorf("%s, %s: %s isn't in %s", f.name, c.name, a, c.to)
				}
				used[a] = true
			}
			if len(used) < 2 {
				t.Errorf("%s, %s, persistent=%v: 8 clients all left from %v", f.name, c.name, persistent, used)
			}
			// One client across destinations: one address with persistent, and more without.
			moved := false
			for i := 0; i < 2; i++ {
				per := map[netip.Addr]bool{}
				for d := 0; d < 6; d++ {
					per[l.natSeen(t, f, l.client(f, i), 40200+d, l.dest(f, d)).Addr()] = true
				}
				if persistent && len(per) != 1 {
					t.Errorf("%s, %s: with persistent, client %d left from %v across six destinations", f.name, c.name, i, per)
				}
				moved = moved || len(per) > 1
			}
			if !persistent && !moved {
				t.Errorf("%s, %s: with persistent off, no client moved across six destinations, so the check above can't fail", f.name, c.name)
			}
		}
	}
	// A CIDR with host bits set is refused, saying the prefix it's in. The same prefix written right commits.
	x := l.b.Begin()
	x.Add("/firewall/nat", obj{"family": f.name, "action": "source-nat", "out-interface": "wan0", "to-addresses": pool("9") + f.pick("/30", "/126")})
	r := x.CommitRaw()
	if r.Status == "applied" || !r.hasProblem("E-FW-42", "error") || !strings.Contains(r.String(), pool("8")+f.pick("/30", "/126")) {
		t.Errorf("%s: a CIDR with host bits set: %s", f.name, r)
	}
	if r.Status != "applied" {
		x.Discard()
	}
}

//go:build linux

package nettest

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/compile/nft"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// T-REACH-1, the evidence for fw.Reachability (A-4760): where each connection, interface and socket match
// can be true. Each probe is the compiler's own text for a field's value (nft.MatchProbe, held to the
// compiler by TestProbeTextIsTheCompilers) with a counter, put where a row would sit: in a pair's chain
// just above its first rule (after the implicit rows), or in a chain of a table of the test's own at the
// priority of a NAT or mangle chain. Traffic of every kind goes through, on IPv4 and IPv6, and each probe's
// count is read from the kernel. A "never" probe stays at 0 beside a control at the same place, or the same
// packets one hook earlier, that counts them; a "reach" probe counts more than 0.
//
// Phases: 1, the default pinned pairs; 2, a flow that moved to another pair (its route changed); 3, the
// same with established-pin off; 4, with implicit-established and implicit-invalid-drop off.

type reachLab struct {
	b               *Box
	lan, w1, w2, st *fwHost
	far             map[int]netip.Addr
	r1              string
	anchors         map[string]string // pair chain to the anchor rule's id
	results         []reachResult
	lanMAC          string
}

type reachResult struct {
	phase, where, probe, fam, want string
	got                            int
	ok                             bool
}

// expectations: want is "0", ">0", or "log" (discovery: recorded, not asserted).
type reachProbe struct {
	where, key, extra, want string
}

const probeTable = "fwprobe"

func newReachLab(t *testing.T) *reachLab {
	t.Helper()
	b := newFWBox(t, "fw")
	l := &reachLab{b: b, anchors: map[string]string{}}
	l.lan, l.w1, l.w2, l.st = addHost(t, b, "lan0", 1), addHost(t, b, "wan1", 2), addHost(t, b, "wan2", 3), addHost(t, b, "st0", 4)
	l.far = map[int]netip.Addr{4: netip.MustParseAddr("198.51.100.77"), 6: netip.MustParseAddr("2001:db8:77::77")}
	for _, h := range []*fwHost{l.w1, l.w2} {
		h.ns.IP("addr", "add", l.far[4].String()+"/32", "dev", "lo")
		h.ns.IP("-6", "addr", "add", l.far[6].String()+"/128", "dev", "lo")
		serveMany(t, h.ns, h.name, []string{l.far[4].String(), l.far[6].String()}, []int{443}, []int{53})
	}
	serveAll(t, l.lan, []int{6001}, nil)
	l.lanMAC = strings.TrimSpace(l.lan.ns.Run("cat", "/sys/class/net/e0/address"))
	b.Start()
	x := b.Begin()
	for _, h := range []*fwHost{l.lan, l.w1, l.w2, l.st} {
		h.addrRows(x)
	}
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "W1", "interfaces": []string{"wan1"}})
	x.Add("/firewall/zone", obj{"name": "W2", "interfaces": []string{"wan2"}})
	x.Add("/firewall/zone", obj{"name": "ST", "interfaces": []string{"st0"}})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "ST", "tracking": "stateless", "default-action": "accept"})
	x.Add("/firewall/policy", obj{"from": "ST", "to": "LAN", "tracking": "stateless", "default-action": "accept"})
	// A track=no rule first, so every anchor is below one: untracked traffic never reaches it.
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "W1", "protocol": []string{"udp"}, "dst-port": []string{"123"}, "track": "no", "name": "ntp"})
	// The anchors: a drop of traffic that never comes, first in each pair, so a probe above it is where a
	// row's match would be.
	for _, p := range [][2]string{{"LAN", "W1"}, {"LAN", "W2"}, {"W1", "LAN"}, {"W2", "LAN"}, {"LAN", "self"}, {"self", "LAN"}, {"LAN", "ST"}} {
		id := x.Add("/firewall/rule", obj{"from": p[0], "to": p[1], "dst-address": []string{"192.0.2.250", "2001:db8:ffff::250"}, "action": "drop", "name": "anchor-" + strings.ToLower(p[0]+"-"+p[1])})
		l.anchors[nft.PairChain(fw.Pair{From: p[0], To: p[1]})] = id
	}
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "W1", "name": "out1"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "W2", "name": "out2"})
	x.Add("/firewall/rule", obj{"from": "W1", "to": "LAN", "protocol": []string{"tcp"}, "dst-port": []string{"6001"}, "name": "fwd"})
	x.Add("/firewall/rule", obj{"from": "W2", "to": "LAN", "protocol": []string{"udp"}, "src-port": []string{"53"}, "name": "answers"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "self", "name": "tobox"})
	// Source NAT to an address no WAN holds: a flow moved to W2 with W1's own address as its source would be
	// dropped there, as one WAN may not send from another's addresses (A-1751), and the reply never seen.
	x.Add("/firewall/nat", obj{"action": "source-nat", "family": "ipv4", "out-interface": "wan1", "to-addresses": "203.0.113.9", "name": "snat4"})
	x.Add("/firewall/nat", obj{"action": "source-nat", "family": "ipv6", "out-interface": "wan1", "to-addresses": "2001:db8:fff::9", "name": "snat6"})
	for _, f := range fams {
		x.Add("/firewall/nat", obj{"action": "dest-nat", "family": f.name, "in-interface": "wan1", "dst-address": []string{l.w1.gw(f)}, "protocol": []string{"tcp"}, "dst-port": []string{"8080"},
			"to-addresses": l.lan.addr(f), "to-ports": "6001", "name": "dnat" + f.pick("4", "6")})
		x.Add("/firewall/nat", obj{"action": "redirect", "family": f.name, "in-interface": "lan0", "dst-address": []string{l.far[f.v].String()}, "protocol": []string{"udp"}, "dst-port": []string{"5353"}, "to-ports": "5354", "name": "redir" + f.pick("4", "6")})
		x.Add(f.route(), obj{"dst-address": l.far[f.v].String() + f.pick("/32", "/128"), "gateway": []string{l.w2.addr(f)}, "distance": 2})
	}
	r4 := x.Add("/ip/route", obj{"dst-address": l.far[4].String() + "/32", "gateway": []string{l.w1.addr(ipv4)}, "distance": 1})
	r6 := x.Add("/ipv6/route", obj{"dst-address": l.far[6].String() + "/128", "gateway": []string{l.w1.addr(ipv6)}, "distance": 1})
	l.r1 = r4 + "," + r6
	x.apply()
	// A socket on the box itself, for what a packet delivered to it carries: once its addresses are there.
	serveMany(t, b.NS, "box", []string{l.lan.gw4, l.lan.gw6}, []int{7777}, nil)
	return l
}

var handleRE = regexp.MustCompile(`# handle (\d+)$`)

// settle waits until the firewall's table has stopped changing: after a commit the core may load a chain again
// once an address or a route it reads has come (the handles change when it does), which would take a probe out.
func (l *reachLab) settle(t *testing.T) {
	t.Helper()
	handles := func() string {
		out, _ := l.b.NS.Try("nft", "-a", "list", "table", "inet", "flintwall")
		var hs []string
		for _, line := range strings.Split(out, "\n") {
			if m := handleRE.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
				hs = append(hs, m[1])
			}
		}
		return strings.Join(hs, ",")
	}
	last, since := handles(), time.Now()
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); {
		time.Sleep(500 * time.Millisecond)
		if h := handles(); h != last {
			last, since = h, time.Now()
			continue
		}
		if time.Since(since) > 8*time.Second {
			return
		}
	}
	t.Fatal("the firewall's table kept changing for 90 s")
}

// insertProbes puts each probe into the flintwall table's pair chains, above the anchor ("anchor") or at
// the very top ("top"), and into the probe table's own chains. Each counts packets of one family.
func (l *reachLab) insertProbes(t *testing.T, phase string, probes []reachProbe) {
	t.Helper()
	n := l.b.NS
	l.settle(t)
	n.Try("nft", "delete", "table", "inet", probeTable)
	n.Run("nft", "add", "table", "inet", probeTable)
	for _, c := range []struct{ name, base string }{
		{"raw1", "type filter hook prerouting priority -301;"},
		{"pre", "type filter hook prerouting priority -150;"},
		{"natpre", "type nat hook prerouting priority -101;"},
		{"fwd", "type filter hook forward priority -150;"},
		{"in", "type filter hook input priority -150;"},
		{"out", "type filter hook output priority -150;"},
		{"post", "type filter hook postrouting priority -150;"},
		{"natpost", "type nat hook postrouting priority 99;"},
	} {
		// p_: fwd, in and out are words of nft's own.
		n.Run("nft", "add chain inet "+probeTable+" p_"+c.name+" { "+c.base+" }")
	}
	for _, p := range probes {
		for _, f := range probeFams(p) {
			text := l.probeText(p, f)
			comment := fmt.Sprintf(`comment "probe:%s|%s|%s|%s"`, phase, p.where, p.key+p.extra, f.name)
			rule := fmt.Sprintf("meta nfproto %s %s counter %s", f.name, text, comment)
			chain, at, _ := strings.Cut(p.where, "@")
			if strings.HasPrefix(chain, "pair_") {
				h := l.handle(t, chain, at)
				if out, err := n.Try("nft", "insert rule inet flintwall "+chain+" position "+h+" "+rule); err != nil {
					t.Fatalf("%s: inserting %s: %v %s", phase, rule, err, out)
				}
				continue
			}
			if out, err := n.Try("nft", "add rule inet "+probeTable+" p_"+chain+" "+rule); err != nil {
				t.Fatalf("%s: adding %s: %v %s", phase, rule, err, out)
			}
		}
	}
}

func (l *reachLab) probeText(p reachProbe, f family) string {
	key := p.key
	if strings.HasPrefix(key, "src-mac-address=") && strings.Contains(key, "LAN") {
		key = strings.Replace(key, "LAN", l.lanMAC, 1)
	}
	if p.key == "raw" {
		return p.extra
	}
	text := nft.MatchProbe(key, f.v)
	if text == "" {
		panic("no probe for " + key)
	}
	if p.extra != "" {
		text += " " + p.extra
	}
	return text
}

// handle is the handle of the anchor's first line in a pair chain, or of the chain's first line for top.
func (l *reachLab) handle(t *testing.T, chain, at string) string {
	t.Helper()
	out := l.b.NS.Run("nft", "-a", "list", "chain", "inet", "flintwall", chain)
	for _, line := range strings.Split(out, "\n") {
		m := handleRE.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil || strings.HasPrefix(strings.TrimSpace(line), "chain ") || strings.HasPrefix(strings.TrimSpace(line), "table ") {
			continue
		}
		if at == "top" || strings.Contains(line, `comment "rule:`+l.anchors[chain]) {
			return m[1]
		}
	}
	t.Fatalf("no %s in %s:\n%s", at, chain, out)
	return ""
}

// counts reads every probe's counter, from the kernel.
func (l *reachLab) counts(t *testing.T) map[string]int {
	t.Helper()
	out := map[string]int{}
	read := func(args ...string) {
		raw := l.b.NS.Run("nft", args...)
		var doc struct {
			Nftables []map[string]json.RawMessage `json:"nftables"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		for _, o := range doc.Nftables {
			r, ok := o["rule"]
			if !ok {
				continue
			}
			var rule struct {
				Comment string           `json:"comment"`
				Expr    []map[string]any `json:"expr"`
			}
			json.Unmarshal(r, &rule)
			if !strings.HasPrefix(rule.Comment, "probe:") {
				continue
			}
			for _, e := range rule.Expr {
				if c, ok := e["counter"].(map[string]any); ok {
					out[strings.TrimPrefix(rule.Comment, "probe:")] = int(c["packets"].(float64))
				}
			}
		}
	}
	read("-j", "list", "table", "inet", probeTable)
	for chain := range l.anchors {
		read("-j", "list", "chain", "inet", "flintwall", chain)
	}
	return out
}

// check compares each probe's count with what it wants, and records it.
func (l *reachLab) check(t *testing.T, phase string, probes []reachProbe) {
	t.Helper()
	got := l.counts(t)
	for _, p := range probes {
		for _, f := range probeFams(p) {
			k := fmt.Sprintf("%s|%s|%s|%s", phase, p.where, p.key+p.extra, f.name)
			n, ok := got[k]
			if !ok {
				t.Errorf("%s: probe %s is gone from the kernel", phase, k)
				continue
			}
			pass := p.want == "log" || (p.want == "0") == (n == 0)
			l.results = append(l.results, reachResult{phase, p.where, p.key + p.extra, f.name, p.want, n, pass})
			if !pass {
				t.Errorf("%s: %s %s on %s: %d packets, want %s", phase, p.where, p.key+p.extra, f.name, n, p.want)
			}
		}
	}
}

// probeFams is the families a probe is for: a raw text naming one family's header is for that one.
func probeFams(p reachProbe) []family {
	switch {
	case p.key == "raw" && strings.HasPrefix(p.extra, "ip6 "):
		return []family{ipv6}
	case p.key == "raw" && strings.HasPrefix(p.extra, "ip "):
		return []family{ipv4}
	case p.key == "packet-type=broadcast":
		return []family{ipv4}
	}
	return fams
}

// Packets, from the LAN host.
func (l *reachLab) flow(f family) []byte {
	p := newPkt(l.lan.addr(f), l.far[f.v].String())
	p.sport, p.dport = 40000, 53
	return p.bytes()
}

func (l *reachLab) udp(f family, dst string, dport uint16) []byte {
	p := newPkt(l.lan.addr(f), dst)
	p.sport, p.dport = 41000+dport%1000, dport
	return p.bytes()
}

// echoReply is an echo reply no request asked for: conntrack calls it invalid.
func echoReply(src, dst netip.Addr) []byte {
	if src.Is4() {
		icmp := []byte{0, 0, 0, 0, 0x43, 0x21, 0, 1, 'p', 'o', 'n', 'g'}
		binary.BigEndian.PutUint16(icmp[2:], csum(icmp))
		return ipv4Fragment(src, dst, 1, 11, 0, false, icmp)
	}
	icmp := []byte{129, 0, 0, 0, 0x43, 0x21, 0, 1, 'p', 'o', 'n', 'g'}
	l4Sum(src, dst, 58, icmp, 2)
	return ip6Packet(src, dst, 58, icmp)
}

func (l *reachLab) send(t *testing.T, f family, times int, pkts ...[]byte) {
	t.Helper()
	for i := 0; i < times; i++ {
		sendRaw(t, l.lan.ns, pkts...)
		time.Sleep(300 * time.Millisecond)
	}
}

func TestWhereAMatchCanBeTrue(t *testing.T) {
	l := newReachLab(t)
	b := l.b
	lw1, lw2, w1l, w2l := "pair_LAN.W1", "pair_LAN.W2", "pair_W1.LAN", "pair_W2.LAN"
	ls, sl, lst := "pair_LAN.self", "pair_self.LAN", "pair_LAN.ST"
	A, T := "@anchor", "@top"
	// Phase 1: the default pinned pairs.
	p1 := []reachProbe{
		// A rule in a stateful pair between zones: what reaches it, and the same counted at the top.
		{lw1 + A, "connection-state=new", "", ">0"},
		{lw1 + A, "connection-direction=original", "", ">0"},
		{lw1 + A, "connection-bytes=1-1000000000", "", ">0"},
		{lw1 + A, "connection-state=established", "", "0"},
		{lw1 + T, "connection-state=established", "", ">0"},
		{lw1 + A, "connection-state=related", "", "0"},
		{lw1 + T, "connection-state=related", "", ">0"},
		{lw1 + A, "connection-state=invalid", "", "0"},
		{lw1 + T, "connection-state=invalid", "", ">0"},
		{lw1 + A, "connection-state=untracked", "", "0"},
		{lw1 + T, "connection-state=untracked", "", ">0"},
		{lw1 + A, "connection-nat-state=srcnat", "", "0"},
		{w1l + A, "connection-direction=reply", "", "0"},
		{w1l + T, "connection-direction=reply", "", ">0"},
		{w1l + A, "connection-nat-state=srcnat", "", "0"},
		{w1l + T, "connection-nat-state=srcnat", "", ">0"},
		{w1l + A, "connection-nat-state=dstnat", "", ">0"},
		// To the box: nothing is source-translated; a redirect is destination-translated.
		{ls + A, "connection-state=new", "", ">0"},
		{ls + A, "connection-nat-state=srcnat", "", "0"},
		{ls + A, "connection-nat-state=dstnat", "", ">0"},
		// From the box: no input interface, no link-layer header, every packet host.
		{sl + A, "owner-user=0", "", ">0"},
		{sl + A, "in-interface=lan0", "", "0"},
		{sl + A, "src-mac-address=02:00:5e:00:53:01", "", "0"},
		{sl + A, "src-mac-address=!02:00:5e:00:53:01", "", "0"},
		{sl + A, "packet-type=host", "", ">0"},
		{sl + A, "packet-type=multicast", "", "0"},
		{sl + A, "raw", "ip6 daddr ff02::1", "log"},
		{sl + A, "raw", "ip daddr { 224.0.0.1, 10.1.0.255 }", "log"},
		// A stateless pair: every packet a rule sees is untracked.
		{lst + A, "connection-state=untracked", "", ">0"},
		{lst + A, "connection-state=new", "", "0"},
		{lst + A, "connection-direction=original", "", "0"},
		{lst + A, "raw", "meta l4proto udp", ">0"},
		// NAT in prerouting: only a connection's first packet.
		{"natpre", "connection-state=new", "", ">0"},
		{"natpre", "connection-state=established", "", "0"},
		{"pre", "connection-state=established", "", ">0"},
		{"natpre", "connection-state=invalid", "", "0"},
		{"pre", "connection-state=invalid", "", ">0"},
		{"natpre", "connection-state=untracked", "", "0"},
		{"pre", "connection-state=untracked", "", ">0"},
		{"natpre", "connection-state=related", "", "log"},
		{"pre", "connection-state=related", "", ">0"},
		{"natpre", "connection-direction=reply", "", "0"},
		{"pre", "connection-direction=reply", "", ">0"},
		{"natpre", "connection-nat-state=dstnat", "", "0"},
		{"natpre", "connection-nat-state=srcnat", "", "0"},
		{"pre", "connection-nat-state=srcnat", "", ">0"},
		{"pre", "connection-nat-state=dstnat", "", ">0"},
		{"natpre", "connection-bytes=1-1000000000", "", ">0"},
		{"natpre", "owner-user=0", "", "0"},
		{"natpre", "icmp-type=echo-request", "", ">0"},
		{"natpre", "icmp-type=echo-reply", "", "0"},
		{"pre", "icmp-type=echo-reply", "", ">0"},
		{"natpre", "icmp-type=destination-unreachable", "", "0"},
		{"pre", "icmp-type=destination-unreachable", "", ">0"},
		// NAT in postrouting: destination-translated, never source-translated yet.
		{"natpost", "connection-nat-state=dstnat", "", ">0"},
		{"natpost", "connection-nat-state=srcnat", "", "0"},
		{"natpost", "connection-state=established", "", "0"},
		{"natpost", "connection-direction=reply", "", "0"},
		{"natpost", "owner-user=0", "", ">0"},
		{"natpost", "in-interface=lan0", "", ">0"},
		{"natpost", "src-mac-address=LAN", "", "log"},
		// Mangle.
		{"raw1", "connection-state=untracked", "", "0"},
		{"raw1", "raw", "udp dport 123", ">0"},
		{"pre", "owner-user=0", "", "0"},
		{"fwd", "owner-user=0", "", "0"},
		{"fwd", "raw", "meta l4proto udp", ">0"},
		{"in", "owner-user=0", "", "log"},
		{"in", "raw", "tcp dport 7777", ">0"},
		{"out", "owner-user=0", "", ">0"},
		{"out", "in-interface=lan0", "", "0"},
		{"out", "src-mac-address=!02:00:5e:00:53:01", "", "0"},
		{"out", "packet-type=host", "", ">0"},
		{"out", "packet-type=multicast", "", "0"},
		{"out", "packet-type=broadcast", "", "0"},
		{"post", "owner-user=0", "", ">0"},
		{"post", "in-interface=lan0", "", ">0"},
		{"post", "src-mac-address=LAN", "", "log"},
	}
	l.insertProbes(t, "phase 1", p1)
	for _, f := range fams {
		far := l.far[f.v]
		lan := netip.MustParseAddr(l.lan.addr(f))
		// A flow that gets its answer, and the LAN host's port unreachable about it (related).
		l.send(t, f, 3, l.flow(f))
		// An answer no request asked for: invalid.
		l.send(t, f, 2, echoReply(lan, far))
		// A request that is answered.
		l.send(t, f, 2, icmpEcho(lan, far, false))
		// What the track=no rule leaves untracked.
		l.send(t, f, 2, l.udp(f, far.String(), 123))
		// The stateless pair.
		l.send(t, f, 2, l.udp(f, l.st.addr(f), 7000))
		// To the box, and redirected to it.
		l.send(t, f, 2, l.udp(f, l.lan.gw(f), 5000), l.udp(f, far.String(), 5353))
		probe(t, l.lan.ns, "tcp", joinPort(l.lan.gw(f), 7777))
		// A port forward from W1.
		wantAnswer(t, l.w1.ns, "tcp", joinPort(l.w1.gw(f), 8080), "lan0", "the port forward, "+f.name)
		// The box's own: unicast, multicast and broadcast.
		b.NS.Try("ping", "-c", "2", "-i", "0.3", "-W", "1", l.lan.addr(f))
		b.NS.Try("ping", "-c", "2", "-i", "0.3", "-W", "1", l.w1.addr(f))
		if f.v == 4 {
			b.NS.Try("ping", "-c", "2", "-i", "0.3", "-W", "1", "-I", "lan0", "224.0.0.1")
			b.NS.Try("ping", "-b", "-c", "2", "-i", "0.3", "-W", "1", "10.1.0.255")
		} else {
			b.NS.Try("ping", "-6", "-c", "2", "-i", "0.3", "-W", "1", "ff02::1%lan0")
		}
	}
	time.Sleep(500 * time.Millisecond)
	l.check(t, "phase 1", p1)

	// The flow again, so connection tracking holds it as a stream (seen both ways for over two seconds), with
	// two minutes to live rather than thirty seconds: it must outlive the commit and the settle below.
	for _, f := range fams {
		l.send(t, f, 8, l.flow(f))
	}
	// Phase 2: the flow's route moves from W1 to W2, so its packets are established in LAN>W2, which the
	// pin says it didn't start in, and its answers come back from W2.
	x := b.Begin()
	for i, id := range strings.Split(l.r1, ",") { // IPv4 first, then IPv6
		x.Set(both[i].route(), id, obj{"disabled": true})
	}
	x.apply()
	moved := []reachProbe{
		{lw2 + A, "connection-state=established", "", ">0"},
		{lw2 + A, "connection-state=related", "", ">0"},
		{lw2 + A, "connection-direction=original", "", ">0"},
		{lw2 + A, "connection-nat-state=srcnat", "", ">0"},
		{lw2 + A, "connection-state=new", "", "log"},
		{w2l + A, "connection-direction=reply", "", ">0"},
		{w2l + A, "connection-state=established", "", ">0"},
		{w2l + A, "connection-nat-state=srcnat", "", ">0"},
		{lw2 + T, "connection-state=established", "", ">0"},
		{w2l + T, "connection-direction=reply", "", ">0"},
	}
	l.insertProbes(t, "phase 2", moved)
	for _, f := range fams {
		l.send(t, f, 4, l.flow(f))
	}
	time.Sleep(500 * time.Millisecond)
	l.check(t, "phase 2", moved)

	// Phase 3: established-pin off on both pairs: the established accept takes the moved flow, both ways,
	// and no rule sees it.
	x = b.Begin()
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "W2", "established-pin": false})
	x.Add("/firewall/policy", obj{"from": "W2", "to": "LAN", "established-pin": false})
	x.apply()
	pinOff := []reachProbe{
		{lw2 + A, "connection-state=established", "", "0"},
		{lw2 + A, "connection-state=related", "", "0"},
		{lw2 + A, "connection-nat-state=srcnat", "", "0"},
		{w2l + A, "connection-direction=reply", "", "0"},
		{lw2 + T, "connection-state=established", "", ">0"},
		{w2l + T, "connection-direction=reply", "", ">0"},
	}
	l.insertProbes(t, "phase 3", pinOff)
	for _, f := range fams {
		l.send(t, f, 4, l.flow(f))
	}
	time.Sleep(500 * time.Millisecond)
	l.check(t, "phase 3", pinOff)

	// Phase 4: implicit-established and implicit-invalid-drop off on LAN>W2: its rules see the established
	// and the invalid, and W2>LAN's rules the replies, which LAN>W2's row no longer takes.
	x = b.Begin()
	for _, r := range b.Rows("/rest/firewall/policy") {
		if from, to := l.zoneName(strv(r, "from")), l.zoneName(strv(r, "to")); from == "LAN" && to == "W2" {
			x.Set("/firewall/policy", strv(r, "id"), obj{"implicit-established": false, "implicit-invalid-drop": false})
		}
	}
	x.apply()
	implicitOff := []reachProbe{
		{lw2 + A, "connection-state=established", "", ">0"},
		{lw2 + A, "connection-state=invalid", "", ">0"},
		{w2l + A, "connection-direction=reply", "", ">0"},
		{w2l + A, "connection-nat-state=srcnat", "", ">0"},
	}
	l.insertProbes(t, "phase 4", implicitOff)
	for _, f := range fams {
		lan := netip.MustParseAddr(l.lan.addr(f))
		l.send(t, f, 4, l.flow(f), echoReply(lan, l.far[f.v]))
	}
	time.Sleep(500 * time.Millisecond)
	l.check(t, "phase 4", implicitOff)

	// The table, for the results file.
	var lines []string
	for _, r := range l.results {
		mark := "ok"
		if !r.ok {
			mark = "FAIL"
		}
		lines = append(lines, fmt.Sprintf("| %s | %s | %s | %s | %s | %d | %s |", r.phase, r.where, r.probe, r.fam, r.want, r.got, mark))
	}
	t.Logf("results:\n| Phase | Where | Probe | Family | Want | Packets | |\n|---|---|---|---|---|---|---|\n%s", strings.Join(lines, "\n"))
}

// zoneName turns a policy's from or to, a zone's row id or a word, into the zone's name.
func (l *reachLab) zoneName(v string) string {
	for _, r := range l.b.Rows("/rest/firewall/zone") {
		if strv(r, "id") == v {
			return strv(r, "name")
		}
	}
	return v
}

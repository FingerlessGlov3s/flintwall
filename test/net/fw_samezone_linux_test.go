//go:build linux

package nettest

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// sameZoneLab has three routed interfaces in one zone, and another zone beside it, so a deny has a
// positive control: the same traffic, from the same host, to a pair that allows it.
type sameZoneLab struct {
	b                *Box
	lan0, lan1, lan2 *fwHost
	dmz              *fwHost
}

func newSameZoneLab(t *testing.T) *sameZoneLab {
	t.Helper()
	b := newFWBox(t, "fw")
	l := &sameZoneLab{b: b, lan0: addHost(t, b, "lan0", 1), lan1: addHost(t, b, "lan1", 2), lan2: addHost(t, b, "lan2", 3), dmz: addHost(t, b, "dmz0", 4)}
	for _, h := range []*fwHost{l.lan0, l.lan1, l.lan2, l.dmz} {
		serveAll(t, h, []int{443, 80}, []int{53})
	}
	b.Start()
	x := b.Begin()
	for _, h := range []*fwHost{l.lan0, l.lan1, l.lan2, l.dmz} {
		h.addrRows(x)
	}
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0", "lan1", "lan2"}})
	x.Add("/firewall/zone", obj{"name": "DMZ", "interfaces": []string{"dmz0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "DMZ", "name": "control"})
	x.Commit()
	return l
}

// reached sends one probe and reads what happened at the far end from a capture there, as well as from
// the answer: a denied probe must not arrive, and an allowed one must.
func reached(t *testing.T, f family, from, to *fwHost, proto string, port int) (answered string, arrived bool) {
	t.Helper()
	stop := capText(t, to.ns, "e0", fmt.Sprintf("%s and dst port %d and src host %s", proto, port, from.addr(f)))
	answered = probe(t, from.ns, proto, joinPort(to.addr(f), port))
	return answered, strings.Contains(stop(), from.addr(f)+".")
}

func wantPasses(t *testing.T, f family, from, to *fwHost, proto string, port int, what string) {
	t.Helper()
	got, arrived := reached(t, f, from, to, proto, port)
	if got != to.name || !arrived {
		t.Errorf("%s, %s: %s %s to %s port %d: answered by %q, seen arriving: %v, and should pass", what, f.name, proto, from.name, to.name, port, got, arrived)
	}
}

func wantDenied(t *testing.T, f family, from, to *fwHost, proto string, port int, what string) {
	t.Helper()
	got, arrived := reached(t, f, from, to, proto, port)
	if got != "" || arrived {
		t.Errorf("%s, %s: %s %s to %s port %d: answered by %q, seen arriving: %v, and should be denied", what, f.name, proto, from.name, to.name, port, got, arrived)
	}
}

// A -> A is an ordinary pair: denied with no row, and the matrix and the warnings say so.
func TestSameZoneDeniedWithNoRow(t *testing.T) {
	l := newSameZoneLab(t)
	for _, f := range fams {
		before := nftCounter(t, l.b.NS, "p_LAN.LAN.default")
		for _, c := range [][2]*fwHost{{l.lan0, l.lan1}, {l.lan1, l.lan0}, {l.lan1, l.lan2}, {l.lan2, l.lan0}} {
			wantDenied(t, f, c[0], c[1], "tcp", 443, "no row")
			wantDenied(t, f, c[0], c[1], "udp", 53, "no row")
			// The same traffic, from the same host, to a pair that allows it.
			wantPasses(t, f, c[0], l.dmz, "tcp", 443, "control")
			wantPasses(t, f, c[0], l.dmz, "udp", 53, "control")
		}
		if after := nftCounter(t, l.b.NS, "p_LAN.LAN.default"); after <= before {
			t.Errorf("%s: the pair's default row counted nothing: %d, then %d, so something else denied these", f.name, before, after)
		}
	}
	// The matrix: the pair's row says which interfaces, and that they can't talk.
	row := matrixRowFor(t, l.b, "LAN", "LAN")
	if row["verdict"] != "deny (no row)" || row["explicit"] != false {
		t.Errorf("the pair with no row: %v", row)
	}
	if got := fmt.Sprint(row["interfaces"]); !strings.Contains(got, "lan0") || !strings.Contains(got, "lan1") || !strings.Contains(got, "lan2") {
		t.Errorf("the same-zone row doesn't name its interfaces: %v", row)
	}
	if note := fmt.Sprint(row["note"]); !strings.Contains(note, "denied") || !strings.Contains(note, "lan1") {
		t.Errorf("the same-zone row doesn't say they can't talk: %q", note)
	}
	if other := matrixRowFor(t, l.b, "LAN", "DMZ"); other["note"] != nil {
		t.Errorf("a pair between zones has a same-zone note: %v", other)
	}
	// A commit's warnings. An interface with no zone is warned about, and the words don't promise that
	// a zone will let it talk.
	h := addHost(t, l.b, "new0", 9)
	x := l.b.Begin()
	h.addrRows(x)
	r := x.CommitRaw()
	if !r.hasProblem("W-FW-01", "warning") {
		t.Fatalf("no W-FW-01: %s", r)
	}
	x.commitAcked()
	text := r.String()
	if strings.Contains(text, "to allow traffic") {
		t.Errorf("W-FW-01 says a zone allows traffic, and it doesn't: %s", text)
	}
	if !strings.Contains(text, "between a zone's own interfaces") {
		t.Errorf("W-FW-01 doesn't say a zone alone isn't enough: %s", text)
	}
	// The promise the old words made, tested: the interface in the zone reaches nothing more.
	y := l.b.Begin()
	y.Set("/firewall/zone", "LAN", obj{"interfaces": []string{"lan0", "lan1", "lan2", "new0"}})
	y.Commit()
	serveAll(t, h, []int{443}, nil)
	for _, f := range fams {
		wantDenied(t, f, l.lan0, h, "tcp", 443, "an interface just added to the zone")
		wantDenied(t, f, h, l.lan0, "tcp", 443, "an interface just added to the zone")
		wantPasses(t, f, h, l.dmz, "tcp", 443, "control: the new interface's other pair")
	}
}

// default-action=accept allows it, and nothing beyond its own pair.
func TestSameZoneDefaultAccept(t *testing.T) {
	l := newSameZoneLab(t)
	x := l.b.Begin()
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "LAN", "default-action": "accept"})
	x.Commit()
	for _, f := range fams {
		for _, c := range [][2]*fwHost{{l.lan0, l.lan1}, {l.lan1, l.lan0}, {l.lan2, l.lan1}} {
			wantPasses(t, f, c[0], c[1], "tcp", 443, "accept")
			wantPasses(t, f, c[0], c[1], "tcp", 80, "accept")
			wantPasses(t, f, c[0], c[1], "udp", 53, "accept")
		}
		wantDenied(t, f, l.dmz, l.lan0, "tcp", 443, "the reverse of another pair")
	}
	row := matrixRowFor(t, l.b, "LAN", "LAN")
	if row["verdict"] != "accept" || !strings.Contains(fmt.Sprint(row["note"]), "accepts") {
		t.Errorf("the pair that accepts: %v", row)
	}
}

// A rule allowing one service lets that through, and nothing else.
func TestSameZoneOneService(t *testing.T) {
	l := newSameZoneLab(t)
	x := l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "LAN", "dst-service": []string{"https"}, "name": "web"})
	x.Commit()
	for _, f := range fams {
		for _, c := range [][2]*fwHost{{l.lan0, l.lan1}, {l.lan1, l.lan0}} {
			wantPasses(t, f, c[0], c[1], "tcp", 443, "the service")
			wantDenied(t, f, c[0], c[1], "tcp", 80, "another port")
			wantDenied(t, f, c[0], c[1], "udp", 53, "another protocol")
		}
	}
	row := matrixRowFor(t, l.b, "LAN", "LAN")
	if fmt.Sprint(row["rule-count"]) != "1" || !strings.Contains(fmt.Sprint(row["note"]), "only what its rules accept") {
		t.Errorf("the pair with one rule: %v", row)
	}
}

// in-interface and out-interface make the two directions differ, and each narrows by itself.
func TestSameZoneInterfaces(t *testing.T) {
	l := newSameZoneLab(t)
	x := l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "LAN", "in-interface": "lan0", "out-interface": "lan1", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "both"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "LAN", "in-interface": "lan2", "protocol": []string{"tcp"}, "dst-port": []string{"80"}, "name": "in"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "LAN", "out-interface": "lan2", "protocol": []string{"udp"}, "dst-port": []string{"53"}, "name": "out"})
	x.Commit()
	for _, f := range fams {
		// Both named: one direction, between those two.
		wantPasses(t, f, l.lan0, l.lan1, "tcp", 443, "lan0 to lan1")
		wantDenied(t, f, l.lan1, l.lan0, "tcp", 443, "the other direction")
		wantDenied(t, f, l.lan0, l.lan2, "tcp", 443, "another way out")
		wantDenied(t, f, l.lan2, l.lan1, "tcp", 443, "another way in")
		// in-interface alone: from there, to either.
		wantPasses(t, f, l.lan2, l.lan0, "tcp", 80, "from lan2")
		wantPasses(t, f, l.lan2, l.lan1, "tcp", 80, "from lan2")
		wantDenied(t, f, l.lan0, l.lan2, "tcp", 80, "to lan2")
		wantDenied(t, f, l.lan0, l.lan1, "tcp", 80, "from lan0")
		// out-interface alone: to there, from either.
		wantPasses(t, f, l.lan0, l.lan2, "udp", 53, "to lan2")
		wantPasses(t, f, l.lan1, l.lan2, "udp", 53, "to lan2")
		wantDenied(t, f, l.lan2, l.lan0, "udp", 53, "from lan2")
		wantDenied(t, f, l.lan0, l.lan1, "udp", 53, "to lan1")
	}
}

// A stateful pair lets replies back, and doesn't let the far side start a connection, while one is up.
func TestSameZoneStateful(t *testing.T) {
	l := newSameZoneLab(t)
	x := l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "LAN", "in-interface": "lan0", "out-interface": "lan1", "protocol": []string{"tcp"}, "dst-port": []string{"8443"}, "name": "tcp"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "LAN", "in-interface": "lan0", "out-interface": "lan1", "protocol": []string{"udp"}, "dst-port": []string{"53"}, "name": "udp"})
	x.Commit()
	for _, f := range fams {
		srv := joinPort(l.lan1.addr(f), 8443)
		stopServe := serveStream(t, l.lan1.ns, srv)
		// The near side's capture shows the reply coming back through the pair.
		stopCap := capText(t, l.lan0.ns, "e0", fmt.Sprintf("tcp and src host %s and src port 8443", l.lan1.addr(f)))
		stopConn := connectAndWait(t, l.lan0.ns, l.lan0.addr(f), srv)
		eventually(t, 5*time.Second, "the connection is established through the box, "+f.name, func() bool {
			for _, e := range ctEntries(l.b.NS, f, l.lan1.addr(f)) {
				if strings.Contains(e, "ESTABLISHED") && strings.Contains(e, "dport=8443") {
					return true
				}
			}
			return false
		})
		if got := stopCap(); !strings.Contains(got, "[S.]") {
			t.Errorf("%s: no SYN-ACK reached the side that started it: %s", f.name, got)
		}
		// The far side, with that connection up: not to the near side's service, nor the same port.
		wantDenied(t, f, l.lan1, l.lan0, "tcp", 443, "the far side starting one")
		stopServe2 := serveStream(t, l.lan0.ns, joinPort(l.lan0.addr(f), 8443))
		wantDenied(t, f, l.lan1, l.lan0, "tcp", 8443, "the far side, on the rule's own port")
		stopServe2()
		// UDP's reply, and the far side starting that.
		wantPasses(t, f, l.lan0, l.lan1, "udp", 53, "a UDP exchange")
		wantDenied(t, f, l.lan1, l.lan0, "udp", 53, "the far side starting UDP")
		stopConn()
		stopServe()
	}
}

// Traffic across a bridge's ports isn't filtered, however the pair is set. This reads it from captures
// and from the kernel's counters, with routed traffic in the same zone denied as the control. It holds
// only without br_netfilter, so that's read first.
func TestBridgePortsAreNotFiltered(t *testing.T) {
	requireLab(t)
	if _, err := os.Stat("/sys/module/br_netfilter"); err == nil {
		t.Fatal("br_netfilter is loaded on this kernel, so bridged packets reach the forward hook, and this test's claim isn't true here")
	}
	b := newFWBox(t, "fw")
	routed := addHost(t, b, "lan1", 2)
	dmz := addHost(t, b, "dmz0", 4)
	h1, h2 := newNS(t, "h1"), newNS(t, "h2")
	veth(t, b.NS, "p1", h1, "e0")
	veth(t, b.NS, "p2", h2, "e0")
	host := func(n *NS, name string, last int) *fwHost {
		h := &fwHost{name: name, ns: n, boxDev: "br0", dev: "e0",
			addr4: fmt.Sprintf("10.9.0.%d", last), gw4: "10.9.0.1",
			addr6: fmt.Sprintf("2001:db8:1009::%d", last), gw6: "2001:db8:1009::1"}
		n.IP("addr", "add", h.addr4+"/24", "dev", "e0")
		n.IP("-6", "addr", "add", h.addr6+"/64", "dev", "e0", "nodad")
		n.IP("route", "add", "default", "via", h.gw4)
		n.IP("-6", "route", "add", "default", "via", h.gw6)
		return h
	}
	a, c := host(h1, "h1", 2), host(h2, "h2", 3)
	for _, h := range []*fwHost{a, c, routed, dmz} {
		serveAll(t, h, []int{443}, []int{53})
	}
	b.Start()
	x := b.Begin()
	x.Add("/interface/bridge", obj{"name": "br0"})
	x.Add("/interface/bridge/port", obj{"interface": "p1", "bridge": "br0"})
	x.Add("/interface/bridge/port", obj{"interface": "p2", "bridge": "br0"})
	a.addrRows(x)
	routed.addrRows(x)
	dmz.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"br0", "lan1"}})
	x.Add("/firewall/zone", obj{"name": "DMZ", "interfaces": []string{"dmz0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "DMZ", "name": "control"})
	r := x.CommitRaw()
	if r.Status == "needs-ack" {
		for _, p := range r.Problems {
			t.Logf("to acknowledge: %s: %s", p.Code, p.Message)
		}
		if r2 := x.commitAcked(); r2.Status != "applied" {
			t.Fatalf("%s", r2)
		}
	} else if r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	// A bridge's port is never said to be in no zone: everything through it is not denied.
	for _, p := range r.Problems {
		if p.Code == "W-FW-01" && (strings.Contains(p.Message, `"p1"`) || strings.Contains(p.Message, `"p2"`)) {
			t.Errorf("a warning says a bridge port's traffic is denied, and it isn't: %s", p.Message)
		}
	}
	m := b.Action("/rest/firewall/policy/action/matrix", obj{})
	if un := fmt.Sprint(m["unzoned-interfaces"]); strings.Contains(un, "p1") || strings.Contains(un, "p2") {
		t.Errorf("the matrix lists a bridge port as unzoned: %s", un)
	}
	row := matrixRowFor(t, b, "LAN", "LAN")
	if note := fmt.Sprint(row["note"]); !strings.Contains(note, "ports of br0") || !strings.Contains(note, "denied") {
		t.Errorf("the same-zone row doesn't say what happens across the bridge and between interfaces: %q", note)
	}
	check := func(what string) {
		t.Helper()
		for _, f := range fams {
			before := nftCounter(t, b.NS, "p_LAN.LAN.default")
			unzonedBefore := nftCounter(t, b.NS, "p_unzoned_forward")
			wantPasses(t, f, a, c, "tcp", 443, what+": across the bridge")
			wantPasses(t, f, c, a, "tcp", 443, what+": across the bridge")
			wantPasses(t, f, a, c, "udp", 53, what+": across the bridge")
			if after := nftCounter(t, b.NS, "p_LAN.LAN.default"); after != before {
				t.Errorf("%s, %s: the same-zone pair's default row counted bridged traffic: %d, then %d", what, f.name, before, after)
			}
			if after := nftCounter(t, b.NS, "p_unzoned_forward"); after != unzonedBefore {
				t.Errorf("%s, %s: bridged traffic was counted as unzoned: %d, then %d", what, f.name, unzonedBefore, after)
			}
			if hits := ctEntries(b.NS, f, "src="+a.addr(f)+" dst="+c.addr(f)); len(hits) != 0 {
				t.Errorf("%s, %s: bridged traffic is in conntrack: %v", what, f.name, hits)
			}
			// The control: routed, in the same zone, from the same host, denied, and the row counts it.
			before = nftCounter(t, b.NS, "p_LAN.LAN.default")
			wantDenied(t, f, a, routed, "tcp", 443, what+": routed in the same zone")
			if after := nftCounter(t, b.NS, "p_LAN.LAN.default"); after <= before {
				t.Errorf("%s, %s: the routed deny wasn't counted on the row: %d, then %d", what, f.name, before, after)
			}
			wantPasses(t, f, a, dmz, "tcp", 443, what+": the bridge's own host, routed to a pair that allows it")
		}
	}
	check("no row")
	// A row that explicitly drops, and a rule that drops, change nothing across the bridge.
	y := b.Begin()
	y.Add("/firewall/policy", obj{"from": "LAN", "to": "LAN", "default-action": "drop"})
	drop := y.Add("/firewall/rule", obj{"from": "LAN", "to": "LAN", "action": "drop", "src-address": []string{a.addr4, a.addr6}, "name": "drop-h1"})
	y.Commit()
	before := nftCounter(t, b.NS, "c_"+drop)
	for _, f := range fams {
		wantPasses(t, f, a, c, "tcp", 443, "with a rule dropping that host: across the bridge")
	}
	if after := nftCounter(t, b.NS, "c_"+drop); after != before {
		t.Errorf("the dropping rule counted bridged traffic: %d, then %d", before, after)
	}
	// The control: that rule does drop what's routed, and counts it.
	for _, f := range fams {
		wantDenied(t, f, a, routed, "tcp", 443, "routed, with a rule dropping that host")
	}
	if after := nftCounter(t, b.NS, "c_"+drop); after <= before {
		t.Errorf("the dropping rule never counted, so it proves nothing: %d, then %d", before, after)
	}
}

// matrixRowFor reads one pair's row from the matrix.
func matrixRowFor(t *testing.T, b *Box, from, to string) obj {
	t.Helper()
	m := b.Action("/rest/firewall/policy/action/matrix", obj{})
	pairs, _ := m["pairs"].([]any)
	for _, it := range pairs {
		if p := it.(obj); p["from"] == from && p["to"] == to {
			return p
		}
	}
	names := []string{}
	for _, it := range pairs {
		names = append(names, fmt.Sprint(it.(obj)["from"], "->", it.(obj)["to"]))
	}
	slices.Sort(names)
	t.Fatalf("the matrix has no %s -> %s: %v", from, to, names)
	return nil
}

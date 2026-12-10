//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// newServiceLab is a LAN and a WAN host, each serving DNS's port and another on both protocols.
func newServiceLab(t *testing.T) *aliasLab {
	t.Helper()
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	serveAll(t, wan, []int{53, 443, 5353}, []int{53, 5353, 31000, 31001})
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.apply()
	return &aliasLab{b, lan, wan}
}

// T-SVC-1, in a stateful pair: dst-service matches by protocol and destination port, src-service by
// protocol and source port, each with a near miss that differs only there. The simulator gives an
// answer for each protocol, and the connection views filter by either.
func TestServicesInAStatefulPair(t *testing.T) {
	l := newServiceLab(t)
	x := l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "dst-service": []string{"dns"}, "name": "to-dns"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "src-service": []string{"ntp"}, "name": "from-ntp"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "web"})
	x.apply()
	for _, f := range fams {
		wantAnswer(t, l.lan.ns, "udp", joinPort(l.wan.addr(f), 53), "wan0", "dst-service=dns, UDP, "+f.name)
		wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 53), "wan0", "dst-service=dns, TCP, "+f.name)
		wantNoAnswer(t, l.lan.ns, "udp", joinPort(l.wan.addr(f), 5353), "another port, "+f.name)
		wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 443), "wan0", "the control, "+f.name)
		// From NTP's port, to a port no rule names: only the source port lets it through.
		if got := ask(t, l.lan.ns, "udp", joinPort(l.wan.addr(f), 5353), joinPort(l.lan.addr(f), 123), 0); got != "wan0" {
			t.Errorf("%s: src-service=ntp, from port 123: %q", f.name, got)
		}
		if got := ask(t, l.lan.ns, "udp", joinPort(l.wan.addr(f), 5353), joinPort(l.lan.addr(f), 124), 0); got != "" {
			t.Errorf("%s: src-service=ntp, from port 124, the near miss: answered by %q", f.name, got)
		}
		// NTP is UDP: TCP from port 123 isn't it.
		if got := ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 5353), joinPort(l.lan.addr(f), 123), 0); got != "" {
			t.Errorf("%s: src-service=ntp let TCP from port 123 through: %q", f.name, got)
		}
		// The simulator: one answer for each protocol dns has.
		sim := l.b.Action("/rest/firewall/simulate/action/evaluate", obj{"src": l.lan.addr(f), "dst": l.wan.addr(f), "dst-service": "dns", "sport": 40000, "in-interface": "lan0"})
		answers, _ := sim["answers"].([]any)
		if len(answers) != 2 {
			t.Fatalf("%s: the simulator gave %d answers for dns, which has two protocols: %v", f.name, len(answers), sim)
		}
		for _, a := range answers {
			m := a.(obj)
			if m["rule"] != "to-dns" || num(m["dport"]) != 53 {
				t.Errorf("%s: %v", f.name, m)
			}
		}
		sim = l.b.Action("/rest/firewall/simulate/action/evaluate", obj{"src": l.lan.addr(f), "dst": l.wan.addr(f), "src-service": "ntp", "dport": 5353, "in-interface": "lan0"})
		if answers, _ := sim["answers"].([]any); len(answers) != 1 || answers[0].(obj)["rule"] != "from-ntp" {
			t.Errorf("%s: the simulator, src-service=ntp: %v", f.name, sim)
		}
	}
	// The connection views, by service: what's to DNS and nothing else, and the other way about.
	for _, c := range []struct{ query, want, not string }{
		{"dst-service=dns", "53", "443"},
		{"dst-service=https", "443", "53"},
		{"src-service=ntp", "5353", "443"},
	} {
		rows := l.b.Rows("/rest/firewall/connection?" + c.query)
		ports := map[string]bool{}
		for _, r := range rows {
			ports[fmt.Sprint(r["dst-port"])] = true
		}
		if !ports[c.want] || ports[c.not] {
			t.Errorf("connections with %s: destination ports %v, wanted %s and not %s", c.query, ports, c.want, c.not)
		}
	}
	// One with the port field of the same direction is refused, and the other direction's isn't.
	y := l.b.Begin()
	y.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "dst-service": []string{"https"}, "dst-port": []string{"8443"}, "protocol": []string{"tcp"}})
	if r := y.CommitRaw(); r.Status == "applied" || !r.hasProblem("E-FW-43", "error") {
		t.Errorf("dst-service with dst-port: %s", r)
	}
	y.Discard()
	y = l.b.Begin()
	y.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "dst-service": []string{"https"}, "src-port": []string{"1024-65535"}, "protocol": []string{"tcp"}})
	if r := y.commitAcked(); r.Status != "applied" {
		t.Errorf("dst-service with src-port was refused: %s", r)
	}
}

// T-SVC-1, in a stateless pair each way: DNS replies pass with src-service=dns, and a reply from
// another port is dropped, though its question got out. A dynamic service's set-ports changes what
// both directions match, with no commit.
func TestServicesInAStatelessPair(t *testing.T) {
	l := newServiceLab(t)
	x := l.b.Begin()
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "tracking": "stateless"})
	x.Add("/firewall/policy", obj{"from": "WAN", "to": "LAN", "tracking": "stateless"})
	dyn := x.Add("/firewall/service-list", obj{"name": "dyn", "protocol": []string{"udp"}, "dst-port": []string{"31000"}, "owner": "script:x"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "dst-service": []string{"dns", "mdns", "dyn"}, "name": "out"})
	replies := x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "src-service": []string{"dns", "dyn"}, "name": "replies"})
	x.apply()
	for _, f := range fams {
		before := nftCounter(t, l.b.NS, "c_"+replies)
		wantAnswer(t, l.lan.ns, "udp", joinPort(l.wan.addr(f), 53), "wan0", "a DNS reply, with src-service=dns, UDP, "+f.name)
		wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 53), "wan0", "a DNS reply, TCP, "+f.name)
		if nftCounter(t, l.b.NS, "c_"+replies) <= before {
			t.Errorf("%s: the replies row's counter didn't move", f.name)
		}
		// The control: the question to 5353 gets out, and its reply, from 5353, is dropped.
		drops := nftCounter(t, l.b.NS, "p_WAN.LAN.default")
		got := pcapCount(t, l.wan.ns, "e0", fmt.Sprintf("udp and dst port 5353 and dst host %s", l.wan.addr(f)))
		wantNoAnswer(t, l.lan.ns, "udp", joinPort(l.wan.addr(f), 5353), "a reply from another port, "+f.name)
		if n := got(); n == 0 {
			t.Errorf("%s: the question to 5353 never reached the far side, so the missing reply says nothing", f.name)
		}
		if nftCounter(t, l.b.NS, "p_WAN.LAN.default") <= drops {
			t.Errorf("%s: the reply from 5353 wasn't what the pair's default row dropped", f.name)
		}
		wantAnswer(t, l.lan.ns, "udp", joinPort(l.wan.addr(f), 31000), "wan0", "the dynamic service, both ways, "+f.name)
		wantNoAnswer(t, l.lan.ns, "udp", joinPort(l.wan.addr(f), 31001), "a port it doesn't have yet, "+f.name)
	}
	rev := l.b.revisions()
	l.b.Action("/rest/firewall/service-list/"+dyn+"/action/set-ports", obj{"owner": "script:x", "dst-port": []string{"31001"}})
	for _, f := range fams {
		wantAnswer(t, l.lan.ns, "udp", joinPort(l.wan.addr(f), 31001), "wan0", "the new port, out and back, "+f.name)
		wantNoAnswer(t, l.lan.ns, "udp", joinPort(l.wan.addr(f), 31000), "the old port, "+f.name)
	}
	if got := l.b.revisions(); got != rev {
		t.Errorf("set-ports made a revision: %d to %d", rev, got)
	}
	if got := ctEntries(l.b.NS, ipv4, l.lan.addr4); len(got) != 0 {
		t.Errorf("a stateless pair has conntrack entries: %v", got)
	}
}

// T-SVC-1, for /routing/rule: dst-service=https sends TCP 443 by the other table and leaves TCP 80
// alone, read from captures on each WAN as well as from who answers, and a dynamic service's
// set-ports rewrites the kernel's rules with no commit.
func TestRoutingRuleByService(t *testing.T) {
	b := newFWBox(t, "fw")
	w1, w2 := wan(t, b, 1, "isp1"), wan(t, b, 2, "isp2")
	for _, port := range []int{80, 443, 7100, 7200} {
		serve(t, w1.NS, "tcp", ":"+fmt.Sprint(port), "isp1")
		serve(t, w2.NS, "tcp", ":"+fmt.Sprint(port), "isp2")
	}
	b.Start()
	x := b.Begin()
	addWAN(x, w1)
	addWAN(x, w2)
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan1", "wan2"}})
	x.Add("/routing/table", obj{"name": "alt"})
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w1.gw(f)}})
		x.Add(f.route(), obj{"dst-address": f.pick("0.0.0.0/0", "::/0"), "gateway": []string{w2.gw(f)}, "routing-table": "alt"})
	}
	dyn := x.Add("/firewall/service-list", obj{"name": "dyn", "protocol": []string{"tcp"}, "dst-port": []string{"7100"}, "owner": "script:x"})
	rule := x.Add("/routing/rule", obj{"dst-service": []string{"https", "dyn"}, "table": "alt"})
	x.apply()
	// What the kernel has: one rule per protocol and port, at one preference.
	for _, f := range both {
		var prefs []int
		var ports []string
		for _, r := range b.NS.rules(f) {
			port := show(r["dport"]) + show(r["dport_start"])
			if port == "" {
				continue
			}
			prefs = append(prefs, num(r["priority"]))
			ports = append(ports, show(r["ipproto"])+" "+port)
		}
		if len(prefs) != 2 || prefs[0] != prefs[1] {
			t.Errorf("%s: wanted two kernel rules at one preference, got %v %v", f.name, prefs, ports)
		}
	}
	steer := func(f family, port int) (string, int, int) {
		t.Helper()
		c1 := pcapCount(t, w1.NS, w1.far, fmt.Sprintf("tcp dst port %d", port))
		c2 := pcapCount(t, w2.NS, w2.far, fmt.Sprintf("tcp dst port %d", port))
		got := ask(t, b.NS, "tcp", joinPort(farIP(f), port), "", 0)
		time.Sleep(100 * time.Millisecond)
		return got, c1(), c2()
	}
	for _, f := range both {
		for _, c := range []struct {
			port int
			want string
		}{{443, "isp2"}, {80, "isp1"}, {7100, "isp2"}, {7200, "isp1"}} {
			got, n1, n2 := steer(f, c.port)
			if got != c.want {
				t.Errorf("%s: TCP %d answered by %q, wanted %q", f.name, c.port, got, c.want)
			}
			if (c.want == "isp2") != (n2 > 0 && n1 == 0) {
				t.Errorf("%s: TCP %d: %d packets on the first WAN, %d on the second, wanted it on %s alone", f.name, c.port, n1, n2, c.want)
			}
		}
	}
	rev := b.revisions()
	b.Action("/rest/firewall/service-list/"+dyn+"/action/set-ports", obj{"owner": "script:x", "dst-port": []string{"7200"}})
	eventually(t, 10*time.Second, "the kernel's rules follow set-ports", func() bool {
		return strings.Contains(fmt.Sprint(b.NS.rules(ipv4)), "7200")
	})
	for _, f := range both {
		if got, _, _ := steer(f, 7200); got != "isp2" {
			t.Errorf("%s: after set-ports, 7200 answered by %q", f.name, got)
		}
		if got, _, _ := steer(f, 7100); got != "isp1" {
			t.Errorf("%s: after set-ports, 7100 answered by %q", f.name, got)
		}
		if got, _, _ := steer(f, 443); got != "isp2" {
			t.Errorf("%s: after set-ports, https moved: %q", f.name, got)
		}
	}
	if got := b.revisions(); got != rev {
		t.Errorf("set-ports made a revision: %d to %d", rev, got)
	}
	// With ip-protocol, or a service of ICMP types, it's refused.
	y := b.Begin()
	y.Set("/routing/rule", rule, obj{"ip-protocol": "tcp"})
	if r := y.CommitRaw(); r.Status == "applied" || !r.hasProblem("E-RULE-SERVICE", "error") {
		t.Errorf("dst-service with ip-protocol: %s", r)
	}
	y.Discard()
	y = b.Begin()
	y.Set("/routing/rule", rule, obj{"dst-service": []string{"ping"}})
	if r := y.CommitRaw(); r.Status == "applied" || !r.hasProblem("E-RULE-SERVICE", "error") {
		t.Errorf("a service of ICMP types: %s", r)
	}
	y.Discard()
}

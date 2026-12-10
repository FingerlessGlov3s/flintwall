//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
)

// T-SVC-1 for a service's own src-port, A-172, on both families. On dst-service it's matched against
// the source port, and on src-service against the destination port, each beside a near miss that
// differs only in that port, with the service's ports right. The set holds all three parts, read from
// nft. The simulator answers by both ports. A routing rule with the service has the source port too,
// read from the kernel's rules.
func TestServiceSourcePorts(t *testing.T) {
	l := newServiceLab(t)
	x := l.b.Begin()
	x.Add("/firewall/service-list", obj{"name": "peer", "protocol": []string{"udp"}, "dst-port": []string{"5353"}, "src-port": []string{"123"}})
	x.Add("/firewall/service-list", obj{"name": "fromhi", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "src-port": []string{"40000-40100"}})
	x.Add("/firewall/service-list", obj{"name": "rev", "protocol": []string{"udp"}, "dst-port": []string{"31000"}, "src-port": []string{"31001"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "dst-service": []string{"peer", "fromhi"}, "name": "to-peer"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "src-service": []string{"rev"}, "name": "from-rev"})
	x.Add("/routing/table", obj{"name": "alt"})
	x.Add("/routing/rule", obj{"dst-service": []string{"peer"}, "table": "alt"})
	x.apply()
	src := func(f family, port int) string { return joinPort(l.lan.addr(f), port) }
	for _, f := range fams {
		for _, c := range []struct {
			proto      string
			dport      int
			sport      int
			want, what string
		}{
			{"udp", 5353, 123, "wan0", "dst-service with src-port 123, from 123"},
			{"udp", 5353, 124, "", "the near miss, from 124"},
			{"tcp", 443, 40050, "wan0", "a range of source ports, from inside it"},
			{"tcp", 443, 40200, "", "the near miss, from outside it"},
			{"udp", 31001, 31000, "wan0", "src-service, to the service's own source port"},
			{"udp", 31000, 31000, "", "the near miss, to another port"},
		} {
			if got := ask(t, l.lan.ns, c.proto, joinPort(l.wan.addr(f), c.dport), src(f, c.sport), 0); got != c.want {
				t.Errorf("%s: %s: %s %d from %d answered by %q, wanted %q", f.name, c.what, c.proto, c.dport, c.sport, got, c.want)
			}
		}
		for _, c := range []struct {
			sport int
			want  bool
		}{{123, true}, {124, false}} {
			sim := l.b.Action("/rest/firewall/simulate/action/evaluate", obj{"src": l.lan.addr(f), "dst": l.wan.addr(f), "dst-service": "peer", "sport": c.sport, "in-interface": "lan0"})
			answers, _ := sim["answers"].([]any)
			if len(answers) != 1 || (answers[0].(obj)["rule"] == "to-peer") != c.want {
				t.Errorf("%s: the simulator, dst-service=peer from %d: %v", f.name, c.sport, sim)
			}
		}
		found := false
		for _, r := range l.b.NS.rules(f) {
			if show(r["ipproto"]) == "udp" && show(r["dport"]) == "5353" && show(r["sport"]) == "123" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no kernel rule with udp, dport 5353 and sport 123: %v", f.name, l.b.NS.rules(f))
		}
	}
	list := nftList(t, l.b.NS)
	for _, want := range []string{"meta l4proto . th dport . th sport @svcs_peer", "meta l4proto . th sport . th dport @svcs_rev", "udp . 5353 . 123", "tcp . 443 . 40000-40100"} {
		if !strings.Contains(list, want) {
			t.Errorf("the listing doesn't have %q:\n%s", want, list)
		}
	}
	if !strings.Contains(fmt.Sprint(l.b.Action("/rest/firewall/service-list/peer/action/compile", obj{})["set"]), "svcs_peer") {
		t.Error("the compile view doesn't name the set of three")
	}
	y := l.b.Begin()
	y.Add("/firewall/service-list", obj{"name": "bad", "protocol": []string{"icmp"}, "src-port": []string{"5"}})
	if r := y.CommitRaw(); r.Status == "applied" || !r.hasProblem("E-FW-31", "error") {
		t.Errorf("src-port on a protocol with no ports: %s", r)
	}
	y.Discard()
}

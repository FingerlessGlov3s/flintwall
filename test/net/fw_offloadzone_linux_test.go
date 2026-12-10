//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// An interface that moves to another zone changes the zone sets and the dispatch chains and no
// pair chain, and an offloaded flow skips every rule, so it would go on past a zone that has no way out
// for it. LAN holds lan0 and lan1 with an offloaded LAN to WAN pair; lan1 moves to GUEST, which has no
// rule to WAN. The flow from lan1 must stop being offloaded and stop (its connection is gone from the
// table, and a new one from lan1 is denied). A-2104: the long flow of the zone's other interface,
// lan0, stays offloaded, as the packet path's records say which interfaces each flow uses; a purge
// by zone, as before, would end it, and this test then fails. The other control is a pair of a zone
// that did not change (OTHER to WAN, offload on), whose flow must stay offloaded: a purge that ended
// every offloaded flow would end it too. Both families, each on its own conntrack table.
func TestOffloadEndsWhenAnInterfaceChangesZone(t *testing.T) {
	for _, f := range fams {
		f := f
		t.Run(f.name, func(t *testing.T) {
			b := newFWBox(t, "fw")
			lan0, lan1, wan, oth := addHost(t, b, "lan0", 1), addHost(t, b, "lan1", 3), addHost(t, b, "wan0", 2), addHost(t, b, "oth0", 4)
			b.Start()
			x := b.Begin()
			lan0.addrRows(x)
			lan1.addrRows(x)
			wan.addrRows(x)
			oth.addrRows(x)
			x.Set("/firewall/settings", "", obj{"flow-offload": "software"})
			x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0", "lan1"}})
			x.Add("/firewall/zone", obj{"name": "GUEST", "interfaces": []string{"dmz0"}})
			x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
			x.Add("/firewall/zone", obj{"name": "OTHER", "interfaces": []string{"oth0"}})
			x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
			x.Add("/firewall/rule", obj{"from": "OTHER", "to": "WAN", "name": "out-other"})
			x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "offload": true})
			x.Add("/firewall/policy", obj{"from": "OTHER", "to": "WAN", "offload": true})
			x.apply()
			stopA := serveStream(t, wan.ns, joinPort(wan.addr(f), 6003))
			defer stopA()
			stopB := serveStream(t, wan.ns, joinPort(wan.addr(f), 6004))
			defer stopB()
			stopC := serveStream(t, wan.ns, joinPort(wan.addr(f), 6005))
			defer stopC()
			c0 := connectAndWait(t, oth.ns, oth.addr(f), joinPort(wan.addr(f), 6003))
			defer c0()
			c1 := connectAndWait(t, lan1.ns, lan1.addr(f), joinPort(wan.addr(f), 6004))
			defer c1()
			c2 := connectAndWait(t, lan0.ns, lan0.addr(f), joinPort(wan.addr(f), 6005))
			defer c2()
			offloaded := func(port string) bool {
				for _, e := range ctEntries(b.NS, f, "dport="+port) {
					if strings.Contains(e, "OFFLOAD") {
						return true
					}
				}
				return false
			}
			eventually(t, 5*time.Second, "the three flows are offloaded", func() bool { return offloaded("6003") && offloaded("6004") && offloaded("6005") })
			// The connection's id: one the purge deleted and the next packet made again has another.
			idOf := func(port string) string {
				out, _ := b.NS.Try("conntrack", "-L", "-f", f.pick("ipv4", "ipv6"), "-o", "id")
				for _, e := range strings.Split(out, "\n") {
					if !strings.Contains(e, "dport="+port+" ") {
						continue
					}
					for _, w := range strings.Fields(e) {
						if strings.HasPrefix(w, "id=") {
							return w
						}
					}
				}
				return ""
			}
			lan0Flow := idOf("6005")

			x = b.Begin()
			x.Set("/firewall/zone", "LAN", obj{"interfaces": []string{"lan0"}})
			x.Set("/firewall/zone", "GUEST", obj{"interfaces": []string{"dmz0", "lan1"}})
			x.apply()
			// Ended means gone from the table (the flow is deleted, so its next packet is judged afresh).
			eventually(t, 5*time.Second, "the moved interface's flow is no longer offloaded", func() bool { return !offloaded("6004") })
			if len(ctEntries(b.NS, f, "dport=6004")) > 0 && offloaded("6004") {
				t.Errorf("lan1's flow stays offloaded after lan1 moved to a zone with no way out: %v", ctEntries(b.NS, f, "dport=6004"))
			}
			// The control: a zone that did not change keeps its flow offloaded.
			if !offloaded("6003") {
				t.Errorf("the flow of a zone that did not change lost its offload: %v", ctEntries(b.NS, f, "dport=6003"))
			}
			// A-2104: the zone's other interface keeps its flow, the same connection, still offloaded.
			if !offloaded("6005") || lan0Flow == "" || idOf("6005") != lan0Flow {
				t.Errorf("lan0's long flow, in the zone that changed, was ended or lost its offload when lan1 moved (was %s): %v", lan0Flow, ctEntries(b.NS, f, "dport=6005"))
			}
			// And the new zone's policy is what a new connection meets: denied from lan1, still allowed
			// from lan0.
			serve(t, wan.ns, "tcp", joinPort(wan.addr(f), 7001), "ok")
			wantNoAnswer(t, lan1.ns, "tcp", joinPort(wan.addr(f), 7001), "from lan1, now in GUEST")
			wantAnswer(t, lan0.ns, "tcp", joinPort(wan.addr(f), 7001), "ok", "from lan0, still in LAN")
			wantAnswer(t, oth.ns, "tcp", joinPort(wan.addr(f), 7001), "ok", "from the zone that did not change")
		})
	}
}

// T-ALIAS-12, A-2100 on a running box: a hostname that has never resolved (a name under .invalid never does), with
// none kept, does what each rule's unresolved-hostname says. Each port has its own drop rule:
//
//	7200 drop on the name, default match-nothing: answers, as the deny matches nothing for the name
//	7201 drop on the name, match-everything: no answer, as the deny takes every address in its place
//	7202 drop on the negated name, default: no answer, as a negation stays on the safe side
//	7203 drop on an alias of the server's own addresses: no answer (7200's control: a deny of that
//	     shape does drop, so 7200's answer is the setting and not a deny that never works)
//	7204 no rule of its own: answers (the control for 7201 and 7202: the server is there and the
//	     accept that follows the drops passes it)
//
// Both families. The rules' unresolved-hostnames status and the simulator say which way each went, and
// the never-resolved alarm is raised. Literal addresses of other hosts in place of the name then let
// 7201 through and clear the alarm.
func TestUnresolvedHostnameRuleSettingOnTheBox(t *testing.T) {
	z := newThreeZones(t)
	serveAll(t, z.wan, []int{7200, 7201, 7202, 7203, 7204}, nil)
	x := z.b.Begin()
	al := x.Add("/firewall/alias-list", obj{"name": "blocked", "type": "host", "entries": []string{"never-resolves.invalid"}})
	x.Add("/firewall/alias-list", obj{"name": "server", "type": "host", "entries": []string{z.wan.addr4, z.wan.addr6}})
	drop := func(port, alias, name string, more obj) string {
		o := obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{port}, "dst-alias": alias, "action": "drop", "name": name}
		for k, v := range more {
			o[k] = v
		}
		return x.Add("/firewall/rule", o)
	}
	nothing := drop("7200", "blocked", "d-nothing", nil)
	everything := drop("7201", "blocked", "d-everything", obj{"unresolved-hostname": "match-everything"})
	neg := drop("7202", "!blocked", "d-negated", nil)
	drop("7203", "server", "d-literal", nil)
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "rest"})
	x.apply()
	for _, f := range fams {
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 7200), z.wan.name, "a default deny on a name with no answer matches nothing for it, "+f.name)
		wantNoAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 7201), "a match-everything deny on a name with no answer, "+f.name)
		wantNoAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 7202), "a default deny on the negated name, "+f.name)
		wantNoAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 7203), "the control: a deny on the server's own addresses, "+f.name)
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 7204), z.wan.name, "the control: a port with no deny, "+f.name)
	}
	// Status: which way each rule went, as applied.
	status := func(id string) string {
		var out []string
		if l, ok := z.b.Status("/firewall/rule", id)["unresolved-hostnames"].([]any); ok {
			for _, v := range l {
				out = append(out, fmt.Sprint(v))
			}
		}
		return strings.Join(out, "; ")
	}
	for _, c := range []struct{ id, want string }{
		{nothing, "matches nothing for them (unresolved-hostname=match-nothing)"},
		{everything, "denies every address in their place until they answer (unresolved-hostname=match-everything)"},
		{neg, "the alias is negated, so this rule denies every address in its place"},
	} {
		if got := status(c.id); !strings.Contains(got, c.want) || !strings.Contains(got, "never-resolves.invalid") {
			t.Errorf("rule status unresolved-hostnames: %q, want it to say %q", got, c.want)
		}
	}
	// The simulator agrees with the traffic, and says why.
	for _, f := range fams {
		for _, c := range []struct {
			port          int
			rule, verdict string
		}{{7200, "rest", "accepted"}, {7201, "d-everything", "dropped"}, {7202, "d-negated", "dropped"}} {
			got := z.b.Action("/rest/firewall/simulate/action/evaluate", obj{"src": z.lan.addr(f), "dst": z.wan.addr(f), "proto": "tcp", "dport": c.port, "sport": 40000, "in-interface": "lan0"})
			if got["rule"] != c.rule || got["verdict"] != c.verdict || !strings.Contains(fmt.Sprint(got["unresolved-hostnames"]), "never-resolves.invalid") {
				t.Errorf("%s, port %d: the simulator says %v", f.name, c.port, got)
			}
		}
	}
	// Two lookups of up to 5 s each, then the alarm.
	eventually(t, 40*time.Second, "the alarm for the unresolved name", func() bool {
		return contains(z.b.alarms(), "alias-hostname-failed:never-resolves.invalid")
	})
	t.Logf("alarms: %v", z.b.alarms())
	x = z.b.Begin()
	x.Set("/firewall/alias-list", al, obj{"entries": []string{"192.0.2.99", "2001:db8:ffff::99"}})
	x.apply()
	for _, f := range fams {
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 7201), z.wan.name, "the match-everything deny on literal addresses of other hosts, "+f.name)
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 7200), z.wan.name, "the default deny on literal addresses of other hosts, "+f.name)
		wantNoAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 7202), "the negated deny on literal addresses of other hosts, "+f.name)
	}
	if got := status(everything); got != "" {
		t.Errorf("rule status still names an unresolved hostname: %q", got)
	}
	// Alerts are read when the engine next reconciles, and a lookup already running reports when it ends.
	eventually(t, 90*time.Second, "the alarm to clear with the name", func() bool {
		return !contains(z.b.alarms(), "alias-hostname-failed:never-resolves.invalid")
	})
}

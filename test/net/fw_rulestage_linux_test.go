//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// T-MATCH-1 for stage=raw: a drop ahead of connection tracking. A mangle row counting what conntrack
// calls new shows the packet never got there, against the same rule at stage=forward, where it did.
// The router's own pair, to=self, takes it too.
func TestStageRawDropsAheadOfConntrack(t *testing.T) {
	l := newMatchLab(t)
	x := l.b.Begin()
	seen := x.Add("/firewall/mangle", obj{"chain": "prerouting", "action": "mark-packet", "new-packet-mark": "seen", "connection-state": []string{"new"}, "protocol": []string{"udp"}, "dst-port": []string{"7300"}})
	rest := x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "the-rest"})
	x.commitAcked()
	for _, stage := range []string{"forward", "raw"} {
		y := l.b.Begin()
		id := y.AddBefore("/firewall/rule", rest, obj{"from": "LAN", "to": "WAN", "stage": stage, "action": "drop", "protocol": []string{"udp"}, "dst-port": []string{"7300"}})
		y.commitAcked()
		for _, f := range fams {
			s0, d0 := nftCounter(t, l.b.NS, "c_"+seen), nftCounter(t, l.b.NS, "c_"+id)
			var pkts []rawPkt
			for i := 0; i < 5; i++ {
				p := newPkt(l.lan.addr(f), l.wan.addr(f))
				p.sport, p.dport = uint16(43000+i), 7300
				pkts = append(pkts, p)
			}
			if n := l.arrives(t, f, pkts...); n != 0 {
				t.Errorf("%s, stage=%s: %d of 5 got past the drop", f.name, stage, n)
			}
			s1, d1 := nftCounter(t, l.b.NS, "c_"+seen), nftCounter(t, l.b.NS, "c_"+id)
			if d1-d0 != 5 {
				t.Errorf("%s, stage=%s: the drop counted %d of 5", f.name, stage, d1-d0)
			}
			if stage == "raw" && s1 != s0 {
				t.Errorf("%s, stage=raw: conntrack saw %d of them as new, so the drop wasn't ahead of it", f.name, s1-s0)
			}
			if stage == "forward" && s1-s0 != 5 {
				t.Errorf("%s, stage=forward, the control: conntrack saw %d of 5 as new, so the raw case says nothing", f.name, s1-s0)
			}
			if got := ctEntries(l.b.NS, f, "dport=7300"); len(got) != 0 {
				t.Errorf("%s, stage=%s: conntrack holds %v", f.name, stage, got)
			}
			// Another port, past the-rest, still passes, so the drop is only what it says.
			p := newPkt(l.lan.addr(f), l.wan.addr(f))
			p.dport = 7301
			if n := l.arrives(t, f, p); n != 1 {
				t.Errorf("%s, stage=%s: another port, past the-rest: %d arrived", f.name, stage, n)
			}
		}
		l.dropRule(id)
	}
	// To the box itself.
	y := l.b.Begin()
	pings := y.Add("/firewall/rule", obj{"from": "LAN", "to": "self", "protocol": []string{"icmp"}, "name": "pings"})
	y.commitAcked()
	for _, f := range fams {
		if !l.lan.ns.Ping(l.lan.gw(f)) {
			t.Errorf("%s: a ping to the box, the control, got no answer", f.name)
		}
	}
	y = l.b.Begin()
	drop := y.AddBefore("/firewall/rule", pings, obj{"from": "LAN", "to": "self", "stage": "raw", "action": "drop", "protocol": []string{"icmp"}, "icmp-type": []string{"echo-request"}})
	y.commitAcked()
	for _, f := range fams {
		if l.lan.ns.Ping(l.lan.gw(f)) {
			t.Errorf("%s: a ping to the box got past stage=raw", f.name)
		}
	}
	if nftCounter(t, l.b.NS, "c_"+drop) == 0 {
		t.Error("the drop to the box counted nothing")
	}
	// Only a drop, and only what a packet carries, is taken.
	for _, bad := range []obj{{"action": "accept"}, {"action": "drop", "connection-state": []string{"new"}}} {
		z := l.b.Begin()
		fields := obj{"from": "LAN", "to": "WAN", "stage": "raw"}
		for k, v := range bad {
			fields[k] = v
		}
		z.Add("/firewall/rule", fields)
		if r := z.CommitRaw(); r.Status == "applied" || !r.hasProblem("E-FW-09", "error") {
			t.Errorf("stage=raw with %v: %s", bad, r)
		}
		z.Discard()
	}
}

// add-dst-to-alias puts the destination in the alias, on each family, and not the source, read from
// the alias's own set in the kernel.
func TestAddDestinationToAlias(t *testing.T) {
	l := newMatchLab(t)
	x := l.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "dsts", "type": "host"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "add-dst-to-alias": "dsts", "alias-timeout": "10m", "name": "out"})
	x.commitAcked()
	for _, f := range fams {
		wantAnswer(t, l.lan.ns, "udp", joinPort(l.wan.addr(f), 6000), "wan0", "through the rule, "+f.name)
		set := nftSet(t, l.b.NS, fmt.Sprintf("ld_dsts_v%d", f.v))
		if !strings.Contains(set, l.wan.addr(f)) {
			t.Errorf("%s: the destination isn't in the alias's set: %s", f.name, set)
		}
		if strings.Contains(set, l.lan.addr(f)) {
			t.Errorf("%s: the source went in too: %s", f.name, set)
		}
	}
}

// offload=no keeps a rule's connections out of the flowtable, in a pair that offloads, read from the
// kernel's flag on each connection, against another rule's in the same pair as the control.
func TestRuleOffloadNo(t *testing.T) {
	l := newMatchLab(t)
	x := l.b.Begin()
	x.Set("/firewall/settings", "", obj{"flow-offload": "software"})
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "WAN", "offload": true})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"6200"}, "offload": "no", "name": "kept"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"6201"}, "name": "offloaded"})
	x.commitAcked()
	for _, f := range fams {
		for _, port := range []int{6200, 6201} {
			stop := serveStream(t, l.wan.ns, joinPort(l.wan.addr(f), port))
			defer stop()
			c := connectAndWait(t, l.lan.ns, l.lan.addr(f), joinPort(l.wan.addr(f), port))
			defer c()
		}
		offloaded := func(port int) bool {
			for _, e := range ctEntries(l.b.NS, f, fmt.Sprintf("dport=%d", port)) {
				if strings.Contains(e, "OFFLOAD") {
					return true
				}
			}
			return false
		}
		eventually(t, 10*time.Second, f.name+": the control is offloaded", func() bool { return offloaded(6201) })
		if offloaded(6200) {
			t.Errorf("%s: the connection of an offload=no rule is offloaded", f.name)
		}
		if got := ctEntries(l.b.NS, f, "dport=6200"); len(got) == 0 || !strings.Contains(got[0], "ESTABLISHED") {
			t.Errorf("%s: the offload=no connection isn't there to say anything: %v", f.name, got)
		}
	}
}

// log-level and log-flags, with log-target=kernel, read from the kernel's log with its levels. A
// namespace's log lines only reach it with nf_log_all_netns on, which the test turns on and back.
func TestRuleLogLevelAndFlags(t *testing.T) {
	l := newMatchLab(t)
	was := strings.TrimSpace(run(t, "sysctl", "-n", "net.netfilter.nf_log_all_netns"))
	run(t, "sysctl", "-qw", "net.netfilter.nf_log_all_netns=1")
	defer run(t, "sysctl", "-qw", "net.netfilter.nf_log_all_netns="+was)
	serveAll(t, l.wan, []int{6300, 6301}, nil)
	x := l.b.Begin()
	x.Set("/firewall/settings", "", obj{"log-target": "kernel"})
	// The kernel log keeps what earlier runs logged, so this run's lines have a prefix of their own.
	stamp := fmt.Sprint(time.Now().UnixNano() % 1000000000)
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"6300"}, "log": true, "log-prefix": "lvl-info-" + stamp + " ", "log-level": "info", "log-flags": []string{"tcp-sequence", "ip-options"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"6301"}, "log": true, "log-prefix": "lvl-warn-" + stamp + " "})
	x.commitAcked()
	for _, f := range fams {
		wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 6300), "wan0", "the logged rule, "+f.name)
		wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 6301), "wan0", "the control, "+f.name)
	}
	logs := run(t, "dmesg", "-r")
	line := func(prefix string) string {
		for _, s := range strings.Split(logs, "\n") {
			if strings.Contains(s, prefix) {
				return s
			}
		}
		return ""
	}
	info, warn := line("lvl-info-"+stamp+" "), line("lvl-warn-"+stamp+" ")
	if !strings.HasPrefix(info, "<6>") || !strings.Contains(info, "SEQ=") {
		t.Errorf("log-level=info with tcp-sequence: %q", info)
	}
	if !strings.HasPrefix(warn, "<4>") || strings.Contains(warn, "SEQ=") {
		t.Errorf("the control, at the default level with no flags: %q", warn)
	}
	// With nflog, they'd do nothing, and that's said.
	y := l.b.Begin()
	y.Set("/firewall/settings", "", obj{"log-target": "nflog"})
	if r := y.CommitRaw(); !r.hasProblem("W-FW-51", "warning") {
		t.Errorf("log-level with nflog: %s", r)
	}
	y.Discard()
}

// A mangle row's set-priority is what a rule's priority match then sees, on both families, against a
// port it doesn't change. clear-df clears IPv4's do-not-fragment, read from a capture at the far side,
// against a packet it doesn't touch.
func TestMangleSetPriorityAndClearDF(t *testing.T) {
	l := newMatchLab(t)
	x := l.b.Begin()
	x.Add("/firewall/mangle", obj{"chain": "forward", "action": "set-priority", "set-priority": 0x10005, "protocol": []string{"udp"}, "dst-port": []string{"7500"}})
	byPrio := x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "priority": 0x10005, "name": "by-priority"})
	x.commitAcked()
	for _, f := range fams {
		p := newPkt(l.lan.addr(f), l.wan.addr(f))
		p.dport = 7500
		if n := l.arrives(t, f, p); n != 1 {
			t.Errorf("%s: the priority the mangle row set didn't let it through: %d", f.name, n)
		}
		p.dport = 7501
		if n := l.arrives(t, f, p); n != 0 {
			t.Errorf("%s: a port the mangle row doesn't touch got through by priority: %d", f.name, n)
		}
	}
	if nftCounter(t, l.b.NS, "c_"+byPrio) != 2 {
		t.Errorf("the priority rule counted %d, wanted one on each family", nftCounter(t, l.b.NS, "c_"+byPrio))
	}
	y := l.b.Begin()
	y.Del("/firewall/rule", byPrio)
	y.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
	y.Add("/firewall/mangle", obj{"chain": "forward", "action": "clear-df", "protocol": []string{"udp"}, "dst-port": []string{"7600"}})
	y.commitAcked()
	df := func(port uint16) string {
		stop := capText(t, l.wan.ns, "e0", fmt.Sprintf("ip and udp and dst port %d", port))
		p := newPkt(l.lan.addr4, l.wan.addr4)
		p.dport, p.df = port, true
		sendRaw(t, l.lan.ns, p.bytes())
		return stop()
	}
	if text := df(7600); !strings.Contains(text, "flags [none]") {
		t.Errorf("clear-df: the far side saw: %s", text)
	}
	if text := df(7601); !strings.Contains(text, "flags [DF]") {
		t.Errorf("the control, a port clear-df doesn't touch, should keep DF: %s", text)
	}
}

// T-MATCH-1 for a zone's rpf: a source from the WAN's subnet, arriving on the LAN, is dropped by
// strict and not by loose, as a route back exists, just not by that interface. A source with no route
// back at all is dropped by both. off drops neither, which is the control, and the LAN's own source
// passes in every mode. Read from the far side and the zone's own counter.
func TestZoneRPF(t *testing.T) {
	l := newMatchLab(t)
	x := l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "out"})
	// The kernel's own filter, loose by default here, would answer for IPv4 before the zone's could.
	x.Set("/ip/settings", "", obj{"rp-filter": "no"})
	x.commitAcked()
	wrongWay := func(f family) string { return f.pick("10.2.0.77", "2001:db8:1002::77") }
	nowhere := func(f family) string { return f.pick("198.51.100.77", "2001:db8:ffff::77") }
	for _, c := range []struct {
		mode              string
		wrongWay, nowhere int
	}{{"no", 1, 1}, {"strict", 0, 0}, {"loose", 1, 0}} {
		y := l.b.Begin()
		y.Set("/firewall/zone", "LAN", obj{"rpf": c.mode})
		y.commitAcked()
		for _, f := range fams {
			if n := l.arrives(t, f, newPkt(l.lan.addr(f), l.wan.addr(f))); n != 1 {
				t.Errorf("%s, rpf=%s: the LAN's own source: %d arrived", f.name, c.mode, n)
			}
			if n := l.arrives(t, f, newPkt(wrongWay(f), l.wan.addr(f))); n != c.wrongWay {
				t.Errorf("%s, rpf=%s: a source whose route back is by another interface: %d arrived, wanted %d", f.name, c.mode, n, c.wrongWay)
			}
			if n := l.arrives(t, f, newPkt(nowhere(f), l.wan.addr(f))); n != c.nowhere {
				t.Errorf("%s, rpf=%s: a source with no route back: %d arrived, wanted %d", f.name, c.mode, n, c.nowhere)
			}
		}
		if c.mode != "no" && nftCounter(t, l.b.NS, "p_rpf_LAN") == 0 {
			t.Errorf("rpf=%s: the zone's counter counted nothing", c.mode)
		}
	}
}

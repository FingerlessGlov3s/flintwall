//go:build linux

package nettest

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A rule marked for tracking isn't lost in a pair that doesn't need it: a to=any rule lands in both.
func TestTrackRowsInEitherKindOfPair(t *testing.T) {
	z := newThreeZones(t)
	serveAll(t, z.wan, []int{443, 80}, nil)
	serveAll(t, z.dmz, []int{443, 80}, nil)
	x := z.b.Begin()
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "DMZ", "tracking": "stateless"})
	x.Add("/firewall/policy", obj{"from": "DMZ", "to": "LAN", "tracking": "stateless", "default-action": "accept"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "any", "track": "no", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "both-kinds"})
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "track": "no", "protocol": []string{"tcp"}, "src-port": []string{"443"}, "name": "replies"})
	x.commitAcked()
	for _, f := range fams {
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.dmz.addr(f), 443), "dmz0", "track=no in a stateless pair, "+f.name)
		wantNoAnswer(t, z.lan.ns, "tcp", joinPort(z.dmz.addr(f), 80), "another port in that pair, "+f.name)
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 443), "wan0", "track=no in a stateful pair, "+f.name)
		wantNoAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 80), "another port in that pair, "+f.name)
	}
	// A track= rule only accepts: anything else is refused rather than quietly accepting.
	y := z.b.Begin()
	y.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "track": "no", "action": "drop", "name": "no"})
	if r := y.CommitRaw(); r.Status == "applied" || !r.hasProblem("E-FW-09", "error") {
		t.Errorf("a track= drop was taken: %s", r)
	}
}

// A dynamic service with no ports yet opens nothing, on either family, until its owner gives it some.
func TestDynamicServiceWaitsForItsPorts(t *testing.T) {
	l := newAliasLab(t)
	serveMany(t, l.wan.ns, "dyn", []string{l.wan.addr4, l.wan.addr6}, []int{31000, 31001}, nil)
	x := l.b.Begin()
	dyn := x.Add("/firewall/service-list", obj{"name": "dyn", "protocol": []string{"tcp"}, "owner": "script:vpn"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "dst-service": []string{"dyn"}, "name": "by-dyn"})
	x.commitAcked()
	for _, f := range fams {
		wantNoAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 31000), "a dynamic service with no ports, "+f.name)
		wantNoAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 443), "a dynamic service with no ports, "+f.name)
		wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 80), "wan0", "the control on the same path, "+f.name)
	}
	l.b.Action("/rest/firewall/service-list/"+dyn+"/action/set-ports", obj{"owner": "script:vpn", "dst-port": []string{"31000"}})
	for _, f := range fams {
		wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 31000), "dyn", "the port it was given, "+f.name)
		wantNoAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 31001), "another port, "+f.name)
	}
}

// A companion row lets in its own rule's traffic, and not another rule's to the same host, or a source
// its rule doesn't take.
func TestCompanionIsOnlyItsOwnRule(t *testing.T) {
	l := newAliasLab(t)
	other := addHost(t, l.b, "wan1", 3)
	x := l.b.Begin()
	other.addrRows(x)
	x.Set("/firewall/zone", "WAN", obj{"interfaces": []string{"wan0", "wan1"}})
	for _, f := range fams {
		// The port forward with a companion, limited to one source. Another to the same host, with none.
		x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-interface": "wan0", "dst-address": []string{l.wan.gw(f)}, "src-address": []string{l.wan.addr(f)}, "protocol": []string{"tcp"}, "dst-port": []string{"8080"},
			"to-addresses": l.lan.addr(f), "to-ports": "443", "companion-accept": true, "name": "with-" + f.name})
		x.Add("/firewall/nat", obj{"family": f.name, "action": "dest-nat", "in-interface": "wan0", "dst-address": []string{l.wan.gw(f)}, "protocol": []string{"tcp"}, "dst-port": []string{"8081"},
			"to-addresses": l.lan.addr(f), "to-ports": "443", "name": "without-" + f.name})
	}
	x.commitAcked()
	for _, f := range fams {
		wantAnswer(t, l.wan.ns, "tcp", joinPort(l.wan.gw(f), 8080), "lan0", "the rule with a companion, "+f.name)
		wantNoAnswer(t, l.wan.ns, "tcp", joinPort(l.wan.gw(f), 8081), "another rule to the same host, "+f.name)
	}
}

// One protocol of one family in a list doesn't lose the rule on the other family: a drop stays a drop.
func TestDropKeepsBothFamilies(t *testing.T) {
	l := newAliasLab(t)
	serveAll(t, l.wan, nil, []int{53})
	x := l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp", "ipv6-icmp"}, "action": "drop", "name": "drop-tcp"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "name": "the-rest"})
	x.apply()
	for _, f := range fams {
		wantNoAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 443), "TCP, dropped by a list with ipv6-icmp in it, "+f.name)
		wantAnswer(t, l.lan.ns, "udp", joinPort(l.wan.addr(f), 53), "wan0", "UDP, past that rule, "+f.name)
	}
}

// A negated literal of the other family: a drop covers this one, and an accept stays narrow.
func TestNegatedLiteralOnTheOtherFamily(t *testing.T) {
	l := newAliasLab(t)
	serveAll(t, l.wan, nil, []int{53})
	x := l.b.Begin()
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "src-address": []string{"!192.0.2.99"}, "action": "drop", "name": "drop-all-but"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "after-it"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"53"}, "src-address": []string{"!192.0.2.99"}, "name": "accept-all-but"})
	x.apply()
	wantNoAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(ipv4), 443), "a drop on !a literal, from another address, ipv4")
	wantNoAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(ipv6), 443), "a drop on !an IPv4 literal, on IPv6, which later rows mustn't pass")
	wantAnswer(t, l.lan.ns, "udp", joinPort(l.wan.addr(ipv4), 53), "wan0", "an accept on !a literal, from another address, ipv4")
	wantNoAnswer(t, l.lan.ns, "udp", joinPort(l.wan.addr(ipv6), 53), "an accept on !an IPv4 literal, which stays on IPv4")
}

// A negated accept on an alias with part of its data missing, or that's disabled, lets nothing through.
func TestNegatedAliasWithDataMissing(t *testing.T) {
	l := newAliasLab(t)
	x := l.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "known", "type": "host", "entries": []string{"192.0.2.1", "2001:db8:ffff::1"}})
	x.Add("/firewall/alias-list", obj{"name": "feed", "type": "url-refresh", "url": "http://" + joinPort(l.wan.addr4, 1) + "/none", "allow-http": true})
	x.Add("/firewall/alias-list", obj{"name": "part", "type": "nested", "members": []string{"known", "feed"}})
	x.Add("/firewall/alias-list", obj{"name": "off", "type": "host", "entries": []string{"192.0.2.2", "2001:db8:ffff::2"}})
	id := l.acceptRule(x, "known", "src-alias")
	x.commitAcked()
	for _, f := range fams {
		l.checkAccept(t, f, "control: an alias not holding this host, positive, passes nothing", false)
	}
	y := l.b.Begin()
	y.Set("/firewall/rule", id, obj{"src-alias": "!known"})
	y.apply()
	for _, f := range fams {
		l.checkAccept(t, f, "control: !an alias not holding this host passes it", true)
	}
	y = l.b.Begin()
	y.Set("/firewall/rule", id, obj{"src-alias": "!part"})
	y.commitAcked()
	l.b.NS.Try("conntrack", "-F")
	for _, f := range fams {
		l.checkAccept(t, f, "!an alias with a member missing", false)
	}
	y = l.b.Begin()
	y.Set("/firewall/rule", id, obj{"src-alias": "!off"})
	y.commitAcked()
	for _, f := range fams {
		l.checkAccept(t, f, "control: !a live alias passes", true)
	}
	y = l.b.Begin()
	y.Set("/firewall/alias-list", "off", obj{"disabled": true})
	y.commitAcked()
	l.b.NS.Try("conntrack", "-F")
	for _, f := range fams {
		l.checkAccept(t, f, "!a disabled alias", false)
	}
}

// What a feed can write can't open the firewall, however it's written. It's refused, an alarm says so,
// and the last good data stays. The kernel's set is read, as well as traffic.
func TestAFeedCantOpenEverything(t *testing.T) {
	l := newAliasLab(t)
	feed := startFeed(t, l.wan.ns, joinPort(l.wan.addr4, 8000))
	feed.set(t, "192.0.2.1\n2001:db8:ffff::1\n")
	x := l.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "f", "type": "url-refresh", "url": feed.url, "allow-http": true, "refresh-interval": "1h"})
	l.acceptRule(x, "f", "src-alias")
	x.commitAcked()
	eventually(t, 15*time.Second, "the first data is in the set", func() bool { return strings.Contains(nftSet(t, l.b.NS, "l_f_v4"), "192.0.2.1") })
	for _, bad := range []string{
		"0.0.0.0-255.255.255.255\n192.0.2.1\n",
		"::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\n2001:db8:ffff::1\n",
		"0.0.0.0/0\n",
		"::/0\n",
	} {
		feed.set(t, bad)
		l.b.Action("/rest/firewall/alias-list/f/action/refresh", obj{})
		eventually(t, 15*time.Second, "the refusal is an alarm", func() bool { return strings.Contains(fmt.Sprint(l.b.alarms()), "alias-feed-failed:f") })
		for _, f := range fams {
			l.checkAccept(t, f, "after a feed of "+strings.TrimSpace(bad), false)
		}
		feed.set(t, "192.0.2.1\n2001:db8:ffff::1\n")
		l.b.Action("/rest/firewall/alias-list/f/action/refresh", obj{})
		eventually(t, 15*time.Second, "a good one clears it", func() bool { return !strings.Contains(fmt.Sprint(l.b.alarms()), "alias-feed-failed:f") })
	}
	// A negation isn't an address: the line is bad, the rest stands, and it opens nothing.
	feed.set(t, "!0.0.0.0/0\n!::/0\n192.0.2.1\n2001:db8:ffff::1\n192.0.2.3\n")
	l.b.Action("/rest/firewall/alias-list/f/action/refresh", obj{})
	eventually(t, 15*time.Second, "the good lines are in", func() bool { return strings.Contains(nftSet(t, l.b.NS, "l_f_v4"), "192.0.2.3") })
	for _, f := range fams {
		l.checkAccept(t, f, "after a feed with negated lines", false)
	}
	// A new URL: nothing of the old one stands for it.
	y := l.b.Begin()
	y.Set("/firewall/alias-list", "f", obj{"url": "http://" + joinPort(l.wan.addr4, 1) + "/none"})
	y.commitAcked()
	eventually(t, 15*time.Second, "the old URL's data is gone", func() bool {
		return !strings.Contains(nftSet(t, l.b.NS, "l_f_v4"), "192.0.2.3")
	})
}

// A feed whose alias is deleted takes its data with it, so a new alias of that name starts clean.
func TestAFeedsDataGoesWithItsAlias(t *testing.T) {
	l := newAliasLab(t)
	feed := startFeed(t, l.wan.ns, joinPort(l.wan.addr4, 8000))
	feed.set(t, l.lan.addr4+"\n"+l.lan.addr6+"\n")
	x := l.b.Begin()
	id := x.Add("/firewall/alias-list", obj{"name": "f", "type": "url-refresh", "url": feed.url, "allow-http": true})
	rid := l.acceptRule(x, "f", "src-alias")
	x.commitAcked()
	eventually(t, 15*time.Second, "the data is in", func() bool { return strings.Contains(nftSet(t, l.b.NS, "l_f_v4"), l.lan.addr4) })
	y := l.b.Begin()
	y.Del("/firewall/rule", rid)
	y.Del("/firewall/alias-list", id)
	y.commitAcked()
	eventually(t, 5*time.Second, "the file's gone", func() bool {
		m, _ := filepath.Glob(filepath.Join(l.b.dir, "root", "*", "feed-f.json"))
		return len(m) == 0
	})
}

// A file of the wrong kind isn't taken for a country database: it's an alarm, and aliases have no data.
func TestWrongKindOfDatabase(t *testing.T) {
	dir := t.TempDir()
	l := newAliasLab(t)
	_, asn := testDatabases(t, dir, map[string][]string{"GB": {"10.1.0.0/24"}}, map[uint32][]string{64500: {"10.1.0.0/24", "2001:db8:1000::/36"}})
	x := l.b.Begin()
	x.Set("/firewall/ip-database", "", obj{"provider": "file", "file": asn})
	x.Add("/firewall/alias-list", obj{"name": "uk", "type": "geoip", "geoip-country": []string{"GB"}})
	l.acceptRule(x, "uk", "src-alias")
	x.commitAcked()
	eventually(t, 15*time.Second, "the alarm", func() bool {
		l.b.Action("/rest/system/drift/action/repair", obj{})
		return strings.Contains(fmt.Sprint(l.b.alarms()), "ip-database-unreadable")
	})
	for _, f := range fams {
		l.checkAccept(t, f, "an alias on the wrong kind of file", false)
	}
}

// A row that stops the mangle chain can't take a connection off its return path.
func TestReturnPathSurvivesARowThatStops(t *testing.T) {
	l := newReturnLab(t)
	x := l.b.Begin()
	x.Add("/firewall/mangle", obj{"chain": "prerouting", "action": "mark-packet", "new-packet-mark": "stop1", "passthrough": false, "name": "stop-pre"})
	x.Add("/firewall/mangle", obj{"chain": "output", "action": "mark-packet", "new-packet-mark": "stop2", "passthrough": false, "name": "stop-out"})
	x.commitAcked()
	for _, f := range fams {
		w1, w2 := l.wanAddr(f, 1), l.wanAddr(f, 2)
		c1 := pcapCount(t, l.isp, "n1", "src host "+w2)
		c2 := pcapCount(t, l.isp, "n2", "src host "+w2)
		if got := l.fromFar(t, f, "tcp", joinPort(w1, 8443)); got != "srv" {
			t.Errorf("%s: control, a port forward on WAN1: %q", f.name, got)
		}
		if got := l.fromFar(t, f, "tcp", joinPort(w2, 8443)); got != "srv" {
			t.Errorf("%s: a port forward on WAN2, past a row that stops: %q", f.name, got)
		}
		serve(t, l.b.NS, "tcp", joinPort(w2, 2222), "box")
		if got := l.fromFar(t, f, "tcp", joinPort(w2, 2222)); got != "box" {
			t.Errorf("%s: the box's own reply on WAN2, past a row that stops: %q", f.name, got)
		}
		if n := c1(); n != 0 {
			t.Errorf("%s: %d packets from WAN2's address on WAN1", f.name, n)
		}
		if n := c2(); n == 0 {
			t.Errorf("%s: no packets from WAN2's address on WAN2", f.name)
		}
	}
}

// An IPv6 target that's a range keeps its port, on real traffic.
func TestIPv6RangeTargetTakesItsPort(t *testing.T) {
	l := newAliasLab(t)
	x := l.b.Begin()
	x.Add("/firewall/nat", obj{"family": "ipv6", "action": "dest-nat", "in-interface": "wan0", "dst-address": []string{l.wan.gw6}, "protocol": []string{"tcp"}, "dst-port": []string{"8080"},
		"to-addresses": l.lan.addr6 + "-" + l.lan.addr6, "to-ports": "443", "companion-accept": true, "name": "range"})
	x.commitAcked()
	wantAnswer(t, l.wan.ns, "tcp", joinPort(l.wan.gw6, 8080), "lan0", "an IPv6 range target with a port")
}

// The trace's protocol is a word from a list, not text for nft, and a stray filter on kill is refused.
func TestTraceAndKillTakeOnlyWhatTheyMean(t *testing.T) {
	l := newAliasLab(t)
	for _, proto := range []string{"tcp drop;", "tcp; }", "nope"} {
		code, data := l.b.do("POST", "/rest/tool/firewall-trace/action/run", "", obj{"proto": proto, "duration": "1s"})
		if code < 300 {
			t.Errorf("a trace with proto %q ran: %s", proto, data)
		}
	}
	// The table it would have made isn't there, and nothing got dropped by it.
	if o, err := l.b.NS.Try("nft", "list", "table", "inet", "flintwall_trace"); err == nil {
		t.Errorf("the trace's table is left: %s", o)
	}
	for _, f := range fams {
		wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 80), "wan0", "traffic after the refused traces, "+f.name)
	}
	stream := serveStream(t, l.wan.ns, joinPort(l.wan.addr4, 80+6000))
	defer stream()
	for _, q := range []obj{{"limit": 1, "confirm": true}, {"sort": "age", "confirm": true}, {"src": "192.0.2.1", "confirm": true}} {
		if code, data := l.b.do("POST", "/rest/firewall/connection/action/kill", "", q); code < 300 {
			t.Errorf("kill with %v went ahead: %s", q, data)
		}
	}
}

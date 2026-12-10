//go:build linux

package nettest

import (
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// toolLab is a box, a router behind it and a host behind that, so a path has a hop in it:
//
//	box (t0) --- (r0) router (r1) --- (h0) host
//
// The router's far link has a 1280 MTU, for the path-MTU tests, and nothing but the box has a route to
// the host's subnet, so a table or a missing route changes what a probe finds.
type toolLab struct {
	b            *Box
	router, host *NS
	mac          string // the router's r0
}

type toolFam struct {
	family
	box, boxAlt, router, hostNet, host, dead string
}

var toolFams = []toolFam{
	{family: ipv4, box: "192.0.2.1", boxAlt: "192.0.2.101", router: "192.0.2.2", hostNet: "198.51.100.0/24", host: "198.51.100.9", dead: "198.51.100.77"},
	{family: ipv6, box: "2001:db8:50::1", boxAlt: "2001:db8:50::101", router: "2001:db8:50::2", hostNet: "2001:db8:51::/64", host: "2001:db8:51::9", dead: "2001:db8:51::77"},
}

func newToolLab(t *testing.T) *toolLab { return newToolLabArgs(t) }

// newToolLabArgs is newToolLab with more flags for the box's daemon.
func newToolLabArgs(t *testing.T, args ...string) *toolLab { return newToolLabPre(t, nil, args...) }

// newToolLabPre is newToolLabArgs with a change to the box before it starts, such as its Pre.
func newToolLabPre(t *testing.T, pre func(*Box), args ...string) *toolLab {
	b := newBox(t, "fw")
	if pre != nil {
		pre(b)
	}
	// iperf3 runs as an account of its own that isn't root, so the box needs one; a later flag wins.
	b.Args = append(b.Args, "--capture-user", fmt.Sprintf("%d:%d", capUID, capUID), "--bandwidth-user", fmt.Sprintf("%d:%d", bwUID, bwUID))
	b.Args = append(b.Args, args...)
	router, host := newNS(t, "rt"), newNS(t, "host")
	veth(t, b.NS, "t0", router, "r0")
	veth(t, router, "r1", host, "h0")
	router.Run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1", "net.ipv4.icmp_ratelimit=0", "net.ipv6.icmp.ratelimit=0")
	host.Run("sysctl", "-qw", "net.ipv4.icmp_ratelimit=0", "net.ipv6.icmp.ratelimit=0")
	router.IP("addr", "add", "192.0.2.2/24", "dev", "r0")
	router.IP("-6", "addr", "add", "2001:db8:50::2/64", "dev", "r0", "nodad")
	router.IP("addr", "add", "198.51.100.2/24", "dev", "r1")
	router.IP("-6", "addr", "add", "2001:db8:51::2/64", "dev", "r1", "nodad")
	host.IP("addr", "add", "198.51.100.9/24", "dev", "h0")
	host.IP("-6", "addr", "add", "2001:db8:51::9/64", "dev", "h0", "nodad")
	host.IP("route", "add", "default", "via", "198.51.100.2")
	host.IP("-6", "route", "add", "default", "via", "2001:db8:51::2")
	router.IP("link", "set", "r1", "mtu", "1280")
	host.IP("link", "set", "h0", "mtu", "1280")
	b.Start()
	x := b.Begin()
	for _, f := range toolFams {
		// Each family's addresses are in their own menu since the IP split.
		x.Add(f.pick("/ip/address", "/ipv6/address"), f.addr(f.box))
		x.Add(f.pick("/ip/address", "/ipv6/address"), f.addr(f.boxAlt))
	}
	x.Commit()
	l := &toolLab{b: b, router: router, host: host}
	l.mac = strings.TrimSpace(router.LinkJSON("r0")["address"].(string))
	l.mainRoutes(true)
	return l
}

// mainRoutes puts the host's subnets in the main table, or takes them out.
func (l *toolLab) mainRoutes(on bool) {
	for _, f := range toolFams {
		if on {
			l.b.NS.IP(f.flag, "route", "replace", f.hostNet, "via", f.router)
		} else {
			l.b.NS.Try("ip", f.flag, "route", "del", f.hostNet)
		}
	}
}

// addr is an address row on the box's side of the link. DAD is off for IPv6 so a test doesn't wait.
func (f toolFam) addr(a string) obj {
	o := obj{"address": a + f.pick("/24", "/64"), "interface": "t0"}
	if f.v == 6 {
		o["no-dad"] = true
	}
	return o
}

func (l *toolLab) run(tool string, args obj) obj {
	l.b.t.Helper()
	return l.b.Action("/rest/tool/"+tool+"/action/run", args)
}

func (l *toolLab) fails(tool string, args obj) string {
	l.b.t.Helper()
	code, data := l.b.do("POST", "/rest/tool/"+tool+"/action/run", "", args)
	if code == 200 {
		l.b.t.Fatalf("%s %v: expected a refusal, got %s", tool, args, data)
	}
	return string(data)
}

func toolLines(o obj) []obj {
	var out []obj
	if ls, ok := o["lines"].([]any); ok {
		for _, l := range ls {
			if m, ok := l.(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

func toolStatuses(ls []obj) string {
	var s []string
	for _, l := range ls {
		s = append(s, fmt.Sprint(l["status"]))
	}
	return strings.Join(s, ",")
}

// T-TOOL-1, ping: echo through a router on both families, with its settings read off the wire and in
// the result, and a path that fails beside the one that works.
func TestToolPing(t *testing.T) {
	l := newToolLab(t)
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			base := obj{"address": f.host, "count": 3, "interval": "200ms", "timeout": "2s"}
			with := func(more obj) obj {
				o := obj{}
				for k, v := range base {
					o[k] = v
				}
				for k, v := range more {
					o[k] = v
				}
				return o
			}
			// The plain run: three replies, from the host, through one router (so the TTL is 63).
			out := l.run("ping", base)
			ls := toolLines(out)
			if len(ls) != 3 || toolStatuses(ls) != "ok,ok,ok" || ls[0]["host"] != f.host || num(ls[0]["ttl"]) != 63 || num(out["received"]) != 3 || num(out["sent"]) != 3 ||
				!strings.Contains(fmt.Sprint(out["command"]), "-c 3") || out["packet-loss"] != "0" {
				t.Fatalf("%v", out)
			}
			if num(ls[0]["size"]) != 64 {
				t.Errorf("a default echo reply carries 64 bytes: %v", ls[0])
			}
			// The control for every failure below: a host that isn't there gets no reply.
			dead := l.run("ping", obj{"address": f.dead, "count": 2, "interval": "200ms", "timeout": "1s"})
			if num(dead["received"]) != 0 || strings.Contains(toolStatuses(toolLines(dead)), "ok") {
				t.Errorf("a host that isn't there answered: %v", dead)
			}
			// size, interval and the summary are what the run says they are.
			start := time.Now()
			out = l.run("ping", with(obj{"size": 200, "count": 3, "interval": "1s"}))
			if ls = toolLines(out); num(ls[0]["size"]) != 208 || time.Since(start) < 2*time.Second {
				t.Errorf("size 200 should come back as 208 bytes, and 3 probes a second apart take 2 seconds: %v after %s", ls, time.Since(start))
			}
			// deadline ends a long run.
			start = time.Now()
			out = l.run("ping", obj{"address": f.host, "count": 100, "interval": "500ms", "deadline": "2s"})
			if el := time.Since(start); el > 5*time.Second || num(out["sent"]) < 3 || num(out["sent"]) > 6 {
				t.Errorf("deadline 2s took %s and sent %v", el, out["sent"])
			}
			// Path MTU: a DF probe too big for the router's far link gets the router's refusal with its MTU,
			// and a smaller one, with the same flag, gets through.
			out = l.run("ping", with(obj{"size": 1400, "do-not-fragment": true, "count": 2}))
			ls = toolLines(out)
			want := f.pick("fragmentation-needed", "packet-too-big")
			if len(ls) == 0 || ls[0]["error-type"] != want || ls[0]["error-from"] != f.router || num(ls[0]["mtu"]) != 1280 || num(out["received"]) != 0 {
				t.Errorf("a refusal naming the MTU was expected: %v", out)
			}
			if out = l.run("ping", with(obj{"size": 1000, "do-not-fragment": true, "count": 1})); num(out["received"]) != 1 {
				t.Errorf("a small DF probe: %v", out)
			}
			// ttl 1 gets the router's time exceeded, and the router is named.
			out = l.run("ping", with(obj{"ttl": 1, "count": 1}))
			if ls = toolLines(out); len(ls) == 0 || ls[0]["error-type"] != "ttl-exceeded" || ls[0]["error-from"] != f.router {
				t.Errorf("ttl 1: %v", out)
			}
			// src-address and dscp and ttl on the wire, at the router's near side.
			filter := f.pick("icmp[0] == 8", "icmp6 and ip6[40] == 128")
			// The control comes first: the kernel picks a source, with the class 0 and the TTL 64, and the
			// run then asks for the other address.
			stop := capture(t, l.router, "r0", filter)
			l.run("ping", with(obj{"count": 1}))
			wire := strings.Join(stop(), "\n")
			chosen, other := f.box, f.boxAlt
			if strings.Contains(wire, f.boxAlt+" >") {
				chosen, other = f.boxAlt, f.box
			}
			if !strings.Contains(wire, chosen+" >") || strings.Contains(wire, "0x28") || !strings.Contains(wire, f.pick("ttl 64,", "hlim 64,")) {
				t.Errorf("the defaults should be on the wire:\n%s", wire)
			}
			stop = capture(t, l.router, "r0", filter)
			l.run("ping", with(obj{"src-address": other, "dscp": 10, "ttl": 7, "count": 1}))
			wire = strings.Join(stop(), "\n")
			if !strings.Contains(wire, other+" >") || strings.Contains(wire, chosen+" >") || !strings.Contains(wire, f.pick("tos 0x28", "class 0x28")) || !strings.Contains(wire, f.pick("ttl 7,", "hlim 7,")) {
				t.Errorf("source, class and hop limit should be on the wire:\n%s", wire)
			}
			// interface, an <interface> source, pattern and use-dns are accepted and answered.
			for _, more := range []obj{{"interface": "t0"}, {"src-address": "t0"}, {"pattern": "ab"}, {"use-dns": true}} {
				if out = l.run("ping", with(more)); num(out["received"]) != 3 {
					t.Errorf("%v: %v", more, out)
				}
			}
			// The refusals.
			for want, more := range map[string]obj{"src-address and interface": {"src-address": f.box, "interface": "t0"}, "interface and table": {"interface": "t0", "table": "main"},
				"is not an IPv": {"ipv6": f.v == 4}, "no such": {"src-address": "no-such-if"}} {
				if msg := l.fails("ping", with(more)); !strings.Contains(msg, want) && !strings.Contains(msg, "not an address") {
					t.Errorf("%v should be refused with %q: %s", more, want, msg)
				}
			}
		})
	}
}

// ping with arp-ping and nd-ping: who has the address, with the answer's MAC read from the router itself.
func TestToolNeighbourPing(t *testing.T) {
	l := newToolLab(t)
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			key := f.pick("arp-ping", "nd-ping")
			// arping's -i is whole seconds, and ndisc6's -w milliseconds.
			interval := f.pick("1s", "300ms")
			out := l.run("ping", obj{"address": f.router, "interface": "t0", key: true, "count": 2, "interval": interval})
			ls := toolLines(out)
			if len(ls) == 0 || strings.ToLower(fmt.Sprint(ls[0]["mac"])) != l.mac || num(out["received"]) < 1 || num(out["sent"]) != 2 && f.v == 4 {
				t.Fatalf("the router's MAC is %s: %v", l.mac, out)
			}
			// The control: an address nobody has gets nothing.
			dead := f.pick("192.0.2.99", "2001:db8:50::99")
			out = l.run("ping", obj{"address": dead, "interface": "t0", key: true, "count": 1, "interval": interval, "timeout": "1s"})
			if num(out["received"]) != 0 || len(toolLines(out)) != 0 {
				t.Errorf("an address nobody has answered: %v", out)
			}
			// Arguments that don't apply, and the other family's address.
			if msg := l.fails("ping", obj{"address": f.router, "interface": "t0", key: true, "ttl": 5}); !strings.Contains(msg, "doesn't apply") {
				t.Error(msg)
			}
			if msg := l.fails("ping", obj{"address": f.router, key: true}); !strings.Contains(msg, "interface") {
				t.Error(msg)
			}
			// A part of a second, which arping refuses, is refused before it runs; 1s above is the control.
			if f.v == 4 {
				if msg := l.fails("ping", obj{"address": f.router, "interface": "t0", key: true, "interval": "300ms"}); !strings.Contains(msg, "whole seconds") {
					t.Error(msg)
				}
			}
			other := f.pick("nd-ping", "arp-ping")
			if msg := l.fails("ping", obj{"address": f.router, "interface": "t0", other: true}); !strings.Contains(msg, f.pick("IPv6", "IPv4")) {
				t.Error(msg)
			}
		})
	}
}

// A run is stopped from outside, and returns what it had.
func TestToolStop(t *testing.T) {
	l := newToolLab(t)
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			var wg sync.WaitGroup
			var out obj
			start := time.Now()
			wg.Add(1)
			go func() {
				defer wg.Done()
				out = l.run("ping", obj{"address": f.host, "count": 200, "interval": "500ms"})
			}()
			time.Sleep(1500 * time.Millisecond)
			if st := l.b.Status("/tool/ping", ""); runningOf(t, st) != 1 {
				t.Errorf("one run should be going: %v", st)
			}
			if got := l.b.Action("/rest/tool/ping/action/stop", obj{}); num(got["stopped"]) != 1 {
				t.Errorf("%v", got)
			}
			wg.Wait()
			if el := time.Since(start); el > 8*time.Second || out["stopped"] != true || num(out["received"]) < 2 {
				t.Errorf("the run should end soon after stop, with what it had, took %s: %v", el, out)
			}
			if st := l.b.Status("/tool/ping", ""); runningOf(t, st) != 0 || num(st["received"]) != num(out["received"]) {
				t.Errorf("the tool's status is the last run's: %v", st)
			}
		})
	}
}

// ping and traceroute by a routing table: the main table has no route to the host, the table does,
// and the temporary rule is gone when the run ends.
func TestToolTable(t *testing.T) {
	l := newToolLab(t)
	x := l.b.Begin()
	tbl := x.Add("/routing/table", obj{"name": "alt"})
	for _, f := range toolFams {
		x.Add(f.route(), obj{"dst-address": f.hostNet, "gateway": []string{f.router}, "routing-table": tbl})
	}
	x.Commit()
	l.mainRoutes(false)
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			ping := obj{"address": f.host, "count": 2, "interval": "200ms", "timeout": "1s"}
			// The control: with no table, there's no way there.
			code, data := l.b.do("POST", "/rest/tool/ping/action/run", "", ping)
			if code == 200 && !strings.Contains(string(data), `"received":0`) {
				t.Fatalf("the host was reached with no route to it: %s", data)
			}
			ping["table"] = "alt"
			out := l.run("ping", ping)
			if num(out["received"]) != 2 || !strings.Contains(fmt.Sprint(out["command"]), "-m ") {
				t.Fatalf("by the table: %v", out)
			}
			tr := l.run("traceroute", obj{"address": f.host, "table": "alt", "queries": 1, "timeout": "1s"})
			if lines := toolLines(tr); len(lines) != 2 || lines[0]["address"] != f.router || lines[1]["status"] != "reached" {
				t.Errorf("traceroute by the table: %v", tr)
			}
			if rules := l.b.NS.IP(f.flag, "rule", "show"); strings.Contains(rules, "fwmark") {
				t.Errorf("the temporary rule is still there:\n%s", rules)
			}
			if msg := l.fails("ping", obj{"address": f.host, "table": "no-such-table"}); !strings.Contains(msg, "no routing table") {
				t.Error(msg)
			}
		})
	}
}

// The first hop of a trace made after the box's connection tracking has forgotten the path: its three probes
// leave at once, and when they shared one echo identifier they were one new connection arriving three times, a
// race the kernel settles by dropping the losers (the send fails with "operation not permitted"). Each round
// forgets every tracked connection first, so each trace is such a first one. The test counts probes that could not
// be sent (an error on the line), and none may be. Controls: connection tracking is read to have seen at least a
// new connection for each probe sent (so the race had its chance), and most probes are read answered by the
// router (a loss from the lab's own timing is not an error and is not counted against the fix).
func TestToolTracerouteFirstHopAfterIdle(t *testing.T) {
	l := newToolLab(t)
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			// Connection tracking runs in the box's namespace only when a rule uses it: a table with a rule that
			// counts new connections turns it on.
			l.b.NS.Try("nft", "delete", "table", "inet", "ctprobe")
			l.b.NS.Run("nft", "add table inet ctprobe")
			l.b.NS.Run("nft", "add chain inet ctprobe out { type filter hook output priority -150 ; }")
			l.b.NS.Run("nft", "add rule inet ctprobe out ct state new counter")
			const rounds = 60
			unsent, answered := 0, 0
			for round := 0; round < rounds; round++ {
				l.b.NS.Try("conntrack", "-F")
				out := l.run("traceroute", obj{"address": f.host, "queries": 3, "max-hops": 1, "timeout": "1s"})
				for _, x := range toolLines(out) {
					if x["error"] != nil {
						unsent++
						if unsent == 1 {
							t.Logf("round %d: %v", round, out)
						}
					}
					if x["status"] == "ok" && x["address"] == f.router {
						answered++
					}
				}
			}
			if unsent > 0 {
				t.Errorf("%d of %d probes of first hops could not be sent", unsent, rounds*3)
			}
			if answered < rounds*3*8/10 {
				t.Errorf("control: only %d of %d probes were answered by the router", answered, rounds*3)
			}
			var seen int
			ct := l.b.NS.Run("nft", "list", "chain", "inet", "ctprobe", "out")
			if _, err := fmt.Sscanf(ct[strings.Index(ct, "packets"):], "packets %d", &seen); err != nil || seen < rounds*3 {
				t.Errorf("control: connection tracking saw %d new packets, want at least %d: %s", seen, rounds*3, ct)
			}
		})
	}
}

// Traceroute over each protocol on each family: the router, then the host, with the control of a
// target that isn't there.
func TestToolTraceroute(t *testing.T) {
	l := newToolLab(t)
	for _, f := range toolFams {
		for _, proto := range []string{"icmp", "udp", "tcp"} {
			t.Run(f.name+"/"+proto, func(t *testing.T) {
				l.b.t, l.b.NS.t = t, t
				out := l.run("traceroute", obj{"address": f.host, "protocol": proto, "queries": 2, "timeout": "2s"})
				ls := toolLines(out)
				if len(ls) != 4 || ls[0]["hop"] != float64(1) || ls[0]["address"] != f.router || ls[0]["status"] != "ok" || ls[2]["hop"] != float64(2) || ls[2]["address"] != f.host ||
					ls[3]["status"] != "reached" || out["reached"] != true {
					t.Fatalf("%v", out)
				}
				if num(ls[0]["time"]) < 0 || ls[0]["time"] == nil {
					t.Errorf("a time was expected: %v", ls[0])
				}
			})
		}
		t.Run(f.name+"/settings", func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			// first-hop starts further along, and max-hops ends it early without reaching the host.
			out := l.run("traceroute", obj{"address": f.host, "first-hop": 2, "queries": 1, "timeout": "2s"})
			if ls := toolLines(out); len(ls) != 1 || ls[0]["hop"] != float64(2) || ls[0]["status"] != "reached" {
				t.Errorf("first-hop: %v", out)
			}
			out = l.run("traceroute", obj{"address": f.host, "max-hops": 1, "queries": 1, "timeout": "2s"})
			if ls := toolLines(out); len(ls) != 1 || ls[0]["address"] != f.router || out["reached"] == true {
				t.Errorf("max-hops: %v", out)
			}
			// A source address, and the class, are on the wire; the destination port too.
			stop := capture(t, l.router, "r0", f.pick("udp", "ip6 and udp"))
			l.run("traceroute", obj{"address": f.host, "protocol": "udp", "queries": 1, "port": 40000, "source-port": 41000, "dscp": 10, "src-address": f.pick(f.boxAlt, f.box), "timeout": "2s"})
			wire := strings.Join(stop(), "\n")
			if !strings.Contains(wire, f.pick(f.boxAlt, f.box)+".41000 > "+f.host+".40000") || !strings.Contains(wire, f.pick("tos 0x28", "class 0x28")) {
				t.Errorf("the ports, source and class should be on the wire:\n%s", wire)
			}
			// The size of a probe is on the wire, and so is the interface it leaves by. The control is the default.
			stop = capture(t, l.router, "r0", f.pick("icmp[0] == 8", "icmp6 and ip6[40] == 128"))
			l.run("traceroute", obj{"address": f.host, "queries": 1, "size": 200, "max-hops": 1, "interface": "t0", "timeout": "2s"})
			wire = strings.Join(stop(), "\n")
			if !strings.Contains(wire, f.pick("length 200)", "payload length 160)")) {
				t.Errorf("a 200 byte probe was expected:\n%s", wire)
			}
			// use-dns names the hop when it has a name: here it has none, so the line has no name, and nothing else changes.
			out = l.run("traceroute", obj{"address": f.host, "queries": 1, "use-dns": true, "timeout": "2s", "max-hops": 1})
			if ls := toolLines(out); len(ls) != 1 || ls[0]["address"] != f.router {
				t.Errorf("use-dns: %v", out)
			}
			// simultaneous and send-wait: one at a time with a wait takes at least the waits.
			start := time.Now()
			l.run("traceroute", obj{"address": f.host, "queries": 3, "simultaneous": 1, "send-wait": "400ms", "max-hops": 1, "timeout": "2s"})
			if time.Since(start) < 800*time.Millisecond {
				t.Errorf("three probes with a wait of 400ms between took %s", time.Since(start))
			}
			// A host that isn't there: the router refuses, and the path ends at it.
			out = l.run("traceroute", obj{"address": f.dead, "queries": 1, "timeout": "7s"})
			ls := toolLines(out)
			if len(ls) < 2 || ls[len(ls)-1]["status"] != "!H" || ls[len(ls)-1]["address"] != f.router && ls[len(ls)-1]["address"] != f.box || out["reached"] == true {
				t.Errorf("a host that isn't there: %v", out)
			}
			for want, more := range map[string]obj{"port with protocol icmp": {"port": 80}, "for repeat": {"count": 3}, "interface and table": {"interface": "t0", "table": "main"}} {
				more["address"] = f.host
				if msg := l.fails("traceroute", more); !strings.Contains(msg, want) {
					t.Errorf("%v: %s", more, msg)
				}
			}
		})
	}
}

// The continuous mode: loss and latency per hop. A hop whose answers are dropped shows 100% loss, the
// one before it 0, with the same run.
func TestToolTracerouteRepeat(t *testing.T) {
	l := newToolLab(t)
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			args := obj{"address": f.host, "repeat": true, "count": 5, "interval": "200ms", "timeout": "500ms", "max-hops": 2}
			out := l.run("traceroute", args)
			ls := toolLines(out)
			if len(ls) != 2 || num(ls[0]["sent"]) != 5 || ls[0]["loss"] != "0.0" || ls[1]["loss"] != "0.0" || ls[1]["status"] != "reached" || ls[0]["address"] != f.router ||
				ls[1]["avg"] == nil || ls[1]["best"] == nil || ls[1]["worst"] == nil || ls[1]["std-dev"] == nil {
				t.Fatalf("%v", out)
			}
			// The host stops answering: its row says so and the router's doesn't.
			l.host.Run("tc", "qdisc", "replace", "dev", "h0", "root", "netem", "loss", "100%")
			defer l.host.Try("tc", "qdisc", "del", "dev", "h0", "root")
			out = l.run("traceroute", args)
			ls = toolLines(out)
			if len(ls) != 2 || ls[0]["loss"] != "0.0" || ls[1]["loss"] != "100.0" || num(ls[1]["sent"]) != 5 || ls[1]["status"] != "timeout" {
				t.Errorf("%v", out)
			}
		})
	}
}

// The bandwidth test against an iperf3 server in the host's namespace, on both families.
func TestToolBandwidth(t *testing.T) {
	l := newToolLab(t)
	server := func(t *testing.T) {
		cmd := exec.Command("ip", "netns", "exec", l.host.Name, "iperf3", "-s", "-1", "-p", "5301")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
		time.Sleep(500 * time.Millisecond)
	}
	for _, f := range toolFams {
		t.Run(f.name, func(t *testing.T) {
			l.b.t, l.b.NS.t = t, t
			base := obj{"address": f.host, "port": 5301, "duration": "2s"}
			with := func(more obj) obj {
				o := obj{}
				for k, v := range base {
					o[k] = v
				}
				for k, v := range more {
					o[k] = v
				}
				return o
			}
			// The control: no server, no result.
			if msg := l.fails("bandwidth-test", with(obj{"duration": "1s"})); !strings.Contains(msg, "iperf3") {
				t.Errorf("no server should be an error: %s", msg)
			}
			server(t)
			out := l.run("bandwidth-test", with(nil))
			if num(out["tx-total-average"]) < 1_000_000 || num(out["rx-current"]) != 0 || num(out["tx-current"]) < 1_000_000 || out["status"] != "done" || len(out["intervals"].([]any)) < 2 ||
				!strings.Contains(fmt.Sprint(out["command"]), "-t 2") {
				t.Errorf("tcp transmit: %v", out)
			}
			server(t)
			out = l.run("bandwidth-test", with(obj{"direction": "receive", "connection-count": 2}))
			if num(out["rx-total-average"]) < 1_000_000 || num(out["tx-total-average"]) != 0 || !strings.Contains(fmt.Sprint(out["command"]), "-P 2") {
				t.Errorf("tcp receive: %v", out)
			}
			// UDP at 1 Mbit a second is 1 Mbit a second, not more: the setting is what limits it.
			server(t)
			out = l.run("bandwidth-test", with(obj{"protocol": "udp", "local-tx-speed": 1000000, "size": 800}))
			if got := num(out["tx-total-average"]); got < 800_000 || got > 1_200_000 || out["lost-packets"] == nil {
				t.Errorf("udp at 1 Mbit: %v", out)
			}
			server(t)
			out = l.run("bandwidth-test", with(obj{"protocol": "udp", "local-tx-speed": 3000000, "size": 800, "src-address": f.boxAlt}))
			if got := num(out["tx-total-average"]); got < 2_400_000 || got > 3_600_000 {
				t.Errorf("udp at 3 Mbit: %v", out)
			}
			for want, more := range map[string]obj{"mss": {"protocol": "udp", "mss": 1200}, "one": {"src-address": f.boxAlt, "interface": "t0"}} {
				if msg := l.fails("bandwidth-test", with(more)); !strings.Contains(msg, want) {
					t.Errorf("%v: %s", more, msg)
				}
			}
		})
	}
}

//go:build linux

package nettest

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// nptLab is a LAN host with a ULA beside its GUA, and a WAN host, with the box between: the LAN zone
// may reach the WAN, and the WAN reaches only what a test's rule allows.
type nptLab struct {
	b        *Box
	lan, wan *fwHost
	ula      []string // the LAN host's ULAs
}

const nptInside = "fd00:db8:1::/64"

func newNPTLab(t *testing.T, ula ...string) *nptLab {
	t.Helper()
	b := newFWBox(t, "fw")
	lan, wan := addHost(t, b, "lan0", 1), addHost(t, b, "wan0", 2)
	for _, a := range ula {
		lan.ns.IP("-6", "addr", "add", a+"/64", "dev", "e0", "nodad")
	}
	serveAll(t, wan, []int{443}, nil)
	serveMany(t, lan.ns, "lan0", ula, []int{443}, nil)
	b.Start()
	x := b.Begin()
	lan.addrRows(x)
	wan.addrRows(x)
	// The box's ULA on the LAN has a host part no WAN address of it has, so a translation of its own
	// WAN address would go nowhere, and be seen.
	x.Add("/ipv6/address", obj{"address": "fd00:db8:1::fe/64", "interface": "lan0", "no-dad": true})
	x.Add("/firewall/zone", obj{"name": "LAN", "interfaces": []string{"lan0"}})
	x.Add("/firewall/zone", obj{"name": "WAN", "interfaces": []string{"wan0"}})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "WAN"})
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "self", "protocol": []string{"icmp"}, "icmp-type": []string{"echo-request"}})
	x.apply()
	return &nptLab{b, lan, wan, ula}
}

// T-NAT-* for nptv6, A-108 and A-173, from captures on both sides and the box's conntrack. Out of the
// WAN, each inside host keeps its host part in the outside prefix, and the far end never sees the ULA.
// The LAN's GUA leaves as it is, as the control that only the inside prefix is translated. Into the
// WAN, a connection to a host's outside address reaches its ULA where a rule allows it, and another
// host's outside address, with no rule, gets nothing, beside it as the deny's positive control. IPv4
// is refused for it with E-FW-49 and words saying why, and IPv4 traffic beside it is untouched.
func TestNPTv6BothWays(t *testing.T) {
	l := newNPTLab(t, "fd00:db8:1::2", "fd00:db8:1::3")
	const outside = "2001:db8:71::/64"
	// The outside prefix is routed to the box, as a delegated one is.
	l.wan.ns.IP("-6", "route", "add", outside, "via", l.wan.gw6)
	x := l.b.Begin()
	x.Add("/firewall/nat", obj{"action": "nptv6", "family": "ipv6", "inside-prefix": nptInside, "outside-prefix": outside, "out-interface": "wan0", "name": "npt"})
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "dst-address": []string{"fd00:db8:1::2"}, "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "to-two"})
	x.apply()
	// Outbound.
	stop := capText(t, l.wan.ns, "e0", "tcp port 443")
	for _, src := range l.ula {
		if got := ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr6, 443), src, 0); got != "wan0" {
			t.Errorf("out from %s: answered by %q", src, got)
		}
	}
	if got := ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr6, 443), l.lan.addr6, 0); got != "wan0" {
		t.Errorf("out from the GUA, the control: answered by %q", got)
	}
	text := stop()
	for _, want := range []string{"2001:db8:71::2.", "2001:db8:71::3.", l.lan.addr6 + "."} {
		if !strings.Contains(text, want) {
			t.Errorf("the far end didn't see %s:\n%s", strings.TrimSuffix(want, "."), text)
		}
	}
	if strings.Contains(text, "fd00:") {
		t.Errorf("a ULA reached the far end:\n%s", text)
	}
	if hits := ctEntries(l.b.NS, ipv6, "src=fd00:db8:1::2 "); len(hits) == 0 || !strings.Contains(strings.Join(hits, "\n"), "dst=2001:db8:71::2 ") {
		t.Errorf("conntrack should have fd00:db8:1::2's connection, its reply to 2001:db8:71::2: %v", hits)
	}
	// Inbound.
	stop = capText(t, l.lan.ns, "e0", "tcp port 443")
	if got := ask(t, l.wan.ns, "tcp", joinPort("2001:db8:71::2", 443), "", 0); got != "lan0" {
		t.Errorf("in to 2001:db8:71::2, which a rule allows: answered by %q", got)
	}
	if got := ask(t, l.wan.ns, "tcp", joinPort("2001:db8:71::3", 443), "", 0); got != "" {
		t.Errorf("in to 2001:db8:71::3, which no rule allows: answered by %q", got)
	}
	if text := stop(); !strings.Contains(text, "> fd00:db8:1::2.443") {
		t.Errorf("the LAN host should see its ULA as the destination:\n%s", text)
	}
	// What the compile view and the simulator say.
	sim := l.b.Action("/rest/firewall/simulate/action/evaluate", obj{"src": "fd00:db8:1::2", "dst": l.wan.addr6, "proto": "tcp", "dport": 443, "in-interface": "lan0"})
	if fmt.Sprint(sim["src-nat-rule"]) != "npt" || fmt.Sprint(sim["translated-src"]) != "2001:db8:71::2" {
		t.Errorf("the simulator, out: %v", sim)
	}
	sim = l.b.Action("/rest/firewall/simulate/action/evaluate", obj{"src": l.wan.addr6, "dst": "2001:db8:71::2", "proto": "tcp", "dport": 443, "in-interface": "wan0"})
	if fmt.Sprint(sim["dst-nat-rule"]) != "npt" || fmt.Sprint(sim["translated-dst"]) != "fd00:db8:1::2" || sim["rule"] != "to-two" {
		t.Errorf("the simulator, in: %v", sim)
	}
	// IPv4: refused, and saying so, and IPv4 beside it untouched.
	for _, bad := range []obj{{"family": "ipv4"}, {"inside-prefix": "10.1.0.0/24", "outside-prefix": "198.51.100.0/24"}} {
		y := l.b.Begin()
		f := obj{"action": "nptv6", "family": "ipv6", "inside-prefix": nptInside, "outside-prefix": "2001:db8:72::/64", "out-interface": "wan0"}
		for k, v := range bad {
			f[k] = v
		}
		y.Add("/firewall/nat", f)
		r := y.CommitRaw()
		if r.Status == "applied" || !r.hasProblem("E-FW-49", "error") || !strings.Contains(r.String(), "IPv4") {
			t.Errorf("nptv6 with %v should be refused with E-FW-49, saying why: %s", bad, r)
		}
		y.Discard()
	}
	stop = capText(t, l.wan.ns, "e0", "tcp port 443")
	wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr4, 443), "wan0", "IPv4 beside nptv6")
	if text := stop(); !strings.Contains(text, l.lan.addr4+".") {
		t.Errorf("IPv4 should leave as it is:\n%s", text)
	}
}

// proxy-ndp, A-173. The outside prefix is the WAN's own link, so the far end asks neighbour discovery
// for a translated address. With proxy-ndp off, as the control, nothing answers and the connection
// fails, with W-FW-55 at commit. On, the box answers for the address a connection uses, read from the
// far end's neighbour table, which has the box's MAC, and from the box's own proxy entries, and the
// connection works. The box's own address in that prefix stays its own. With the row gone, so is
// the entry.
func TestNPTv6ProxyNDP(t *testing.T) {
	l := newNPTLab(t, "fd00:db8:1::100")
	onLink := "2001:db8:1002::/64" // wan0's own subnet
	x := l.b.Begin()
	x.Add("/ipv6/settings/interface", obj{"interface": "wan0", "proxy-ndp": true})
	id := x.Add("/firewall/nat", obj{"action": "nptv6", "family": "ipv6", "inside-prefix": nptInside, "outside-prefix": onLink, "out-interface": "wan0", "name": "npt"})
	if r := x.commitAcked(); r.Status != "applied" || !r.hasProblem("W-FW-55", "warning") {
		t.Fatalf("an outside prefix on the link with proxy-ndp off should apply with W-FW-55: %s", r)
	}
	src := "fd00:db8:1::100"
	mapped := "2001:db8:1002::100"
	if got := ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr6, 443), src, 0); got != "" {
		t.Errorf("with proxy-ndp off, nothing should answer for %s, and the connection got %q", mapped, got)
	}
	y := l.b.Begin()
	y.Set("/firewall/nat", id, obj{"proxy-ndp": true})
	if r := y.commitAcked(); r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	start := time.Now()
	eventually(t, 15*time.Second, "a connection out works with proxy-ndp", func() bool {
		return ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr6, 443), src, 0) == "wan0"
	})
	t.Logf("the first connection worked after %s", time.Since(start).Round(10*time.Millisecond))
	mac := fmt.Sprint(l.b.NS.LinkJSON("wan0")["address"])
	if neigh := l.wan.ns.IP("-6", "neigh", "show", mapped); !strings.Contains(neigh, mac) {
		t.Errorf("the far end's neighbour entry for %s should have the box's MAC %s: %q", mapped, mac, neigh)
	}
	if p := l.b.NS.IP("-6", "neigh", "show", "proxy"); !strings.Contains(p, mapped+" dev wan0") {
		t.Errorf("the box has no proxy entry for %s on wan0: %q", mapped, p)
	}
	// The box's own address in the prefix is still its own.
	if !l.wan.ns.Ping(l.wan.gw6) {
		t.Errorf("the box's own address %s, in the outside prefix, stopped answering", l.wan.gw6)
	}
	z := l.b.Begin()
	z.Del("/firewall/nat", id)
	if r := z.commitAcked(); r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	eventually(t, 10*time.Second, "the proxy entry goes with its row", func() bool {
		return !strings.Contains(l.b.NS.IP("-6", "neigh", "show", "proxy"), mapped)
	})
}

// T-NAT-5, IPv6 alone (nptv6 has no IPv4): proxy-ndp-addresses and proxy-ndp-hold (A-339), with the
// outside prefixes on the WAN's own link, in four /120 rows. Read from the far end's neighbour table
// and the box's proxy entries (ip -6 neigh), and from a connection, never from the product.
//
//   - Addresses: a host named by its inside address (::401) and one named by its outside address
//     (::403) are reached from the far end with no connection out first. ::402, in the same row and
//     not named, is the control: nothing answers for it, and the connection fails.
//   - Hold: a connection out from a host in each of three rows makes its entry. All three are ended
//     together (conntrack's entry deleted, which is the end the reconciler sees) and the entries are
//     read until they go. hold=30s is gone within a minute; forever is still there when the default,
//     5 minutes, the control beside it, has gone.
//
// The connections end with the conntrack tool because a TCP close would leave the entry in TIME_WAIT
// for two minutes first.
func TestNPTv6ProxyNDPHoldAndAddresses(t *testing.T) {
	hosts := []string{"fd00:db8:1::101", "fd00:db8:1::201", "fd00:db8:1::301", "fd00:db8:1::401", "fd00:db8:1::402", "fd00:db8:1::403"}
	l := newNPTLab(t, hosts...)
	const link = "2001:db8:1002::"
	out := func(inside string) string { return link + strings.TrimPrefix(inside, "fd00:db8:1::") }
	x := l.b.Begin()
	x.Add("/ipv6/settings/interface", obj{"interface": "wan0", "proxy-ndp": true})
	row := func(name, block string, extra obj) {
		f := obj{"action": "nptv6", "family": "ipv6", "inside-prefix": "fd00:db8:1::" + block + "/120", "outside-prefix": link + block + "/120", "out-interface": "wan0", "name": name, "proxy-ndp": true}
		for k, v := range extra {
			f[k] = v
		}
		x.Add("/firewall/nat", f)
	}
	row("hold30", "100", obj{"proxy-ndp-hold": "30s"})
	row("holdforever", "200", obj{"proxy-ndp-hold": "unlimited"})
	row("holddefault", "300", nil)
	row("always", "400", obj{"proxy-ndp-addresses": []string{"fd00:db8:1::401", out("fd00:db8:1::403")}})
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "dst-address": hosts, "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "in"})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	proxies := func() string { return l.b.NS.IP("-6", "neigh", "show", "proxy") }
	mac := fmt.Sprint(l.b.NS.LinkJSON("wan0")["address"])

	// Addresses: answered for with no connection out first.
	eventually(t, 20*time.Second, "the named hosts have proxy entries", func() bool {
		p := proxies()
		return strings.Contains(p, out("fd00:db8:1::401")+" dev wan0") && strings.Contains(p, out("fd00:db8:1::403")+" dev wan0")
	})
	if p := proxies(); strings.Contains(p, out("fd00:db8:1::402")) {
		t.Errorf("the box answers for the host that no row names, with no connection: %s", p)
	}
	for _, h := range []string{"fd00:db8:1::401", "fd00:db8:1::403"} {
		if got := ask(t, l.wan.ns, "tcp", joinPort(out(h), 443), "", 0); got != "lan0" {
			t.Errorf("from the far end to %s, named and with no connection out: answered by %q", out(h), got)
		}
		if neigh := l.wan.ns.IP("-6", "neigh", "show", out(h)); !strings.Contains(neigh, mac) {
			t.Errorf("the far end's neighbour entry for %s should hold the box's MAC %s: %q", out(h), mac, neigh)
		}
	}
	if got := ask(t, l.wan.ns, "tcp", joinPort(out("fd00:db8:1::402"), 443), "", 0); got != "" {
		t.Errorf("from the far end to %s, which no row names: answered by %q", out("fd00:db8:1::402"), got)
	}
	if neigh := l.wan.ns.IP("-6", "neigh", "show", out("fd00:db8:1::402")); strings.Contains(neigh, mac) {
		t.Errorf("the box's MAC answered neighbour discovery for the unnamed host: %q", neigh)
	}

	// Hold: one connection out in each of the three rows.
	var ends = []string{"fd00:db8:1::101", "fd00:db8:1::201", "fd00:db8:1::301"}
	for _, src := range ends {
		eventually(t, 15*time.Second, "a connection out from "+src, func() bool {
			return ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr6, 443), src, 0) == "wan0"
		})
		if !strings.Contains(proxies(), out(src)+" dev wan0") {
			t.Errorf("no proxy entry for %s while its connection is up: %s", out(src), proxies())
		}
	}
	has := func(src string) bool { return strings.Contains(proxies(), out(src)+" dev wan0") }
	for _, src := range ends {
		if o, err := l.b.NS.Try("conntrack", "-D", "-f", "ipv6", "-s", src); err != nil {
			t.Fatalf("deleting %s's connection: %v\n%s", src, err, o)
		}
		if hits := ctEntries(l.b.NS, ipv6, "src="+src+" "); len(hits) != 0 {
			t.Fatalf("%s still has connections: %v", src, hits)
		}
	}
	ended := time.Now()
	if !has(ends[0]) || !has(ends[1]) || !has(ends[2]) {
		t.Errorf("an entry went the moment its connection ended, which is no hold at all: %s", proxies())
	}
	// hold=30s: gone within a minute of the end (the hold, plus up to one sweep).
	eventually(t, 75*time.Second, "hold=30s lets its entry go", func() bool { return !has(ends[0]) })
	gone30 := time.Since(ended)
	t.Logf("hold=30s: the entry went %s after the connection ended", gone30.Round(time.Second))
	if gone30 > 62*time.Second || gone30 < 25*time.Second {
		t.Errorf("hold=30s: the entry went after %s, outside the hold and one sweep (30s to 60s)", gone30)
	}
	if !has(ends[1]) || !has(ends[2]) {
		t.Errorf("the forever and default rows' entries went with the 30s one: %s", proxies())
	}
	// The default, 5 minutes, goes; forever stays.
	eventually(t, 6*time.Minute, "the default hold lets its entry go", func() bool { return !has(ends[2]) })
	goneDefault := time.Since(ended)
	t.Logf("the default hold: the entry went %s after the connection ended", goneDefault.Round(time.Second))
	if goneDefault < 290*time.Second || goneDefault > 340*time.Second {
		t.Errorf("the default hold: the entry went after %s, outside 5 minutes plus one sweep", goneDefault)
	}
	if !has(ends[1]) {
		t.Errorf("hold=forever: the entry went with the default's at %s: %s", goneDefault.Round(time.Second), proxies())
	}
	// The named hosts are still answered for, whatever came and went.
	if p := proxies(); !strings.Contains(p, out("fd00:db8:1::401")) || !strings.Contains(p, out("fd00:db8:1::403")) {
		t.Errorf("the named hosts lost their entries: %s", p)
	}
}

// proxy-ndp-max (A-2382), IPv6 alone (nptv6 has no IPv4). Two rows on the WAN's own link, each with 18
// inside hosts that each open a connection out: "capped" with proxy-ndp-max 16 (the least it takes) and
// "roomy", which sets none and so has the default of 8192, as the positive control. Read from the
// kernel's proxy entries (ip -6 neigh show proxy), never from the product: the capped row holds exactly
// 16, the first 16 hosts' (the ones held were there first), the roomy row all 18. The two refused hosts
// have no entry, the far end gets no answer for them, and their own connections out fail for want of a
// way back (the first 16 hosts' work, as the control). Then the cap is raised to 32 on the live
// row, and a new connection from each refused host makes its entry.
func TestNPTv6ProxyNDPMax(t *testing.T) {
	const link = "2001:db8:1002::"
	var capped, roomy []string
	for i := 1; i <= 18; i++ {
		capped = append(capped, fmt.Sprintf("fd00:db8:1::1%02x", i))
		roomy = append(roomy, fmt.Sprintf("fd00:db8:1::2%02x", i))
	}
	l := newNPTLab(t, append(append([]string{}, capped...), roomy...)...)
	out := func(inside string) string { return link + strings.TrimPrefix(inside, "fd00:db8:1::") }
	x := l.b.Begin()
	x.Add("/ipv6/settings/interface", obj{"interface": "wan0", "proxy-ndp": true})
	cappedID := x.Add("/firewall/nat", obj{"action": "nptv6", "family": "ipv6", "inside-prefix": "fd00:db8:1::100/120", "outside-prefix": link + "100/120", "out-interface": "wan0", "name": "capped", "proxy-ndp": true, "proxy-ndp-max": 16})
	x.Add("/firewall/nat", obj{"action": "nptv6", "family": "ipv6", "inside-prefix": "fd00:db8:1::200/120", "outside-prefix": link + "200/120", "out-interface": "wan0", "name": "roomy", "proxy-ndp": true})
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "dst-address": append(append([]string{}, capped...), roomy...), "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "in"})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	proxies := func() string { return l.b.NS.IP("-6", "neigh", "show", "proxy") }
	has := func(inside string) bool { return strings.Contains(proxies(), out(inside)+" dev wan0") }
	count := func(prefix string) int {
		n := 0
		for _, ln := range strings.Split(proxies(), "\n") {
			if strings.HasPrefix(strings.TrimSpace(ln), prefix) {
				n++
			}
		}
		return n
	}
	connect := func(src string) {
		eventually(t, 15*time.Second, "a connection out from "+src, func() bool {
			return ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr6, 443), src, 0) == "wan0"
		})
	}
	for _, src := range append(append([]string{}, capped[:16]...), roomy...) {
		connect(src)
	}
	// The refused hosts' connections do not work: the far end's reply needs the box to answer for the
	// outside address, and it doesn't.
	for _, src := range capped[16:] {
		if got := ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr6, 443), src, 0); got != "" {
			t.Errorf("from %s, past the cap: answered by %q, but no proxy entry should let the reply back", src, got)
		}
	}
	eventually(t, 20*time.Second, "the control row holds all 18 entries", func() bool { return count(link+"2") == 18 })
	if got := count(link + "1"); got != 16 {
		t.Errorf("the row capped at 16 holds %d proxy entries: %s", got, proxies())
	}
	for i, src := range capped {
		if want := i < 16; has(src) != want {
			t.Errorf("capped host %d (%s): proxy entry present=%v, want %v: %s", i+1, src, has(src), want, proxies())
		}
	}
	for _, src := range roomy {
		if !has(src) {
			t.Errorf("the row with the default cap should hold %s: %s", src, proxies())
		}
	}
	// A refused host is not answered for, a held one is (the control).
	if got := ask(t, l.wan.ns, "tcp", joinPort(out(capped[0]), 443), "", 0); got != "lan0" {
		t.Errorf("from the far end to the held %s: answered by %q", out(capped[0]), got)
	}
	if got := ask(t, l.wan.ns, "tcp", joinPort(out(capped[17]), 443), "", 0); got != "" {
		t.Errorf("from the far end to the refused %s: answered by %q", out(capped[17]), got)
	}
	// Raise it on the live row: a new connection from each refused host makes its entry.
	y := l.b.Begin()
	y.Set("/firewall/nat", cappedID, obj{"proxy-ndp-max": 32})
	if r := y.commitAcked(); r.Status != "applied" {
		t.Fatalf("%s", r)
	}
	for _, src := range capped[16:] {
		connect(src)
		eventually(t, 15*time.Second, "the raised cap gives "+src+" its entry", func() bool { return has(src) })
	}
	if got := count(link + "1"); got != 18 {
		t.Errorf("with the cap raised to 32 the row holds %d entries, want 18: %s", got, proxies())
	}
}

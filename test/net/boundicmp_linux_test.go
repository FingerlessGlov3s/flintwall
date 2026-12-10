//go:build linux

package nettest

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/test/addon/boundicmp/bound"
)

// T-BICMP: ping sockets bound to one interface (SO_BINDTODEVICE), as an addon without capabilities
// opens them, against the box's routing: the return path's oif rules and their tables ending in a
// blackhole, a check withdrawing a default, static routes by a LAN next hop, and a lookup-only
// rule's terminal. The probe is the boundicmp test addon (test/addon/boundicmp), run in the box's
// namespace as uid 3000 with only the ping group, 2999, as the sandbox gives an addon allowed to
// ping, so nothing passes by privilege. What it sends carries a four-byte marker, which captures on
// each ISP's side of the box count: a probe bound to one WAN is never to be seen on the other.
//
// The topology is the multi-WAN scenario's (multiwan_linux_test.go): WAN1 and WAN2 to two ISPs and a
// core holding far hosts, and a LAN host.

const (
	biUID, biPingGID = "3000", "2999"
	biLANNet4        = "203.0.113.0/24"
	biLANNet6        = "2001:db8:cb::/64"
	biTarget4        = "203.0.113.10"
	biTarget6        = "2001:db8:cb::10"
	biNH4, biNH6     = "10.1.0.4", "fe80::14" // the LAN next hop, on its own MAC
)

func biTarget(f family) string { return f.pick(biTarget4, biTarget6) }

type biLab struct {
	*mwLab
	bin     string
	far     *NS    // behind the LAN host, holding the LAN-side target
	outRule string // the rule letting the probe's uid out to INTERNET
}

// newBILab is the multi-WAN lab with the probe's binary, its ping group, and rules letting its uid
// out to both zones, as an addon's outbound grant would.
func newBILab(t *testing.T, o mwOpts) *biLab {
	t.Helper()
	l := &biLab{mwLab: newMWLab(t, o)}
	l.bin = filepath.Join(os.Getenv("FLINTWALL_BIN"), "boundicmp")
	if _, err := os.Stat(l.bin); err != nil {
		t.Fatalf("the boundicmp test addon isn't beside the daemon: %v", err)
	}
	l.b.NS.Run("sysctl", "-qw", "net.ipv4.ping_group_range="+biPingGID+" "+biPingGID)
	l.outRule = l.x.Add("/firewall/rule", obj{"from": "self", "to": "INTERNET", "owner-user": biUID, "name": "bicmp-out"})
	l.x.Add("/firewall/rule", obj{"from": "self", "to": "LAN", "owner-user": biUID, "name": "bicmp-lan"})
	return l
}

// probe runs the test addon in the box's namespace as the addon's uid, and reads its results.
func (l *biLab) probe(t *testing.T, args ...string) []bound.Result {
	t.Helper()
	full := append([]string{"netns", "exec", l.b.NS.Name, l.bin, "-uid", biUID, "-gid", biUID, "-groups", biPingGID}, args...)
	out, err := exec.Command("ip", full...).Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			t.Fatalf("boundicmp %v: %v\n%s", args, err, ee.Stderr)
		}
		t.Fatalf("boundicmp %v: %v", args, err)
	}
	var rs []bound.Result
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		var r bound.Result
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("boundicmp's line %q: %v", sc.Text(), err)
		}
		rs = append(rs, r)
	}
	if len(rs) == 0 {
		t.Fatalf("boundicmp %v printed nothing", args)
	}
	for _, r := range rs {
		if r.Outcome == "socket-error" {
			out, _ := l.b.NS.Try("sysctl", "net.ipv4.ping_group_range")
			t.Errorf("boundicmp %v: %+v; %s", args, r, strings.TrimSpace(out))
		}
	}
	return rs
}

// ping sends count echo requests to dst, from a socket bound to dev (unbound if dev is empty).
func (l *biLab) ping(t *testing.T, dev, dst, marker string, count int, extra ...string) []bound.Result {
	t.Helper()
	args := []string{"ping", "-dst", dst, "-count", fmt.Sprint(count), "-payload", marker + "-boundicmp"}
	if dev != "" {
		args = append(args, "-dev", dev)
	}
	return l.probe(t, append(args, extra...)...)
}

func (l *biLab) trace(t *testing.T, dev, dst, marker string) []bound.Result {
	t.Helper()
	args := []string{"trace", "-dst", dst, "-max", "4", "-payload", marker + "-boundicmp"}
	if dev != "" {
		args = append(args, "-dev", dev)
	}
	return l.probe(t, args...)
}

func biReplies(rs []bound.Result) int {
	n := 0
	for _, r := range rs {
		if r.Outcome == "reply" {
			n++
		}
	}
	return n
}

// biSummary is a probe run's outcomes, counted, to log.
func biSummary(rs []bound.Result) string {
	m := map[string]int{}
	for _, r := range rs {
		k := r.Outcome
		if r.Errno != "" {
			k += " " + r.Errno
		}
		if r.Outcome == "icmp-error" {
			k += fmt.Sprintf(" %s type %d code %d from %s", r.Origin, r.ICMPType, r.ICMPCode, r.From)
		}
		m[k]++
	}
	var out []string
	for k, n := range m {
		out = append(out, fmt.Sprintf("%d x %s", n, k))
	}
	slices.Sort(out)
	return strings.Join(out, "; ")
}

// markerFilter matches an echo request whose data starts with the four-byte marker. IPv6's assumes
// no extension header, which nothing here sends.
func markerFilter(f family, marker string) string {
	m := binary.BigEndian.Uint32([]byte(marker[:4]))
	if f.v == 4 {
		return fmt.Sprintf("icmp and icmp[0] == 8 and icmp[8:4] == 0x%08x", m)
	}
	return fmt.Sprintf("icmp6 and ip6[6] == 58 and ip6[40] == 128 and ip6[48:4] == 0x%08x", m)
}

// checkTrace runs a traceroute from a socket bound to dev and wants hop 1 to be one of hop1, by its
// Time Exceeded read from the error queue, and the target's own reply at the end.
func (l *biLab) checkTrace(t *testing.T, f family, what, dev, dst string, hop1 ...string) {
	t.Helper()
	tr := l.trace(t, dev, dst, "BITR")
	last := tr[len(tr)-1]
	if len(tr) < 2 || !bound.TimeExceeded(tr[0]) || !slices.Contains(hop1, tr[0].From) || last.Outcome != "reply" || last.From != dst {
		t.Errorf("%s, %s: traceroute bound to %q: hop 1 wanted from %v, then %s's reply; got:", what, f.name, dev, hop1, dst)
		for _, r := range tr {
			t.Errorf("  %+v", r)
		}
		return
	}
	t.Logf("%s, %s: traceroute bound to %q: hop 1 %s (%s type %d), %d hops to %s", what, f.name, dev, tr[0].From, tr[0].Origin, tr[0].ICMPType, len(tr), dst)
}

// T-BICMP-1. WAN2 goes down, first silent with its carrier up, so its check withdraws its default,
// then with its carrier gone. A probe bound to WAN2 gets no reply, and none of its packets is seen
// on WAN1's wire, while one bound to WAN1 is answered in the same moment. The leak check's control:
// WAN2's marker, sent unbound, is seen on WAN1, so the capture can see a leak. The positive
// control: with WAN2 up, a probe bound to it is answered, by WAN2 alone, and a traceroute bound to
// each WAN finds that WAN's ISP as hop 1. Both families, with the return path on (two defaults), so
// each WAN's oif rule sends a bound socket's lookups to its own table, which ends in a blackhole.
func TestBoundICMPWANDown(t *testing.T) {
	l := newBILab(t, mwOpts{})
	for _, f := range both {
		l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP1v4, mwISP1v6)}, "check-gateway": "icmp"})
		l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP2v4, mwISP2v6)}, "distance": 3, "check-gateway": "icmp"})
	}
	l.x.Commit()
	for _, f := range both {
		eventually(t, 40*time.Second, f.name+": both defaults in main", func() bool {
			return hasRoute(l.b.NS, f, "main", "default", 1000) && hasRoute(l.b.NS, f, "main", "default", 3000)
		})
		rules := l.b.NS.IP(f.flag, "rule")
		for _, w := range []string{"wan1", "wan2"} {
			if !regexp.MustCompile(`oif ` + w + ` lookup \S+`).MatchString(rules) {
				t.Fatalf("%s: no return-path oif rule for %s, which this case is about:\n%s", f.name, w, rules)
			}
		}
	}
	for _, f := range both {
		far := mwFar(f)
		// The leak check's control: WAN2's marker leaves by WAN1 when the socket isn't bound.
		c1 := pcapCount(t, l.isp1, "up1", markerFilter(f, "BIW2"))
		rs := l.ping(t, "", far, "BIW2", 3)
		if n := c1(); n < 3 || biReplies(rs) != 3 {
			t.Fatalf("%s: the control, unbound with WAN2's marker: %d on WAN1's wire, %d replies (%s); the capture can't see a leak", f.name, n, biReplies(rs), biSummary(rs))
		}
		// Bound to WAN2: answered, by WAN2 alone.
		c1 = pcapCount(t, l.isp1, "up1", markerFilter(f, "BIW2"))
		c2 := pcapCount(t, l.isp2, "up2", markerFilter(f, "BIW2")+" and src host "+f.pick(mwWAN2v4, mwWAN2v6))
		rs = l.ping(t, "wan2", far, "BIW2", 3)
		n1, n2 := c1(), c2()
		if biReplies(rs) != 3 || n2 < 3 || n1 != 0 {
			t.Errorf("%s: bound to WAN2, all up: %d replies (%s), %d by WAN2 from its address, %d by WAN1; wanted 3, 3 and 0", f.name, biReplies(rs), biSummary(rs), n2, n1)
		}
		l.checkTrace(t, f, "all up", "wan2", far, f.pick(mwISP2v4, mwISP2v6))
		l.checkTrace(t, f, "all up", "wan1", far, f.pick(mwISP1v4, mwISP1v6))
	}

	// WAN2 silent, its carrier up: only its check finds it, and withdraws its default.
	restore := mwCut(t, l.isp2, "up2")
	for _, f := range both {
		eventually(t, 45*time.Second, f.name+": WAN2's default withdrawn", func() bool { return !hasRoute(l.b.NS, f, "main", "default", 3000) })
	}
	l.wan2Down(t, "WAN2 silent, its default withdrawn")
	restore()
	l.wan2Back(t, "WAN2 back")

	// WAN2's carrier gone.
	l.isp2.IP("link", "set", "up2", "down")
	eventually(t, 10*time.Second, "the box sees WAN2's carrier go", func() bool {
		return strings.Contains(fmt.Sprint(l.b.NS.LinkJSON("wan2")["flags"]), "NO-CARRIER")
	})
	l.wan2Down(t, "WAN2's carrier gone")
	l.isp2.IP("link", "set", "up2", "up")
	l.wan2Back(t, "WAN2's carrier back")
}

// wan2Down: a probe bound to WAN2 gets nothing back and leaves nothing on WAN1, while one bound to
// WAN1 is answered.
func (l *biLab) wan2Down(t *testing.T, what string) {
	t.Helper()
	for _, f := range both {
		far := mwFar(f)
		c1 := pcapCount(t, l.isp1, "up1", markerFilter(f, "BIW2"))
		cw1 := pcapCount(t, l.isp1, "up1", markerFilter(f, "BIW1"))
		c2 := pcapIfUp(t, l.isp2, "up2", markerFilter(f, "BIW2"))
		down := l.ping(t, "wan2", far, "BIW2", 5)
		up := l.ping(t, "wan1", far, "BIW1", 3)
		n1, nw1, n2 := c1(), cw1(), c2()
		if got := biReplies(down); got != 0 {
			t.Errorf("%s, %s: bound to WAN2, %d replies (%s)", what, f.name, got, biSummary(down))
		}
		if n1 != 0 {
			t.Errorf("%s, %s: bound to WAN2, %d echo requests left by WAN1", what, f.name, n1)
			t.Logf("rules and routes:\n%s", l.b.NS.routeDump())
		}
		if biReplies(up) != 3 || nw1 < 3 {
			t.Errorf("%s, %s: the control, bound to WAN1: %d replies (%s), %d on WAN1's wire", what, f.name, biReplies(up), biSummary(up), nw1)
		}
		t.Logf("%s, %s: bound to WAN2: %s; %d left by WAN2, 0 by WAN1; bound to WAN1: %d of 3 answered", what, f.name, biSummary(down), n2, biReplies(up))
	}
}

func (l *biLab) wan2Back(t *testing.T, what string) {
	t.Helper()
	for _, f := range both {
		var rs []bound.Result
		if !poll(60*time.Second, func() bool { rs = l.ping(t, "wan2", mwFar(f), "BIW2", 1); return biReplies(rs) == 1 }) {
			t.Fatalf("%s, %s: bound to WAN2, still no reply after 60 s: %s", what, f.name, biSummary(rs))
		}
	}
}

// biLANSide makes the LAN host a router to a far network, by a next hop with its own MAC (a macvlan),
// so taking the next hop away leaves nothing on the link to answer for it.
func (l *biLab) biLANSide(t *testing.T) {
	t.Helper()
	lan := l.lan.ns
	lan.Run("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0",
		"net.ipv4.conf.all.arp_ignore=1", "net.ipv4.conf.e0.arp_ignore=1")
	lan.IP("link", "add", "nh0", "link", "e0", "type", "macvlan", "mode", "bridge")
	lan.Run("sysctl", "-qw", "net.ipv4.conf.nh0.rp_filter=0")
	lan.IP("addr", "add", biNH4+"/32", "dev", "nh0")
	lan.IP("-6", "addr", "add", biNH6+"/64", "dev", "nh0", "nodad")
	lan.IP("link", "set", "nh0", "up")
	l.far = newNS(t, "bifar")
	veth(t, lan, "e1", l.far, "f0")
	lan.IP("addr", "add", "203.0.113.1/24", "dev", "e1")
	lan.IP("-6", "addr", "add", "2001:db8:cb::1/64", "dev", "e1", "nodad")
	l.far.IP("addr", "add", biTarget4+"/24", "dev", "f0")
	l.far.IP("-6", "addr", "add", biTarget6+"/64", "dev", "f0", "nodad")
	l.far.IP("route", "add", "default", "via", "203.0.113.1")
	l.far.IP("-6", "route", "add", "default", "via", "2001:db8:cb::1")
	// The same target on the core, which a route by WAN1 reaches.
	for _, f := range both {
		l.core.IP(f.flag, "addr", "add", biTarget(f)+f.pick("/32", "/128"), "dev", "lo")
	}
}

// T-BICMP-2. Static routes by a LAN next hop, IPv6's by a link-local next hop with the interface
// named. A probe bound to lan0 reaches the far network by the next hop, which a traceroute shows as
// hop 1. A more specific route to the same target by WAN1 doesn't move it: the bound socket ignores
// a route by another interface, though an unbound one takes it (the control, seen on WAN1). With the
// next hop gone, the bound probe fails with the kernel's own unreachable, read from the error queue,
// and still nothing of it is seen on WAN1, where the more specific route points.
func TestBoundICMPLANRoute(t *testing.T) {
	l := newBILab(t, mwOpts{})
	l.biLANSide(t)
	for _, f := range both {
		l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP1v4, mwISP1v6)}})
	}
	l.x.Add("/ip/route", obj{"dst-address": biLANNet4, "gateway": []string{biNH4}})
	l.x.Add("/ipv6/route", obj{"dst-address": biLANNet6, "gateway": []string{biNH6 + "%lan0"}})
	l.x.Commit()
	for _, f := range both {
		eventually(t, 20*time.Second, f.name+": the LAN route in main", func() bool {
			return hasRoute(l.b.NS, f, "main", f.pick(biLANNet4, biLANNet6), -1)
		})
	}
	lanHop := []string{"10.1.0.2", "10.1.0.3", biNH4, "2001:db8:1001::2", "2001:db8:1001::3", biNH6}
	for _, f := range both {
		cf := pcapCount(t, l.far, "f0", markerFilter(f, "BILN"))
		rs := l.ping(t, "lan0", biTarget(f), "BILN", 3)
		if biReplies(rs) != 3 || cf() < 3 {
			t.Errorf("%s: bound to lan0, the LAN route alone: %s", f.name, biSummary(rs))
		}
		l.checkTrace(t, f, "the LAN route", "lan0", biTarget(f), lanHop...)
	}

	// A more specific route to the target by WAN1.
	x := l.b.Begin()
	for _, f := range both {
		x.Add(f.route(), obj{"dst-address": biTarget(f) + f.pick("/32", "/128"), "gateway": []string{f.pick(mwISP1v4, mwISP1v6)}})
	}
	x.Commit()
	for _, f := range both {
		eventually(t, 20*time.Second, f.name+": the route to the target by WAN1", func() bool {
			return hasRoute(l.b.NS, f, "main", biTarget(f), -1)
		})
		// The control: unbound, the target is reached by WAN1, and the capture there sees it.
		cu := pcapCount(t, l.isp1, "up1", markerFilter(f, "BIUN"))
		rs := l.ping(t, "", biTarget(f), "BIUN", 3)
		if n := cu(); biReplies(rs) != 3 || n < 3 {
			t.Fatalf("%s: the control, unbound: %s, %d on WAN1's wire; wanted 3 replies by WAN1", f.name, biSummary(rs), n)
		}
		l.checkTrace(t, f, "the control, unbound", "", biTarget(f), f.pick(mwISP1v4, mwISP1v6))
		// Bound to lan0: the route by WAN1 isn't its.
		c1 := pcapCount(t, l.isp1, "up1", markerFilter(f, "BILN"))
		cf := pcapCount(t, l.far, "f0", markerFilter(f, "BILN"))
		rs = l.ping(t, "lan0", biTarget(f), "BILN", 3)
		n1, nf := c1(), cf()
		if biReplies(rs) != 3 || nf < 3 || n1 != 0 {
			t.Errorf("%s: bound to lan0 with a route by WAN1: %s, %d at the far network, %d on WAN1's wire; wanted 3, 3, 0", f.name, biSummary(rs), nf, n1)
		}
		l.checkTrace(t, f, "a route by WAN1 beside", "lan0", biTarget(f), lanHop...)
	}

	// The next hop gone. The box's cached neighbour goes too, so it asks again rather than sending
	// to a MAC that's left.
	l.lan.ns.IP("link", "del", "nh0")
	l.b.NS.IP("neigh", "flush", "dev", "lan0", "to", biNH4)
	l.b.NS.IP("-6", "neigh", "flush", "dev", "lan0", "to", biNH6)
	for _, f := range both {
		c1 := pcapCount(t, l.isp1, "up1", markerFilter(f, "BIDN"))
		rs := l.ping(t, "lan0", biTarget(f), "BIDN", 4, "-interval", "1s", "-timeout", "5s")
		n1 := c1()
		unreach := 0
		for _, r := range rs {
			if r.Errno == "EHOSTUNREACH" && (r.Outcome == "icmp-error" || r.Outcome == "send-error") {
				unreach++
			}
		}
		if biReplies(rs) != 0 || unreach == 0 || n1 != 0 {
			t.Errorf("%s: bound to lan0, its next hop gone: %s, %d on WAN1's wire; wanted no reply, EHOSTUNREACH, and nothing by WAN1", f.name, biSummary(rs), n1)
		}
		t.Logf("%s: bound to lan0, its next hop gone: %s", f.name, biSummary(rs))
		// The control in the same moment: unbound, WAN1's route still answers.
		if rs := l.ping(t, "", biTarget(f), "BIUN", 1); biReplies(rs) != 1 {
			t.Errorf("%s: the control, unbound, with the next hop gone: %s", f.name, biSummary(rs))
		}
	}
}

// T-BICMP-3. A lookup-only rule for the addon's uid, a kill switch, to a table holding nothing but
// its terminal blackhole: the uid's traffic goes nowhere. Unbound, its probe fails at the send, on
// both families. Bound to WAN1, IPv6's lookup passes over the terminal (the kernel puts a blackhole
// on lo, and a bound lookup takes only routes by its interface), and went on to main and out by WAN1,
// to a far host and to the gateway alike: the rule's own blackhole after it now ends it (A-779).
// IPv4's lookup stops at the terminal, but the kernel then takes a bound socket's destination as on
// its link: nothing reaches the far host (ARP for it only), while WAN1's gateway, on the link, is
// answered. Routing can't stop that, so it's recorded, not asserted, and the firewall closes it:
// with the uid's rule out to INTERNET made a drop, nothing of it leaves on either family. The
// control: before the kill switch, every probe is answered, by WAN1.
func TestBoundICMPKillSwitch(t *testing.T) {
	l := newBILab(t, mwOpts{})
	for _, f := range both {
		l.x.Add(f.route(), obj{"dst-address": mwDef(f), "gateway": []string{f.pick(mwISP1v4, mwISP1v6)}})
	}
	l.x.Add("/routing/table", obj{"name": "bikill"})
	l.x.Commit()
	targets := func(f family) []string { return []string{mwFar(f), f.pick(mwISP1v4, mwISP1v6)} }
	for _, f := range both {
		eventually(t, 20*time.Second, f.name+": WAN1's default", func() bool { return hasRoute(l.b.NS, f, "main", "default", 1000) })
		for _, dst := range targets(f) {
			for _, dev := range []string{"", "wan1"} {
				c1 := pcapCount(t, l.isp1, "up1", markerFilter(f, "BIKS"))
				rs := l.ping(t, dev, dst, "BIKS", 2)
				if n := c1(); biReplies(rs) != 2 || n < 2 {
					t.Fatalf("%s: the control, no kill switch, %s bound to %q: %s, %d on WAN1's wire", f.name, dst, dev, biSummary(rs), n)
				}
			}
		}
	}
	x := l.b.Begin()
	x.Add("/routing/rule", obj{"uid-range": biUID + "-" + biUID, "action": "lookup-only-in-table", "table": "bikill"})
	x.Commit()
	for _, f := range both {
		eventually(t, 20*time.Second, f.name+": the kill switch's rule and terminal", func() bool {
			rules := l.b.NS.IP(f.flag, "rule")
			return strings.Contains(rules, "uidrange "+biUID+"-"+biUID+" lookup") && strings.Contains(rules, "uidrange "+biUID+"-"+biUID+" blackhole") &&
				strings.Contains(l.b.NS.IP(f.flag, "route", "show", "table", "all"), "blackhole default")
		})
		for _, dst := range targets(f) {
			for _, dev := range []string{"", "wan1"} {
				c1 := pcapCount(t, l.isp1, "up1", markerFilter(f, "BIKS"))
				rs := l.ping(t, dev, dst, "BIKS", 2)
				n := c1()
				onLink := f.v == 4 && dev != "" && dst == mwISP1v4
				switch {
				case onLink:
					t.Logf("%s: kill switch, %s bound to %q: %s, %d on WAN1's wire: the kernel's on-link assumption for a bound socket whose lookup failed (A-779)", f.name, dst, dev, biSummary(rs), n)
				case biReplies(rs) != 0 || n != 0:
					t.Errorf("%s: kill switch, %s bound to %q: %s, %d echo requests on WAN1's wire; wanted none", f.name, dst, dev, biSummary(rs), n)
				default:
					t.Logf("%s: kill switch, %s bound to %q: %s, nothing on WAN1's wire", f.name, dst, dev, biSummary(rs))
				}
			}
		}
	}
	// The firewall: with the uid's rule out to INTERNET a drop, a bound socket gets nothing out by
	// WAN1, the on-link gateway included, as the firewall matches the interface a packet leaves by.
	// (Removing the rule isn't enough: self to a zone accepts by default. An addon's own chain, first
	// in output, lets it out only to the zones granted to it.)
	x = l.b.Begin()
	x.Set("/firewall/rule", l.outRule, obj{"action": "drop"})
	x.Commit()
	for _, f := range both {
		for _, dst := range targets(f) {
			c1 := pcapCount(t, l.isp1, "up1", markerFilter(f, "BIKS"))
			rs := l.ping(t, "wan1", dst, "BIKS", 2)
			if n := c1(); biReplies(rs) != 0 || n != 0 {
				t.Errorf("%s: kill switch and the uid's rule a drop, %s bound to WAN1: %s, %d on WAN1's wire; wanted none", f.name, dst, biSummary(rs), n)
				t.Logf("the firewall:\n%s", nftList(t, l.b.NS))
			} else {
				t.Logf("%s: kill switch and the uid's rule a drop, %s bound to WAN1: %s, nothing on WAN1's wire", f.name, dst, biSummary(rs))
			}
		}
	}
}

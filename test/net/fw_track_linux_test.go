//go:build linux

package nettest

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// trackLab is LAN and WAN, with a second client address and more ports served than any rule covers.
// Replies have their own track=no row, for the ports the tests use.
type trackLab struct {
	*aliasLab
	other map[int]string // a second address on the client
}

func newTrackLab(t *testing.T) *trackLab {
	t.Helper()
	l := newAliasLab(t)
	tl := &trackLab{l, map[int]string{4: "10.1.0.3", 6: "2001:db8:1001::3"}}
	l.lan.ns.IP("addr", "add", tl.other[4]+"/24", "dev", "e0")
	l.lan.ns.IP("-6", "addr", "add", tl.other[6]+"/64", "dev", "e0", "nodad")
	serveMany(t, l.wan.ns, "wan0", []string{l.wan.addr4, l.wan.addr6}, []int{8443, 8444, 8445, 8446}, nil)
	return tl
}

func tcpPorts(ports ...string) obj { return obj{"protocol": []string{"tcp"}, "dst-port": ports} }

func with(a obj, more obj) obj {
	out := obj{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range more {
		out[k] = v
	}
	return out
}

func (l *trackLab) rule(x *Tx, name string, a obj) string {
	return x.Add("/firewall/rule", with(a, obj{"from": "LAN", "to": "WAN", "name": name}))
}

// repliesUntracked is the reverse pair's own track=no row.
func (l *trackLab) repliesUntracked(x *Tx, ports ...string) {
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "protocol": []string{"tcp"}, "src-port": ports, "track": "no", "name": "replies"})
}

// wantUntracked fails unless a port answers, and the kernel has no connection for it.
func (l *trackLab) wantUntracked(t *testing.T, f family, port int, what string) {
	t.Helper()
	l.b.NS.Try("conntrack", "-F")
	// From the client's first address by name, as IPv6 would otherwise choose its second.
	if got := ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), port), l.lan.addr(f), 0); got != "wan0" {
		t.Errorf("%s, %s: port %d: answered by %q", what, f.name, port, got)
	}
	if got := ctEntries(l.b.NS, f, fmt.Sprintf("dport=%d", port)); len(got) != 0 {
		t.Errorf("%s, %s: it's in conntrack, so it isn't untracked: %v", what, f.name, got)
	}
}

// wantNoArrival fails if a probe is answered, or reaches the far side, or the row's counter doesn't move.
func (l *trackLab) wantDroppedBy(t *testing.T, f family, src string, port int, row, what string) {
	t.Helper()
	before := nftCounter(t, l.b.NS, "c_"+row)
	stop := capText(t, l.wan.ns, "e0", fmt.Sprintf("tcp and dst port %d", port))
	got := ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), port), src, 0)
	seen := stop()
	if got != "" {
		t.Errorf("%s, %s: answered by %q", what, f.name, got)
	}
	if strings.Contains(seen, "Flags [S]") {
		t.Errorf("%s, %s: it reached the far side:\n%s", what, f.name, seen)
	}
	if after := nftCounter(t, l.b.NS, "c_"+row); after <= before {
		t.Errorf("%s, %s: the row's counter didn't move: %d, then %d", what, f.name, before, after)
	}
}

// simSays fails unless the simulator gives this rule and verdict.
func (l *trackLab) simSays(t *testing.T, f family, src string, port int, rule, verdict string) {
	t.Helper()
	got := l.b.Action("/rest/firewall/simulate/action/evaluate", obj{"src": src, "dst": l.wan.addr(f), "proto": "tcp", "sport": 40000, "dport": port, "in-interface": "lan0"})
	if got["rule"] != rule || got["verdict"] != verdict {
		t.Errorf("%s: port %d: the simulator says %v, %v, and wanted %s, %s", f.name, port, got["rule"], got["verdict"], rule, verdict)
	}
}

// A drop above a track=no row applies to its traffic. A port the drop doesn't cover shows the track=no
// row still works, and is really untracked. The compile view, the simulator and a trace all say the same.
func TestDropAboveTrackNo(t *testing.T) {
	l := newTrackLab(t)
	x := l.b.Begin()
	drop := l.rule(x, "drop-above", with(tcpPorts("8443"), obj{"action": "drop"}))
	l.rule(x, "not-tracked", with(tcpPorts("8443", "8444"), obj{"track": "no"}))
	l.repliesUntracked(x, "8443", "8444")
	x.commitAcked()
	for _, f := range fams {
		l.wantDroppedBy(t, f, l.lan.addr(f), 8443, drop, "a drop above track=no")
		l.wantUntracked(t, f, 8444, "the track=no row, on a port the drop doesn't cover")
		l.simSays(t, f, l.lan.addr(f), 8443, "drop-above", "dropped")
		l.simSays(t, f, l.lan.addr(f), 8444, "not-tracked", "accepted")
	}
	// What's listed: the drop's line ahead of the accept's, in the chain the kernel has, and in the view.
	text := chainText(t, l.b.NS, "pair_LAN.WAN")
	dropAt, acceptAt, finalAt := strings.Index(text, "rule:"+drop+":ahead-of-track"), strings.Index(text, "implicit:untracked-drop"), strings.Index(text, "implicit:default")
	if dropAt < 0 || acceptAt < 0 || dropAt > acceptAt || acceptAt > finalAt {
		t.Errorf("the lines are out of order:\n%s", text)
	}
	view := l.b.Action("/rest/firewall/settings/action/compile", obj{})
	if view["check"] != "ok" || !strings.Contains(fmt.Sprint(view["text"]), "rule:"+drop+":ahead-of-track") {
		t.Errorf("the compile view doesn't show it: %v", view["check"])
	}
	// A trace of the real packet reaches the drop's own line.
	for _, f := range fams {
		done := make(chan obj, 1)
		go func() {
			done <- l.b.Action("/rest/tool/firewall-trace/action/run", obj{"dst": l.wan.addr(f), "proto": "tcp", "dport": 8443, "duration": "2s"})
		}()
		time.Sleep(500 * time.Millisecond)
		probe(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 8443))
		out := <-done
		trace := fmt.Sprint(out["lines"])
		if !strings.Contains(trace, "rule:"+drop+":ahead-of-track") || !strings.Contains(trace, "verdict drop") {
			t.Errorf("%s: the trace doesn't end at the drop:\n%s", f.name, trace)
		}
	}
}

// A reject above, seen as the reject on a capture at the client, and nothing at the far side.
func TestRejectAboveTrackNo(t *testing.T) {
	l := newTrackLab(t)
	x := l.b.Begin()
	reset := l.rule(x, "reset-above", with(tcpPorts("8443"), obj{"action": "reject", "reject-with": "tcp-reset"}))
	l.rule(x, "reject-above", with(tcpPorts("8445"), obj{"action": "reject"}))
	l.rule(x, "not-tracked", with(tcpPorts("8443", "8444", "8445"), obj{"track": "no"}))
	l.repliesUntracked(x, "8443", "8444", "8445")
	x.commitAcked()
	for _, f := range fams {
		before := nftCounter(t, l.b.NS, "c_"+reset)
		far := capText(t, l.wan.ns, "e0", "tcp and dst port 8443")
		near := capText(t, l.lan.ns, "e0", "tcp and src port 8443")
		if got := ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 8443), l.lan.addr(f), 0); got != "" {
			t.Errorf("%s: answered by %q", f.name, got)
		}
		if s := near(); !strings.Contains(s, "Flags [R") {
			t.Errorf("%s: no reset came back:\n%s", f.name, s)
		}
		if s := far(); strings.Contains(s, "Flags [S]") {
			t.Errorf("%s: it reached the far side:\n%s", f.name, s)
		}
		if after := nftCounter(t, l.b.NS, "c_"+reset); after <= before {
			t.Errorf("%s: the row's counter: %d, then %d", f.name, before, after)
		}
		unreach := capText(t, l.lan.ns, "e0", f.pick("icmp", "icmp6 and ip6[40] < 128"))
		probe(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 8445))
		if s := unreach(); !strings.Contains(strings.ToLower(s), "unreachable") {
			t.Errorf("%s: no ICMP reject came back:\n%s", f.name, s)
		}
		l.wantUntracked(t, f, 8444, "the control")
		l.simSays(t, f, l.lan.addr(f), 8443, "reset-above", "rejected")
	}
}

// A reject in a stateless pair: what it sends back has no connection either, and has to get out.
func TestRejectInAStatelessPair(t *testing.T) {
	z := newThreeZones(t)
	serveAll(t, z.dmz, []int{8443, 8444}, nil)
	x := z.b.Begin()
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "DMZ", "tracking": "stateless"})
	x.Add("/firewall/policy", obj{"from": "DMZ", "to": "LAN", "tracking": "stateless", "default-action": "accept"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "DMZ", "protocol": []string{"tcp"}, "dst-port": []string{"8443"}, "action": "reject", "reject-with": "tcp-reset", "name": "reset"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "DMZ", "protocol": []string{"tcp"}, "dst-port": []string{"8444"}, "name": "control"})
	x.commitAcked()
	for _, f := range fams {
		near := capText(t, z.lan.ns, "e0", "tcp and src port 8443")
		wantNoAnswer(t, z.lan.ns, "tcp", joinPort(z.dmz.addr(f), 8443), "a reject, "+f.name)
		if s := near(); !strings.Contains(s, "Flags [R") {
			t.Errorf("%s: no reset came back:\n%s", f.name, s)
		}
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.dmz.addr(f), 8444), "dmz0", "the control, "+f.name)
	}
}

// A narrower drop above, by address, drops only that address.
func TestNarrowDropAboveTrackNo(t *testing.T) {
	l := newTrackLab(t)
	x := l.b.Begin()
	drop := l.rule(x, "drop-one", with(tcpPorts("8443"), obj{"src-address": []string{l.other[4], l.other[6]}, "action": "drop"}))
	l.rule(x, "not-tracked", with(tcpPorts("8443"), obj{"track": "no"}))
	l.repliesUntracked(x, "8443")
	x.commitAcked()
	for _, f := range fams {
		l.wantDroppedBy(t, f, l.other[f.v], 8443, drop, "the address the drop names")
		l.wantUntracked(t, f, 8443, "another address")
		l.simSays(t, f, l.other[f.v], 8443, "drop-one", "dropped")
		l.simSays(t, f, l.lan.addr(f), 8443, "not-tracked", "accepted")
	}
}

// What a drop above does besides dropping, it does for this traffic too: its source goes in the alias.
func TestAddToAliasAboveTrackNo(t *testing.T) {
	l := newTrackLab(t)
	x := l.b.Begin()
	x.Add("/firewall/alias-list", obj{"name": "seen", "type": "host"})
	drop := l.rule(x, "drop-above", with(tcpPorts("8443"), obj{"action": "drop", "add-src-to-alias": "seen", "alias-timeout": "1h"}))
	l.rule(x, "not-tracked", with(tcpPorts("8443", "8444"), obj{"track": "no"}))
	l.repliesUntracked(x, "8443", "8444")
	x.commitAcked()
	for _, f := range fams {
		l.wantUntracked(t, f, 8444, "the control")
		if got := nftSet(t, l.b.NS, "ld_seen_v"+f.pick("4", "6")); strings.Contains(got, l.lan.addr(f)) {
			t.Errorf("%s: in the alias with nothing dropped: %s", f.name, got)
		}
		l.wantDroppedBy(t, f, l.lan.addr(f), 8443, drop, "the drop that adds")
		if got := nftSet(t, l.b.NS, "ld_seen_v"+f.pick("4", "6")); !strings.Contains(got, l.lan.addr(f)) {
			t.Errorf("%s: its source isn't in the alias: %s", f.name, got)
		}
	}
}

// A drop below doesn't catch it: the row above it decided first. Its counter stays still.
func TestDropBelowTrackNo(t *testing.T) {
	l := newTrackLab(t)
	x := l.b.Begin()
	l.rule(x, "not-tracked", with(tcpPorts("8443"), obj{"track": "no"}))
	drop := l.rule(x, "drop-below", with(tcpPorts("8443", "8444"), obj{"action": "drop"}))
	l.repliesUntracked(x, "8443")
	x.commitAcked()
	for _, f := range fams {
		before := nftCounter(t, l.b.NS, "c_"+drop)
		l.wantUntracked(t, f, 8443, "a track=no row with a drop below it")
		if after := nftCounter(t, l.b.NS, "c_"+drop); after != before {
			t.Errorf("%s: the drop below counted it: %d, then %d", f.name, before, after)
		}
		l.simSays(t, f, l.lan.addr(f), 8443, "not-tracked", "accepted")
		// The control: the drop below does work, on what the row above doesn't take.
		l.wantDroppedBy(t, f, l.lan.addr(f), 8444, drop, "the drop below, on another port")
	}
}

// Through several rows at once: an accept above a drop above a track=no row takes its own traffic, by the
// list's order, untracked, and the drop still takes the rest.
func TestAcceptAboveDropAboveTrackNo(t *testing.T) {
	l := newTrackLab(t)
	x := l.b.Begin()
	l.rule(x, "accept-one", with(tcpPorts("8443"), obj{"src-address": []string{l.lan.addr4, l.lan.addr6}}))
	drop := l.rule(x, "drop-rest", with(tcpPorts("8443"), obj{"action": "drop"}))
	l.rule(x, "not-tracked", with(tcpPorts("8443"), obj{"track": "no"}))
	l.repliesUntracked(x, "8443")
	x.commitAcked()
	for _, f := range fams {
		l.wantUntracked(t, f, 8443, "the address the accept above names")
		l.simSays(t, f, l.lan.addr(f), 8443, "accept-one", "accepted")
		l.wantDroppedBy(t, f, l.other[f.v], 8443, drop, "another address, at the drop")
		l.simSays(t, f, l.other[f.v], 8443, "drop-rest", "dropped")
	}
}

// What's untracked for any other reason still goes to the pair's own drop, and no ordinary accept can take
// it, above a track=no row or below one. It's made so here by a rule put in by hand, which
// is what a classifier naming another pair amounts to. The control is the same ports with it gone.
func TestOtherUntrackedTrafficIsStillDropped(t *testing.T) {
	l := newTrackLab(t)
	x := l.b.Begin()
	l.rule(x, "accept-above", tcpPorts("8445"))
	l.rule(x, "not-tracked", with(tcpPorts("8444"), obj{"track": "no"}))
	l.rule(x, "accept-below", tcpPorts("8446"))
	l.repliesUntracked(x, "8444")
	x.commitAcked()
	for _, f := range fams {
		if got := ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 8445), l.lan.addr(f), 0); got != "wan0" {
			t.Errorf("the control, the accept above, tracked, %s: %q", f.name, got)
		}
		if got := ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 8446), l.lan.addr(f), 0); got != "wan0" {
			t.Errorf("the control, the accept below, tracked, %s: %q", f.name, got)
		}
		for _, port := range []int{8445, 8446} {
			// A table of its own, which isn't the daemon's to put right.
			l.b.NS.Run("nft", "add", "table", "inet", "hand")
			l.b.NS.Run("nft", "add chain inet hand c { type filter hook prerouting priority -350; }")
			l.b.NS.Run("nft", "add", "rule", "inet", "hand", "c", "tcp", "dport", fmt.Sprint(port), "notrack")
			before := nftCounter(t, l.b.NS, "p_LAN.WAN.untracked")
			l.b.NS.Try("conntrack", "-F")
			stop := capText(t, l.wan.ns, "e0", fmt.Sprintf("tcp and dst port %d", port))
			if got := ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), port), l.lan.addr(f), 0); got != "" {
				t.Errorf("%s: untracked with no track=no row, port %d: answered by %q", f.name, port, got)
			}
			if s := stop(); strings.Contains(s, "Flags [S]") {
				t.Errorf("%s: port %d: it reached the far side:\n%s", f.name, port, s)
			}
			if after := nftCounter(t, l.b.NS, "p_LAN.WAN.untracked"); after <= before {
				t.Errorf("%s: port %d: the pair's untracked drop didn't count it: %d, then %d", f.name, port, before, after)
			}
			l.b.NS.Run("nft", "delete", "table", "inet", "hand")
		}
		l.wantUntracked(t, f, 8444, "the track=no row itself")
	}
}

// A to=any rule lands in both kinds of pair: the drop above applies in each, and the track=no row is
// untracked in the stateful one, and ordinary in the stateless one.
func TestTrackNoInBothKindsOfPair(t *testing.T) {
	z := newThreeZones(t)
	serveAll(t, z.wan, []int{8443, 8444}, nil)
	serveAll(t, z.dmz, []int{8443, 8444}, nil)
	x := z.b.Begin()
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "DMZ", "tracking": "stateless"})
	x.Add("/firewall/policy", obj{"from": "DMZ", "to": "LAN", "tracking": "stateless", "default-action": "accept"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "any", "protocol": []string{"tcp"}, "dst-port": []string{"8443"}, "action": "drop", "name": "drop-above"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "any", "protocol": []string{"tcp"}, "dst-port": []string{"8443", "8444"}, "track": "no", "name": "both-kinds"})
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "protocol": []string{"tcp"}, "src-port": []string{"8443", "8444"}, "track": "no", "name": "replies"})
	x.commitAcked()
	for _, f := range fams {
		wantNoAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 8443), "the drop in the stateful pair, "+f.name)
		wantNoAnswer(t, z.lan.ns, "tcp", joinPort(z.dmz.addr(f), 8443), "the drop in the stateless pair, "+f.name)
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.wan.addr(f), 8444), "wan0", "the row in the stateful pair, "+f.name)
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.dmz.addr(f), 8444), "dmz0", "the row in the stateless pair, "+f.name)
		for _, h := range []*fwHost{z.wan, z.dmz} {
			if got := ctEntries(z.b.NS, f, "dst="+h.addr(f)+" sport"); len(got) != 0 {
				t.Errorf("%s: a connection to %s: %v", f.name, h.name, got)
			}
		}
	}
}

// The same holds the other way round: a drop above a track=yes row in a stateless pair applies to what it
// tracks, and that row's own traffic really is tracked.
func TestDropAboveTrackYes(t *testing.T) {
	z := newThreeZones(t)
	serveAll(t, z.dmz, []int{8443, 8444}, nil)
	x := z.b.Begin()
	x.Add("/firewall/policy", obj{"from": "LAN", "to": "DMZ", "tracking": "stateless"})
	x.Add("/firewall/policy", obj{"from": "DMZ", "to": "LAN", "tracking": "stateless"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "DMZ", "protocol": []string{"tcp"}, "dst-port": []string{"8443"}, "action": "drop", "name": "drop-above"})
	x.Add("/firewall/rule", obj{"from": "LAN", "to": "DMZ", "protocol": []string{"tcp"}, "dst-port": []string{"8443", "8444"}, "track": "yes", "name": "tracked"})
	x.Add("/firewall/rule", obj{"from": "DMZ", "to": "LAN", "protocol": []string{"tcp"}, "src-port": []string{"8443", "8444"}, "track": "yes", "name": "replies"})
	x.commitAcked()
	for _, f := range fams {
		wantNoAnswer(t, z.lan.ns, "tcp", joinPort(z.dmz.addr(f), 8443), "a drop above track=yes, "+f.name)
		wantAnswer(t, z.lan.ns, "tcp", joinPort(z.dmz.addr(f), 8444), "dmz0", "the track=yes row, "+f.name)
		if got := ctEntries(z.b.NS, f, "dport=8444"); len(got) == 0 {
			t.Errorf("%s: the track=yes row's traffic isn't in conntrack", f.name)
		}
	}
}

// Replies have their own row, and a drop above that one applies to the replies: the far side sees the
// connection start, and the client never hears back.
func TestDropAboveAReplysTrackNo(t *testing.T) {
	l := newTrackLab(t)
	x := l.b.Begin()
	l.rule(x, "not-tracked", with(tcpPorts("8443", "8444"), obj{"track": "no"}))
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "protocol": []string{"tcp"}, "src-port": []string{"8443"}, "action": "drop", "name": "drop-replies"})
	x.Add("/firewall/rule", obj{"from": "WAN", "to": "LAN", "protocol": []string{"tcp"}, "src-port": []string{"8443", "8444"}, "track": "no", "name": "replies"})
	x.commitAcked()
	for _, f := range fams {
		far := capText(t, l.wan.ns, "e0", "tcp and dst port 8443")
		near := capText(t, l.lan.ns, "e0", "tcp and src port 8443")
		if got := probe(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 8443)); got != "" {
			t.Errorf("%s: answered by %q", f.name, got)
		}
		if s := far(); !strings.Contains(s, "Flags [S]") {
			t.Errorf("%s: the connection never reached the far side, so this says nothing:\n%s", f.name, s)
		}
		if s := near(); strings.Contains(s, "Flags [S.]") {
			t.Errorf("%s: the reply reached the client:\n%s", f.name, s)
		}
		l.wantUntracked(t, f, 8444, "a reply with no drop above it")
	}
}

// Rows that are disabled don't count, in the kernel, the simulator or the warning.
func TestDisabledRowsAboveTrackNoDontCount(t *testing.T) {
	l := newTrackLab(t)
	x := l.b.Begin()
	dropOff := l.rule(x, "drop-off", with(tcpPorts("8443"), obj{"action": "drop", "disabled": true}))
	needsOff := l.rule(x, "needs-a-connection", with(tcpPorts("8443"), obj{"connection-state": []string{"new"}, "action": "drop", "disabled": true}))
	nt := l.rule(x, "not-tracked", with(tcpPorts("8443"), obj{"track": "no"}))
	off := l.rule(x, "nt-off", with(tcpPorts("8444"), obj{"track": "no", "disabled": true}))
	l.repliesUntracked(x, "8443", "8444")
	r := x.CommitRaw()
	if r.hasProblem("W-FW-47", "warning") {
		t.Errorf("W-FW-47 for a disabled row: %s", r)
	}
	x.commitAcked()
	for _, f := range fams {
		l.wantUntracked(t, f, 8443, "with the drop above disabled")
		l.simSays(t, f, l.lan.addr(f), 8443, "not-tracked", "accepted")
		if got := ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 8444), l.lan.addr(f), 0); got != "" {
			t.Errorf("a disabled track=no row, %s: answered by %q", f.name, got)
		}
	}
	if text := chainText(t, l.b.NS, "pair_LAN.WAN"); strings.Contains(text, dropOff) || strings.Contains(text, needsOff) || strings.Contains(text, off) {
		t.Errorf("a disabled row was compiled:\n%s", text)
	}
	// With the track=no row disabled too, the drop above it goes back to being an ordinary row.
	y := l.b.Begin()
	y.Set("/firewall/rule", nt, obj{"disabled": true})
	y.Set("/firewall/rule", off, obj{"disabled": false})
	y.commitAcked()
	for _, f := range fams {
		if got := ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 8443), l.lan.addr(f), 0); got != "" {
			t.Errorf("its track=no row disabled, %s: answered by %q", f.name, got)
		}
		l.wantUntracked(t, f, 8444, "the other row enabled")
	}
}

// A rule needing a connection, above track=no, can't match that traffic. It's a warning, the kernel does
// what it says, and the simulator agrees: the row below takes it.
func TestConnectionMatchAboveTrackNoWarns(t *testing.T) {
	l := newTrackLab(t)
	x := l.b.Begin()
	l.rule(x, "new-only", with(tcpPorts("8443"), obj{"connection-state": []string{"new"}, "action": "drop"}))
	l.rule(x, "not-tracked", with(tcpPorts("8443"), obj{"track": "no"}))
	l.repliesUntracked(x, "8443")
	if r := x.CommitRaw(); !r.hasProblem("W-FW-47", "warning") {
		t.Errorf("no W-FW-47: %s", r)
	}
	x.commitAcked()
	for _, f := range fams {
		l.wantUntracked(t, f, 8443, "past a row that needs a connection")
		l.simSays(t, f, l.lan.addr(f), 8443, "not-tracked", "accepted")
		got := l.b.Action("/rest/firewall/simulate/action/evaluate", obj{"src": l.lan.addr(f), "dst": l.wan.addr(f), "proto": "tcp", "sport": 40000, "dport": 8443, "in-interface": "lan0"})
		if got["tracking"] != "untracked" {
			t.Errorf("%s: the simulator's tracking: %v", f.name, got["tracking"])
		}
		// It knows this row can't match, so it isn't a may-match. A tracked packet's would be.
		if may := fmt.Sprint(got["may-match"]); strings.Contains(may, "new-only") {
			t.Errorf("%s: the simulator says it may match: %s", f.name, may)
		}
	}
}

// The shipped daemon has no way to run with no firewall. Asked to, it refuses, with nothing applied, and
// it runs with its firewall on with nothing asked. The test build is the control.
func TestShippedDaemonHasNoWayToRunOpen(t *testing.T) {
	bin := requireLab(t)
	shipped := filepath.Join(bin, "flintwalld-shipped")
	data, err := os.ReadFile(shipped)
	if err != nil {
		t.Fatalf("the shipped build isn't here: %v", err)
	}
	if bytes.Contains(data, []byte("no-firewall")) {
		t.Error("the shipped binary has the flag's name in it")
	}
	test, err := os.ReadFile(filepath.Join(bin, "flintwalld"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(test, []byte("no-firewall")) {
		t.Error("the control: the test build doesn't have it either, so this check reads nothing")
	}
	dir := t.TempDir()
	n := newNS(t, "shipped")
	root := filepath.Join(dir, "root")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", n.Name, shipped, "--no-firewall", "--root", root, "--socket", filepath.Join(dir, "api.sock"),
		"--hostname-file", filepath.Join(dir, "hostname"), "--key-file", filepath.Join(dir, "master.key"), "--iproute-dir", filepath.Join(dir, "ipr"), "--ip-database-dir", filepath.Join(dir, "db"))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err = cmd.Run()
	if ctx.Err() != nil {
		t.Fatal("it ran on, and should have refused")
	}
	if err == nil {
		t.Error("it exited as if all was well")
	}
	if !strings.Contains(stderr.String(), "flag provided but not defined: -no-firewall") {
		t.Errorf("it should say the flag's unknown: %s", stderr.String())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Errorf("it touched something on the way: %v", entries)
	}
	// The control: with nothing asked it runs, with its table in the kernel.
	own := t.TempDir()
	if err := os.Symlink(shipped, filepath.Join(own, "flintwalld")); err != nil {
		t.Fatal(err)
	}
	b := newFWBox(t, "ship")
	b.bin = own
	b.shipped = true
	b.Start()
	if out, err := b.NS.Try("nft", "list", "chain", "inet", "flintwall", "forward"); err != nil || !strings.Contains(out, "policy drop") {
		t.Errorf("the shipped build's table: %v\n%s", err, out)
	}
}

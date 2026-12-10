//go:build linux

package nettest

import (
	"fmt"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

func setBroadcast(fd int) { syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1) }

// helperCase is one helper's end-to-end check: what the LAN's rule matches, and a function that
// says whether what the helper should let in got in, which the test runs with and without it.
type helperCase struct {
	name, typ string
	families  []family
	rule      obj
	// run starts the exchange and says whether the expected connection got through, and why not.
	run func(t *testing.T, l *helperLab, f family, nat bool) (bool, string)
	// nat is whether the type rewrites through masquerade, so it's run there too.
	nat bool
}

// TestHelpersEndToEnd is T-HELPER-2: each of the other helper types, with a protocol speaker on each
// side that says what the kernel's helper reads, on each family the kernel has it for. The expected
// connection gets in with helper= on the rule and not without it, the control, read from the far
// side, and conntrack says helper=<name> on the connection the rule let out. Where the helper
// rewrites through NAT, it's run through masquerade as well, and what it rewrote is read at the
// far end.
func TestHelpersEndToEnd(t *testing.T) {
	l := newHelperLab(t)
	cases := []helperCase{
		{name: "sip", typ: "sip", families: fams, nat: true,
			rule: obj{"protocol": []string{"udp"}, "dst-port": []string{"5060"}}, run: runSIP},
		{name: "irc", typ: "irc", families: []family{ipv4}, nat: true,
			rule: obj{"protocol": []string{"tcp"}, "dst-port": []string{"6667"}}, run: runIRC},
		{name: "pptp", typ: "pptp", families: []family{ipv4}, nat: true,
			rule: obj{"protocol": []string{"tcp"}, "dst-port": []string{"1723"}}, run: runPPTP},
		{name: "sane", typ: "sane", families: fams,
			rule: obj{"protocol": []string{"tcp"}, "dst-port": []string{"6566"}}, run: runSANE},
		{name: "amanda", typ: "amanda", families: fams, nat: true,
			rule: obj{"protocol": []string{"udp"}, "dst-port": []string{"10080"}}, run: runAmanda},
	}
	for _, c := range cases {
		for _, nat := range []bool{false, true} {
			if nat && !c.nat {
				continue
			}
			for _, f := range c.families {
				t.Run(fmt.Sprintf("%s/%s/%s", c.name, f.name, map[bool]string{false: "routed", true: "masquerade"}[nat]), func(t *testing.T) {
					h := obj{"name": c.name, "type": c.typ}
					if c.typ == "irc" || c.typ == "pptp" {
						h["l3proto"] = "ipv4"
					}
					rule := obj{"from": "LAN", "to": "WAN", "name": c.name + "-out"}
					for k, v := range c.rule {
						rule[k] = v
					}
					l.set(t, []obj{h}, []obj{rule}, nat)
					if ok, why := c.run(t, l, f, nat); ok || strings.HasPrefix(why, "LEAK") {
						t.Errorf("%s: the expected connection got in with no helper on the rule %s", c.name, why)
					}
					rule["helper"] = c.name
					l.set(t, []obj{h}, []obj{rule}, nat)
					if ok, why := c.run(t, l, f, nat); !ok {
						t.Errorf("%s with the helper: %s", c.name, why)
					}
					port := fmt.Sprint(c.rule["dst-port"].([]string)[0])
					if len(ctLines(l.b.NS, f, "", "dport="+port, "helper="+c.typ)) == 0 {
						t.Errorf("conntrack has no connection to %s with helper=%s:\n%s", port, c.typ, strings.Join(ctLines(l.b.NS, f, "", "dport="+port), "\n"))
					}
				})
			}
		}
	}
}

// flushCT empties the box's conntrack, so each run of a case starts with no connection or
// expectation left from the one before.
func flushCT(l *helperLab) {
	l.b.NS.Try("conntrack", "-F")
	l.b.NS.Try("conntrack", "-F", "expect")
}

// runSIP: an INVITE offers media on the LAN host's port 42000, and the far end sends RTP there. The
// helper expects it, and through NAT rewrites the SDP to the box's address, read at the far end.
func runSIP(t *testing.T, l *helperLab, f family, nat bool) (bool, string) {
	flushCT(l)
	sink := speak(t, l.wan.ns, "listen", "sip", "udp", l.wan.addr(f), "5060")
	defer sink.stop()
	media := speak(t, l.lan.ns, "listen", "rtp", "udp", l.lan.addr(f), "42000,42004")
	defer media.stop()
	stop := capPayload(t, l.wan.ns, "e0", "udp port 5060")
	inv := speak(t, l.lan.ns, "sip", l.wan.addr(f), l.lan.addr(f), "42000")
	defer inv.stop()
	if sink.wait("DATAGRAM", 3*time.Second) == "" {
		stop()
		return false, "the INVITE never reached the far end"
	}
	text := stop()
	to, port := l.lan.addr(f), 42000
	if nat {
		m := regexp.MustCompile(`c=IN IP[46] (\S+)`).FindStringSubmatch(text)
		p := regexp.MustCompile(`m=audio (\d+)`).FindStringSubmatch(text)
		if m == nil || p == nil {
			return false, "no SDP seen at the far end:\n" + text
		}
		fmt.Sscan(p[1], &port)
		to = m[1]
		if helperOn(l, "sip") && to != l.boxWAN(f) {
			return false, fmt.Sprintf("through NAT the SDP should name the box's %s, and names %s", l.boxWAN(f), to)
		}
	}
	// A port the SDP didn't offer stays shut, against the one it did.
	if ask(t, l.wan.ns, "udp", joinPort(to, port+4), "", 0) != "" {
		return false, "LEAK: a port the SDP didn't offer got in"
	}
	if got := ask(t, l.wan.ns, "udp", joinPort(to, port), "", 0); got != "rtp42000" {
		return false, fmt.Sprintf("RTP to %s:%d: answered by %q", to, port, got)
	}
	return true, ""
}

// helperOn says whether the lab's current rules attach this helper.
func helperOn(l *helperLab, name string) bool {
	for _, r := range l.b.Rows("/rest/firewall/rule") {
		if r["helper"] == name {
			return true
		}
	}
	return false
}

// runIRC: a DCC SEND offer on the LAN host's port 42100, and the far end connects to it. Through
// NAT the offer's address is rewritten to the box's, read at the far end.
func runIRC(t *testing.T, l *helperLab, f family, nat bool) (bool, string) {
	flushCT(l)
	sink := speak(t, l.wan.ns, "listen", "irc", "tcp", l.wan.addr(f), "6667")
	defer sink.stop()
	dcc := speak(t, l.lan.ns, "listen", "dcc", "tcp", l.lan.addr(f), "42100,42101")
	defer dcc.stop()
	stop := capPayload(t, l.wan.ns, "e0", "tcp port 6667")
	cl := speak(t, l.lan.ns, "irc", l.wan.addr(f), l.lan.addr(f), "42100")
	defer cl.stop()
	time.Sleep(500 * time.Millisecond)
	text := stop()
	m := regexp.MustCompile(`DCC SEND file\.txt (\d+) (\d+)`).FindStringSubmatch(text)
	if m == nil {
		return false, "no DCC offer seen at the far end:\n" + text
	}
	to, port := l.lan.addr(f), 42100
	if nat {
		var ip uint32
		fmt.Sscan(m[1], &ip)
		fmt.Sscan(m[2], &port)
		to = fmt.Sprintf("%d.%d.%d.%d", ip>>24, ip>>16&0xff, ip>>8&0xff, ip&0xff)
		if helperOn(l, "irc") && to != l.boxWAN(f) {
			return false, fmt.Sprintf("through NAT the offer should name the box's %s, and names %s", l.boxWAN(f), to)
		}
	}
	if ask(t, l.wan.ns, "tcp", joinPort(to, port+1), "", 0) != "" {
		return false, "LEAK: a port the offer didn't name got in"
	}
	if got := ask(t, l.wan.ns, "tcp", joinPort(to, port), "", 0); got != "dcc42100" {
		return false, fmt.Sprintf("DCC to %s:%d: answered by %q", to, port, got)
	}
	return true, ""
}

// runPPTP: a control connection and a call, then GRE from the concentrator, keyed by the caller's
// call ID, which reaches the caller only through the helper's expectation.
func runPPTP(t *testing.T, l *helperLab, f family, nat bool) (bool, string) {
	flushCT(l)
	srv := speak(t, l.wan.ns, "pptp-server", l.wan.addr(f))
	defer srv.stop()
	cl := speak(t, l.lan.ns, "pptp", l.wan.addr(f), l.lan.addr(f))
	defer cl.stop()
	call := srv.wait("CALL", 3*time.Second)
	if call == "" {
		return false, fmt.Sprintf("the call never reached the concentrator: %v", srv.all())
	}
	if nat && helperOn(l, "pptp") && !strings.Contains(call, "from "+l.boxWAN(f)+":") {
		return false, "through NAT the call should come from the box: " + call
	}
	if g := cl.wait("GRE", 3*time.Second); g == "" {
		return false, fmt.Sprintf("no GRE reached the caller, the concentrator said %v", srv.all())
	} else if !strings.HasPrefix(g, "GRE 4660 ") {
		return false, "GRE reached the caller with the wrong call ID: " + g
	}
	return true, ""
}

// runSANE: SANE_NET_START, and the scanner's answer names data port 42200, which the client then
// connects to, and the next port it doesn't name stays shut.
func runSANE(t *testing.T, l *helperLab, f family, _ bool) (bool, string) {
	flushCT(l)
	srv := speak(t, l.wan.ns, "sane-server", l.wan.addr(f), "42200")
	defer srv.stop()
	data := speak(t, l.wan.ns, "listen", "scan", "tcp", l.wan.addr(f), "42200,42201")
	defer data.stop()
	cl := speak(t, l.lan.ns, "sane", l.wan.addr(f))
	defer cl.stop()
	if ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 42201), "", 0) != "" {
		return false, "LEAK: a port the answer didn't name got in"
	}
	if got := ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 42200), "", 0); got != "scan42200" {
		return false, fmt.Sprintf("the data port: answered by %q", got)
	}
	return true, ""
}

// runAmanda: the server's CONNECT names data ports from 42300, and the client connects to the first.
func runAmanda(t *testing.T, l *helperLab, f family, _ bool) (bool, string) {
	flushCT(l)
	srv := speak(t, l.wan.ns, "amanda-server", l.wan.addr(f), "42300")
	defer srv.stop()
	data := speak(t, l.wan.ns, "listen", "tape", "tcp", l.wan.addr(f), "42300,42310")
	defer data.stop()
	cl := speak(t, l.lan.ns, "amanda", l.wan.addr(f))
	defer cl.stop()
	if ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 42310), "", 0) != "" {
		return false, "LEAK: a port the CONNECT didn't name got in"
	}
	if got := ask(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 42300), "", 0); got != "tape42300" {
		return false, fmt.Sprintf("the DATA port: answered by %q", got)
	}
	return true, ""
}

// TestBroadcastHelpers is T-HELPER-2 for netbios-ns and snmp, IPv4 only, as the kernel has them: a
// query the box itself broadcasts on the LAN gets its answer, which comes from a host's own address
// rather than the broadcast one, only with the helper on the box's rule. And snmp-trap, NAT's own
// helper: a trap through masquerade has its agent address rewritten to the box's, read at the
// manager, against the LAN host's own without it.
func TestBroadcastHelpers(t *testing.T) {
	l := newHelperLab(t)
	bcast := "10.1.0.255"
	for _, c := range []struct{ typ, port string }{{"netbios-ns", "137"}, {"snmp", "161"}} {
		t.Run(c.typ, func(t *testing.T) {
			ans := speak(t, l.lan.ns, "listen", "host", "udp", "0.0.0.0", c.port)
			defer ans.stop()
			h := obj{"name": "q", "type": c.typ, "l3proto": "ipv4"}
			rule := obj{"from": "self", "to": "LAN", "protocol": []string{"udp"}, "dst-port": []string{c.port}, "name": "query"}
			for _, with := range []bool{false, true} {
				if with {
					rule["helper"] = "q"
				}
				l.set(t, []obj{h}, []obj{rule}, false)
				flushCT(l)
				q := speak(t, l.b.NS, "query", joinPortS(bcast, c.port))
				got := q.wait("REPLY", 4*time.Second)
				if q.wait("NOREPLY", 100*time.Millisecond) == "" && got == "" {
					got = q.wait("REPLY", 2*time.Second)
				}
				q.stop()
				if ans.wait("DATAGRAM", time.Second) == "" {
					t.Fatalf("the host never heard the broadcast query: %v", ans.all())
				}
				switch {
				case with && !strings.HasPrefix(got, "REPLY host"+c.port+" FROM "+l.lan.addr4):
					t.Errorf("with the helper, the answer from %s didn't reach the box: %q", l.lan.addr4, got)
				case !with && got != "":
					t.Errorf("with no helper, the answer still got in: %q", got)
				}
				if with && len(ctLines(l.b.NS, ipv4, "", "dport="+c.port, "helper="+c.typ)) == 0 {
					t.Errorf("conntrack has no query with helper=%s:\n%s", c.typ, strings.Join(ctLines(l.b.NS, ipv4, "", "dport="+c.port), "\n"))
				}
			}
		})
	}
	t.Run("snmp-trap", func(t *testing.T) {
		mgr := speak(t, l.wan.ns, "trap-sink", l.wan.addr4)
		defer mgr.stop()
		h := obj{"name": "trap", "type": "snmp-trap", "l3proto": "ipv4"}
		rule := obj{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"162"}, "name": "traps"}
		for _, with := range []bool{false, true} {
			if with {
				rule["helper"] = "trap"
			}
			l.set(t, []obj{h}, []obj{rule}, true)
			for _, v := range []string{"v2c", "v1"} {
				flushCT(l)
				n := len(mgr.all())
				ag := speak(t, l.lan.ns, "trap", l.wan.addr4, l.lan.addr4, v)
				time.Sleep(time.Second)
				ag.stop()
				var seen []string
				for _, line := range mgr.all()[n:] {
					if strings.HasPrefix(line, "AGENT") {
						seen = append(seen, line)
					}
				}
				// The kernel's parser has SNMPv2c's trap and not SNMPv1's, so the helper drops a v1
				// trap, measured, and the same trap with no helper is the control.
				if with && v == "v1" {
					if len(seen) != 0 {
						t.Errorf("an SNMPv1 trap got through the snmp-trap helper, which the kernel's parser can't read: %v", seen)
					}
					continue
				}
				if len(seen) == 0 {
					t.Fatalf("with=%v %s: no trap reached the manager", with, v)
				}
				want := l.lan.addr4
				if with {
					want = l.boxWAN(ipv4)
				}
				if !strings.HasPrefix(seen[len(seen)-1], "AGENT "+want+" FROM "+l.boxWAN(ipv4)+":") {
					t.Errorf("with=%v %s: the trap's agent address should be %s, the manager saw %q", with, v, want, seen[len(seen)-1])
				}
			}
		}
	})
}

// TestH323Attaches is T-HELPER-2's part for h323, on both families: its two objects load, and a
// Q.931 call's TCP connection and a RAS datagram get helper=Q.931 and helper=RAS in conntrack, with
// no helper the control. What H.323 opens isn't tested end to end: its messages are ASN.1 PER, and
// no H.323 client or server is to hand (A-250).
func TestH323Attaches(t *testing.T) {
	l := newHelperLab(t)
	h := obj{"name": "h323", "type": "h323"}
	rule := obj{"from": "LAN", "to": "WAN", "protocol": []string{"tcp", "udp"}, "dst-port": []string{"1719", "1720"}, "name": "h323"}
	srv := speak(t, l.wan.ns, "listen", "gk", "tcp", "::", "1720")
	defer srv.stop()
	ras := speak(t, l.wan.ns, "listen", "gk", "udp", "::", "1719")
	defer ras.stop()
	for _, with := range []bool{false, true} {
		if with {
			rule["helper"] = "h323"
		}
		l.set(t, []obj{h}, []obj{rule}, false)
		flushCT(l)
		listing := nftList(t, l.b.NS)
		for _, k := range []string{`type "RAS" protocol udp`, `type "Q.931" protocol tcp`} {
			if strings.Contains(listing, k) != with {
				t.Errorf("with=%v: nft's listing has %s: %v", with, k, strings.Contains(listing, k))
			}
		}
		for _, f := range fams {
			wantAnswer(t, l.lan.ns, "tcp", joinPort(l.wan.addr(f), 1720), "gk1720", f.name+" Q.931")
			wantAnswer(t, l.lan.ns, "udp", joinPort(l.wan.addr(f), 1719), "gk1719", f.name+" RAS")
			for _, c := range []struct{ port, name string }{{"1720", "Q.931"}, {"1719", "RAS"}} {
				got := len(ctLines(l.b.NS, f, "", "dport="+c.port, "helper="+c.name)) > 0
				if got != with {
					t.Errorf("%s with=%v: conntrack's helper=%s on port %s is %v:\n%s", f.name, with, c.name, c.port, got, strings.Join(ctLines(l.b.NS, f, "", "dport="+c.port), "\n"))
				}
			}
		}
	}
}

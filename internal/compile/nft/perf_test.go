package nft

import (
	"fmt"
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// ctClass is what conntrack says of a packet, which is all the mangle rows' own state matches read.
type ctClass struct {
	name      string
	state     string // new, established, related, invalid, untracked
	confirmed bool
}

// The packets a mangle row sees: a connection's first packet, the later packets of a flow with no
// reply yet (still new, now confirmed), a packet after the reply, and one with no tracking at all.
var ctClasses = []ctClass{
	{"first packet", "new", false},
	{"later packet of a new flow", "new", true},
	{"established", "established", true},
	{"untracked", "untracked", false},
}

// ctMatches is an independent reading of a line's conntrack conditions, from the nft words alone:
// ct state X, ct state != X, ct status confirmed, ct status ! confirmed. Anything else on the line
// is the row's own match, the same on every line of one row, but for its family: a line written for
// the other family (meta nfproto) doesn't match.
func ctMatches(text string, p ctClass, fam int) bool {
	w := strings.Fields(text)
	for i := 0; i+2 < len(w); i++ {
		if w[i] == "meta" && w[i+1] == "nfproto" && w[i+2] != fmt.Sprintf("ipv%d", fam) {
			return false
		}
		if w[i] != "ct" {
			continue
		}
		neg := w[i+2] == "!=" || w[i+2] == "!"
		val := w[i+2]
		if neg {
			if i+3 >= len(w) {
				return false
			}
			val = w[i+3]
		}
		var holds bool
		switch w[i+1] {
		case "state":
			holds = p.state == val
		case "status":
			if val != "confirmed" {
				continue
			}
			holds = p.confirmed
		default:
			continue
		}
		if holds == neg {
			return false
		}
	}
	return true
}

// TP-1 (A-754): a mangle row with connection-log-mangle logs a connection's first packet only, around
// its change. Every other packet, the later ones of a flow with no reply yet included, gets the change
// with no log, and each packet takes exactly one of the row's lines, so a passthrough row changes it
// once. The old two-line form logged two messages per packet of a one-way flood. The control is the
// first packet, which must still log on both sides of the change.
func TestAMangleRowLogsOnlyTheFirstPacket(t *testing.T) {
	for _, pass := range []bool{false, true} {
		rows := map[string][]map[string]any{fw.ZonePath: zones(), fw.ManglePath: {{
			"chain": "forward", "action": "change-dscp", "new-dscp": "af11", "protocol": []string{"udp"}, "dst-port": []string{"9"}, "name": "mark", "passthrough": pass}}}
		o := compile(t, rows)
		var lines []Rule
		for _, c := range o.Chains {
			if strings.HasPrefix(c.Name, "mg_") {
				continue // read in its mangle chain, through flatRules (A-773)
			}
			for _, r := range flatRules(o, c) {
				if strings.HasPrefix(r.Tag, "mangle:") {
					lines = append(lines, r)
				}
			}
		}
		if len(lines) == 0 {
			t.Fatal("the mangle row compiled to nothing")
		}
		logs := fmt.Sprintf("log group %d ", LogGroup)
		for _, fam := range []int{4, 6} {
			for _, p := range ctClasses {
				var hit []Rule
				for _, r := range lines {
					if ctMatches(r.Text, p, fam) {
						hit = append(hit, r)
					}
				}
				if len(hit) != 1 {
					t.Errorf("passthrough=%v, IPv%d %s: matches %d lines, want 1: %v", pass, fam, p.name, len(hit), hit)
					continue
				}
				text := hit[0].Text
				if !strings.Contains(text, "dscp set") {
					t.Errorf("passthrough=%v, IPv%d %s: not changed: %s", pass, fam, p.name, text)
				}
				n := strings.Count(text, logs)
				switch {
				case p.name == "first packet" && n != 2:
					t.Errorf("passthrough=%v, IPv%d: the first packet logs %d times, want before and after: %s", pass, fam, n, text)
				case p.name != "first packet" && n != 0:
					t.Errorf("passthrough=%v, IPv%d %s logs: %s", pass, fam, p.name, text)
				}
			}
		}
	}
	// With the mangle log off there's one line and no log at all.
	rows := map[string][]map[string]any{fw.ZonePath: zones(), fw.SetPath: {{"connection-log-mangle": false}}, fw.ManglePath: {{
		"chain": "forward", "action": "change-dscp", "new-dscp": "af11", "name": "mark"}}}
	o := compile(t, rows)
	for _, c := range o.Chains {
		if strings.HasPrefix(c.Name, "rl_") {
			continue // read in its pair chain, through flatRules
		}
		for _, r := range flatRules(o, c) {
			if strings.HasPrefix(r.Tag, "mangle:") && strings.Contains(r.Text, "log group") {
				t.Errorf("logs with connection-log-mangle=no: %s", r.Text)
			}
		}
	}
}

// The reader for the test above is itself checked: it must tell the classes apart, or the test above
// would pass whatever was compiled.
func TestCtMatchesReadsTheWords(t *testing.T) {
	cases := map[string][]bool{ // first, later new, established, untracked
		"ct state new ct status ! confirmed x":    {true, false, false, false},
		"ct state new ct status confirmed x":      {false, true, false, false},
		"ct state != new x":                       {false, false, true, true},
		"ct state new x":                          {true, true, false, false},
		"meta l4proto udp udp dport 9 dscp set x": {true, true, true, true},
		"meta nfproto ipv6 ct state new x":        {false, false, false, false},
	}
	for text, want := range cases {
		for i, p := range ctClasses {
			if got := ctMatches(text, p, 4); got != want[i] {
				t.Errorf("%q, %s: %v, want %v", text, p.name, got, want[i])
			}
		}
	}
}

// MSS clamping needs no TP-1 change: its line matches only a SYN or a SYN-ACK, so it logs, and
// rewrites, those alone, in both directions. A clamp line without that match would log every packet
// of a flood. The control is the reply direction's SYN-ACK, which must still match and log, as the
// record's reply-mss comes from it.
func TestAClampLogsOnlySynAndSynAck(t *testing.T) {
	rows := map[string][]map[string]any{fw.ZonePath: zones(), fw.ManglePath: {{
		"chain": "forward", "action": "change-mss", "new-mss": 1400, "name": "clamp"}}}
	o := compile(t, rows)
	n := 0
	for _, c := range o.Chains {
		for _, r := range c.Rules {
			if !strings.HasPrefix(r.Tag, "mangle:") {
				continue
			}
			n++
			if !strings.Contains(r.Text, synOrSynAck) {
				t.Errorf("a clamp line that isn't for the SYN and SYN-ACK alone: %s", r.Text)
			}
			if strings.Count(r.Text, fmt.Sprintf("log group %d ", LogGroup)) != 2 {
				t.Errorf("a clamp line without its record: %s", r.Text)
			}
			// No ct state: a SYN-ACK is established, and the reply's clamp is in the record.
			if strings.Contains(r.Text, "ct state") {
				t.Errorf("a clamp line that misses the SYN-ACK: %s", r.Text)
			}
		}
	}
	if n == 0 {
		t.Fatal("the clamp row compiled to nothing")
	}
}

// A-758: a record line tests the connection's state before the row's own match. A flow's later
// packets are new until a reply comes, and walked each record line's match, sets and all, only to
// fail at the state; now they fail at the first, cheapest test. The order is all that changed: the
// test is the same conjunction. Every kind of record line is checked, and the control is that each
// kind was compiled at all.
func TestARecordChecksTheStateFirst(t *testing.T) {
	rows := rule(map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"514"}, "name": "syslog"},
		map[string]any{"from": "LAN", "to": "WAN", "dst-address": []string{"198.51.100.66"}, "action": "drop", "name": "blocked"})
	rows[fw.ZonePath] = append(rows[fw.ZonePath], map[string]any{"name": "MGMT", "interfaces": []string{"eth0"}, "management": []string{"ssh"}})
	rows[fw.PolicyPath] = []map[string]any{{"from": "LAN", "to": "WAN", "default-action": "accept"}}
	rows[fw.NATPath] = []map[string]any{{"family": "ipv4", "action": "dest-nat", "in-interface": "wan0", "protocol": []string{"udp"}, "dst-port": []string{"5060"},
		"to-addresses": "192.0.2.5", "companion-accept": true, "companion-from": "WAN", "companion-to": "LAN", "name": "sip"}}
	rows[fw.ManglePath] = []map[string]any{{"chain": "forward", "action": "change-dscp", "new-dscp": "af11", "name": "mark"}}
	kinds := map[string]int{}
	for _, c := range compile(t, rows).Chains {
		for _, r := range c.Rules {
			if !strings.Contains(r.Text, "ct status ! confirmed") {
				continue
			}
			for _, k := range []string{"rule:", "default-record", "management-log", "dnat-companion-record", "mangle:"} {
				if strings.Contains(r.Tag, k) {
					kinds[k]++
				}
			}
			if !strings.HasPrefix(r.Text, FirstPacket+" ") {
				t.Errorf("%s: the state isn't tested first: %s", r.Tag, r.Text)
			}
		}
	}
	for _, k := range []string{"rule:", "default-record", "management-log", "dnat-companion-record", "mangle:"} {
		if kinds[k] == 0 {
			t.Errorf("no %s record line was compiled, so none was checked", k)
		}
	}
}

// A-760: every rate-limited log statement is counted on both sides of its limit, so status can say
// what the limit kept out of the log: the pair's default, its invalid and untracked rows, a stateless
// pair's miss, a rule's log=yes on a stateful and a stateless pair, and unzoned traffic. Each line has
// a counter before the limit, and one after it and before the log. The control is that each kind was
// compiled, so none passed by being absent.
func TestALimitedLogIsCountedBothSides(t *testing.T) {
	rows := rule(map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"22"}, "name": "ssh", "log": true},
		map[string]any{"from": "WAN", "to": "LAN", "protocol": []string{"udp"}, "dst-port": []string{"53"}, "name": "dns", "log": true})
	rows[fw.PolicyPath] = []map[string]any{
		{"from": "LAN", "to": "WAN", "default-action": "drop", "log-default": true, "log-invalid": true},
		{"from": "WAN", "to": "LAN", "default-action": "drop", "tracking": "stateless"}}
	rows[fw.SetPath] = []map[string]any{{"log-unzoned-deny": true}}
	kinds := map[string]bool{}
	o := compile(t, rows)
	for _, c := range o.Chains {
		if strings.HasPrefix(c.Name, "rl_") {
			continue // read in its pair's chain, through flatRules (A-767)
		}
		for _, r := range flatRules(o, c) {
			if !strings.Contains(r.Text, "limit rate") || !strings.Contains(r.Text, "log ") || strings.Contains(r.Text, fmt.Sprintf("group %d ", LogGroup)) {
				continue
			}
			kind := r.Tag[strings.LastIndex(r.Tag, ":")+1:]
			kinds[kind] = true
			if kind == "log" {
				kinds[c.Name+" log"] = true // a stateful pair's rules, and a stateless pair's
			}
			seen := strings.Index(r.Text, ".log-seen\"")
			limit := strings.Index(r.Text, "limit rate")
			lines := strings.Index(r.Text, ".log-lines\"")
			log := strings.Index(r.Text, " log ")
			if seen < 0 || lines < 0 || !(seen < limit && limit < lines && lines < log) {
				t.Errorf("%s: not counted on both sides of its limit: %s", r.Tag, r.Text)
			}
		}
	}
	for _, k := range []string{"default-log", "invalid-log", "untracked-log", "stateless-miss-log", "pair_LAN.WAN log", "pair_WAN.LAN log", "unzoned-log"} {
		if !kinds[k] {
			t.Errorf("no %s line was compiled: %v", k, kinds)
		}
	}
}

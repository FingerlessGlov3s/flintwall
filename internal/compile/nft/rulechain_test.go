package nft

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// a767Configs are rule bases covering what a rule's lines can hold: records (accept, drop, reject,
// denied records off, record-connections=no), log=yes with its rate and prefix and a per-source budget,
// add-src-to-alias and add-dst-to-alias, timeout policies of one family, helpers, offload=no,
// counters=no, a rule of many services, both-directions (between two zones and within one), a
// limit and a quota (which keep their own lines), the connection log off, a stateless pair, and a
// source alias with a time.
func a767Configs() []struct {
	name string
	rows map[string][]map[string]any
} {
	r := func(extra ...map[string]any) map[string][]map[string]any {
		return map[string][]map[string]any{fw.ZonePath: zones(), fw.RulePath: extra,
			fw.AliasPath: {{"name": "seen", "type": "host"}, {"name": "admins", "type": "network", "entries": []string{"192.0.2.16/28", "2001:db8:a::/64"}}}}
	}
	type cfg = struct {
		name string
		rows map[string][]map[string]any
	}
	out := []cfg{
		{"verdicts", r(
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "acc"},
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"7"}, "action": "drop", "name": "drp"},
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"25"}, "action": "reject", "reject-with": "tcp-reset", "name": "rej"},
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"26"}, "record-connections": "no", "name": "quiet"},
			map[string]any{"from": "WAN", "to": "LAN", "protocol": []string{"tcp"}, "dst-port": []string{"22"}, "src-alias": "admins", "name": "fromadm"})},
		{"logs", r(
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "log": true, "name": "la"},
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"444"}, "log": true, "log-rate": "3/minute", "log-prefix": "own ", "action": "drop", "name": "ld"},
			map[string]any{"from": "LAN", "to": "WAN", "dst-service": []string{"web", "dns"}, "log": true, "name": "svcs"})},
		{"aliases", r(
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "add-src-to-alias": "seen", "alias-timeout": "1h", "name": "addsrc"},
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"444"}, "add-dst-to-alias": "seen", "action": "drop", "log": true, "name": "adddst"},
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"445"}, "add-src-to-alias": "seen", "family": "ipv6", "name": "add6"})},
		{"statements", r(
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"21"}, "helper": "f", "name": "ftp"},
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp", "udp"}, "ct-timeout-policy": []string{"short", "u6"}, "name": "tmo"},
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"5201"}, "offload": "no", "name": "nooff"},
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"5202"}, "counters": false, "name": "nocount"},
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"5203"}, "time": "mon 08:00-17:00", "name": "timed"})},
		{"both-directions", r(
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"500"}, "both-directions": true, "log": true, "name": "ike"},
			map[string]any{"from": "LAN", "to": "LAN", "protocol": []string{"tcp"}, "dst-port": []string{"445"}, "both-directions": true, "name": "smb"})},
		{"limits", r(
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"icmp"}, "limit": "10/second", "log": true, "name": "lim"},
			map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"80"}, "quota": 1000000, "name": "quo"})},
	}
	st := out[1]
	st.name = "logs, per-source budget"
	st.rows = r(st.rows[fw.RulePath]...)
	st.rows[fw.PolicyPath] = []map[string]any{{"from": "LAN", "to": "WAN", "default-action": "drop", "log-default": true, "log-default-per-source": "1/second"}}
	out = append(out, st)
	off := r(out[1].rows[fw.RulePath]...)
	off[fw.SetPath] = []map[string]any{{"connection-log": false}}
	out = append(out, cfg{"connection log off", off})
	nodeny := r(out[0].rows[fw.RulePath]...)
	nodeny[fw.SetPath] = []map[string]any{{"connection-log-denied": false}}
	out = append(out, cfg{"denied records off", nodeny})
	// Mangle rows (A-773): each chain, passthrough and not, the family splits, marks, a row of two
	// services, logged and not
	mg := r()
	mg[fw.ManglePath] = []map[string]any{
		{"chain": "forward", "action": "change-dscp", "new-dscp": "af11", "protocol": []string{"udp"}, "dst-port": []string{"9"}, "name": "dscp"},
		{"chain": "forward", "action": "change-dscp", "new-dscp": "ef", "dst-service": []string{"web", "dns"}, "passthrough": false, "name": "svc"},
		{"chain": "prerouting", "action": "mark-packet", "new-packet-mark": "p1", "protocol": []string{"tcp"}, "dst-port": []string{"22"}, "passthrough": false, "name": "mark"},
		{"chain": "prerouting", "action": "change-ttl", "new-ttl": "set:33", "family": "ipv4", "name": "ttl"},
		{"chain": "postrouting", "action": "change-hop-limit", "new-hop-limit": "decrement", "name": "hl"},
		{"chain": "input", "action": "mark-connection", "new-connection-mark": "c1", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "conn"},
		{"chain": "output", "action": "set-priority", "set-priority": 6, "protocol": []string{"udp"}, "name": "prio"},
	}
	out = append(out, cfg{"mangle", mg})
	mgOff := r()
	mgOff[fw.ManglePath] = mg[fw.ManglePath]
	mgOff[fw.SetPath] = []map[string]any{{"connection-log-mangle": false}}
	out = append(out, cfg{"mangle, not logged", mgOff})
	sl := r(map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "log": true, "track": "yes", "name": "sl"})
	sl[fw.PolicyPath] = []map[string]any{{"from": "LAN", "to": "WAN", "tracking": "stateless", "default-action": "drop"}}
	out = append(out, cfg{"stateless pair", sl})
	for i := range out {
		out[i].rows[fw.HelperPath] = []map[string]any{{"name": "f", "type": "ftp"}}
		out[i].rows[fw.TimeoutPath] = []map[string]any{{"name": "short", "protocol": "tcp", "tcp-established-timeout": 77}, {"name": "u6", "protocol": "udp", "l3proto": "ipv6", "udp-stream-timeout": 33}}
	}
	return out
}

var (
	reULID     = regexp.MustCompile(`01[0-9A-HJKMNP-TV-Z]{24}`)
	reHashName = regexp.MustCompile(`(ct[th]_[a-z0-9]+_[a-z0-9_]*?)_[0-9a-f]{8}\b`)
)

// a767Render is every pair chain as a packet meets it, through flatRules, written as the compiler
// before A-767 wrote its lines: a record's state first (A-758), and an alias line's family first.
// Row ids become r1, r2, ... in order of appearance, and hashed object names lose their hash, so a
// golden written by one compiler can be read against another's.
func a767Render(o *Output) string {
	var b strings.Builder
	for _, c := range o.Chains {
		// Pair chains, and the mangle chains that hold a row (an empty one isn't written, A-771)
		if !strings.HasPrefix(c.Name, "pair_") && !(strings.HasPrefix(c.Name, "mangle_") && len(c.Rules) > 0) {
			continue
		}
		b.WriteString("chain " + c.Name + "\n")
		for _, r := range flatRules(o, c) {
			t := r.Text
			for _, front := range []string{FirstPacket + " ", "ct state new ct status confirmed ", "ct state != new ", "meta nfproto ipv4 ", "meta nfproto ipv6 "} {
				if i := strings.Index(t, front); i > 0 {
					t = front + t[:i] + t[i+len(front):]
				}
			}
			// What's moved leaves a space twice; one a word apart is the same line to nft
			b.WriteString("  " + strings.Join(strings.Fields(t), " ") + "\n")
		}
	}
	ids := map[string]string{}
	s := reULID.ReplaceAllStringFunc(b.String(), func(id string) string {
		if _, ok := ids[id]; !ok {
			ids[id] = fmt.Sprintf("r%d", len(ids)+1)
		}
		return ids[id]
	})
	return reHashName.ReplaceAllString(s, "$1")
}

// A-767: a rule's record, log and alias lines moved into a chain of its own, behind one test of its
// match, change nothing a packet meets. Every pair chain of a rule base covering what a rule's lines
// can hold, read through flatRules, is what the compiler before A-767 wrote, kept in
// testdata/a767-golden.txt (written by that compiler, with A767_GOLDEN=write). The golden is the
// independent side: a line in another order, a missing or an extra statement fails it.
func TestARuleChainChangesNothingAPacketMeets(t *testing.T) {
	var b strings.Builder
	for _, c := range a767Configs() {
		b.WriteString("== " + c.name + "\n")
		b.WriteString(a767Render(compile(t, c.rows)))
	}
	got := b.String()
	const path = "testdata/a767-golden.txt"
	if os.Getenv("A767_GOLDEN") == "write" {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		gl, wl := strings.Split(got, "\n"), strings.Split(string(want), "\n")
		for i := 0; i < len(gl) || i < len(wl); i++ {
			var g, w string
			if i < len(gl) {
				g = gl[i]
			}
			if i < len(wl) {
				w = wl[i]
			}
			if g != w {
				t.Fatalf("line %d differs from the golden:\n got  %s\n want %s", i+1, g, w)
			}
		}
	}
}

// A-767: a new packet walking a pair's rules tests each rule's match once. The pair chain holds one
// line per expansion of a rule that has a record, a log or an alias line, and that line only goes to
// the rule's chain; nothing else in the pair chain carries the rule's tag. The control is a rule with a
// limit, which keeps its two lines in the pair chain, as its record has to be decided with its verdict.
func TestARuleMatchIsTestedOncePerPacket(t *testing.T) {
	for _, c := range a767Configs() {
		o := compile(t, c.rows)
		for _, ch := range o.Chains {
			if !strings.HasPrefix(ch.Name, "pair_") {
				continue
			}
			lines := map[string]int{}
			for _, r := range ch.Rules {
				if !strings.HasPrefix(r.Tag, "rule:") {
					continue
				}
				id := strings.Split(r.Tag, ":")[1]
				lines[id]++
				if strings.Contains(r.Text, " goto rl_") != strings.HasSuffix(r.Tag, ":match") {
					t.Errorf("%s: %s: a match line is a goto and only that: %s", c.name, ch.Name, r.Text)
				}
				if strings.HasSuffix(r.Tag, ":match") && !strings.Contains(r.Text, "goto "+RuleChain(id, pairOf(ch.Name), lineFamily(r.Text))) {
					t.Errorf("%s: %s: goes to another rule's chain: %s", c.name, ch.Name, r.Text)
				}
			}
			for id, n := range lines {
				if want := o.Expansions[id]; n != want && !strings.Contains(c.name, "limit") {
					// A stateless pair's or a limited rule's lines are their own, and a mirror
					// doubles a rule in a pair between one zone and itself
					if !strings.Contains(c.name, "stateless") && !strings.Contains(c.name, "both") {
						t.Errorf("%s: %s: rule %s has %d lines in the pair, %d expansions", c.name, ch.Name, id, n, want)
					}
				}
			}
		}
		if c.name == "limits" {
			lw := o.Chain("pair_LAN.WAN")
			var limited, match int
			for _, r := range lw.Rules {
				if strings.Contains(r.Text, "limit rate 10/second") && strings.HasPrefix(r.Tag, "rule:") {
					limited++
				}
				if strings.HasSuffix(r.Tag, ":match") {
					match++
				}
			}
			// The control: the limited rule's log, record-with-verdict and later-packets lines stay in
			// the pair; the quota rule, unlimited by rate but with a quota, keeps its own too.
			if limited < 2 || match != 0 {
				t.Errorf("limits: a limited rule went to a chain of its own (%d limited lines, %d goto lines):\n%s", limited, match, chain(t, o, "pair_LAN.WAN"))
			}
		}
	}
}

func pairOf(chain string) fw.Pair {
	from, to, _ := strings.Cut(strings.TrimPrefix(chain, "pair_"), ".")
	return fw.Pair{From: from, To: to}
}

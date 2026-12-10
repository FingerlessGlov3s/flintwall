package nft

import (
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A-771: a raw or mangle base chain with no rules isn't written, and one with a rule is; the nat
// chains and the three that decide everything always are. The controls are a mangle row in each of
// forward and prerouting, a raw-stage rule and a zone's rpf, which bring their chains back.
func TestAnEmptyHookIsNotWritten(t *testing.T) {
	has := func(o *Output) map[string]bool {
		m := map[string]bool{}
		for _, c := range o.Chains {
			m[c.Name] = true
		}
		return m
	}
	plain := has(compile(t, rule(map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"443"}, "name": "web"})))
	for n := range OptionalHooks {
		if plain[n] {
			t.Errorf("%s is written with nothing in it", n)
		}
	}
	for _, n := range []string{"input", "forward", "output", "nat_pre", "nat_post"} {
		if !plain[n] {
			t.Errorf("%s isn't written", n)
		}
	}
	rows := rule(map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "stage": "raw", "action": "drop", "name": "early"})
	rows[fw.ManglePath] = []map[string]any{
		{"chain": "forward", "action": "change-dscp", "new-dscp": "af11", "name": "f"},
		{"chain": "prerouting", "action": "change-dscp", "new-dscp": "af11", "name": "p"}}
	rows[fw.ZonePath] = append(rows[fw.ZonePath], map[string]any{"name": "Z9", "interfaces": []string{"z9"}, "rpf": "strict"})
	full := has(compile(t, rows))
	for _, n := range []string{"raw_pre", "mangle_fwd", "mangle_pre"} {
		if !full[n] {
			t.Errorf("%s has rules and isn't written", n)
		}
	}
}

// A-773: a logged mangle row's match goes to a chain of its own, and the row still stops or passes on
// as it did in place: a row that stops (accept, or return in the return path's chain of rows) is
// gone to, so its verdict ends what it ended before, and a passthrough row is jumped to, so the next
// row runs. Both with the return path's chain of rows and without. The flattened view can't tell a
// jump from a goto, so this reads the lines themselves.
func TestAMangleRowStopsAsItDidInPlace(t *testing.T) {
	rows := map[string][]map[string]any{fw.ZonePath: zones(), fw.ManglePath: {
		{"chain": "prerouting", "action": "change-dscp", "new-dscp": "af11", "protocol": []string{"udp"}, "dst-port": []string{"9"}, "passthrough": false, "name": "stop"},
		{"chain": "prerouting", "action": "change-dscp", "new-dscp": "ef", "protocol": []string{"udp"}, "dst-port": []string{"10"}, "name": "pass"}}}
	for _, ret := range []bool{false, true} {
		var o *Output
		if ret {
			o = compile(t, rows, func(in *Input) { in.Return = []ReturnPin{{Iface: "wan0", Slot: 1, Route: 0x1000}} })
		} else {
			o = compile(t, rows)
		}
		verbs := map[string]string{}
		ends := map[string]string{}
		for _, c := range o.Chains {
			for _, r := range c.Rules {
				if !strings.HasPrefix(r.Tag, "mangle:") {
					continue
				}
				switch {
				case strings.Contains(r.Text, "dport 9 goto mg_"), strings.Contains(r.Text, "dport 9 jump mg_"):
					verbs["stop"] = strings.Fields(r.Text[strings.Index(r.Text, "dport 9 ")+8:])[0]
				case strings.Contains(r.Text, "dport 10 goto mg_"), strings.Contains(r.Text, "dport 10 jump mg_"):
					verbs["pass"] = strings.Fields(r.Text[strings.Index(r.Text, "dport 10 ")+9:])[0]
				}
				if strings.HasPrefix(c.Name, "mg_") && !strings.HasSuffix(r.Tag, ":first") && !strings.HasSuffix(r.Tag, ":later") {
					text := reComment.ReplaceAllString(r.Text, "")
					w := strings.Fields(text)
					if strings.Contains(text, "dscp set af11") {
						ends["stop"] = w[len(w)-1]
					} else {
						ends["pass"] = w[len(w)-1]
					}
				}
			}
		}
		stopVerdict := "accept"
		if ret {
			stopVerdict = "return"
		}
		if verbs["stop"] != "goto" || verbs["pass"] != "jump" || ends["stop"] != stopVerdict || ends["pass"] != "ef" {
			t.Errorf("return path %v: the stopping row is %s to and ends %q, the passthrough row is %s to and ends %q", ret, verbs["stop"], ends["stop"], verbs["pass"], ends["pass"])
		}
	}
}

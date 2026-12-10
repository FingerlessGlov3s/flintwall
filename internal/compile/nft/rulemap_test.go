package nft

import (
	"fmt"
	"math/rand"
	"slices"
	"strconv"
	"strings"
	"testing"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A probe is a new packet's protocol, destination port and address.
type probe struct {
	proto string
	port  int
	daddr string
}

// ruleHolds is the independent side: whether a rule row, as written, matches a probe. Only the fields
// these rule bases use: protocol, dst-port (ports and ranges), dst-address, and a service's ports.
func ruleHolds(row map[string]any, services map[string][]string, p probe) bool {
	if protos, ok := row["protocol"].([]string); ok && !slices.Contains(protos, p.proto) {
		return false
	}
	inPorts := func(items []string, proto string) bool {
		for _, it := range items {
			pr, port, ok := strings.Cut(it, "/")
			if !ok {
				port, pr = it, proto
			}
			if pr != p.proto {
				continue
			}
			a, b, isRange := strings.Cut(port, "-")
			lo, _ := strconv.Atoi(a)
			hi := lo
			if isRange {
				hi, _ = strconv.Atoi(b)
			}
			if p.port >= lo && p.port <= hi {
				return true
			}
		}
		return false
	}
	if ports, ok := row["dst-port"].([]string); ok && !inPorts(ports, p.proto) {
		return false
	}
	if svcs, ok := row["dst-service"].([]string); ok {
		hit := false
		for _, s := range svcs {
			hit = hit || inPorts(services[s], "")
		}
		if !hit {
			return false
		}
	}
	if a, ok := row["dst-address"].([]string); ok && !slices.Contains(a, p.daddr) {
		return false
	}
	return true
}

// chainVerdict is what a rule chain decides, by the rule its verdict line names.
func chainVerdict(o *Output, name string) string {
	ch := o.Chain(name)
	if ch == nil {
		return "missing chain " + name
	}
	last := ch.Rules[len(ch.Rules)-1]
	return strings.Split(last.Tag, ":")[1]
}

// lineHolds reads a pair chain's own line for a probe: a rule map's elements, or a rule line's
// protocol, port and address words. It knows only what these rule bases compile to.
func lineHolds(t *testing.T, o *Output, text string, p probe) bool {
	t.Helper()
	w := strings.Fields(text)
	words := func(i int) ([]string, int) {
		if w[i] != "{" {
			return []string{w[i]}, i + 1
		}
		var out []string
		for i++; w[i] != "}"; i++ {
			out = append(out, strings.TrimSuffix(w[i], ","))
		}
		return out, i + 1
	}
	inPort := func(items []string) bool {
		for _, it := range items {
			a, b, isRange := strings.Cut(it, "-")
			lo, _ := strconv.Atoi(a)
			hi := lo
			if isRange {
				hi, _ = strconv.Atoi(b)
			}
			if p.port >= lo && p.port <= hi {
				return true
			}
		}
		return false
	}
	for i := 0; i < len(w); {
		switch {
		case w[i] == "meta" && w[i+1] == "l4proto" && w[i+2] == "." && i+5 < len(w) && strings.HasPrefix(w[i+5], "@"):
			// meta l4proto . th dport @svc_x
			var set *Set
			for j := range o.Sets {
				if o.Sets[j].Name == strings.TrimPrefix(w[i+5], "@") {
					set = &o.Sets[j]
				}
			}
			if set == nil {
				t.Fatalf("no set %s", w[i+5])
			}
			hit := false
			for _, el := range set.Elements {
				pr, port, _ := strings.Cut(el, " . ")
				hit = hit || pr == p.proto && inPort([]string{port})
			}
			if !hit {
				return false
			}
			i += 6
		case w[i] == "meta" && w[i+1] == "l4proto":
			items, next := words(i + 2)
			if !slices.Contains(items, p.proto) {
				return false
			}
			i = next
		case w[i] == "th" && w[i+1] == "dport":
			items, next := words(i + 2)
			if !inPort(items) {
				return false
			}
			i = next
		case w[i] == "ip" && w[i+1] == "daddr":
			items, next := words(i + 2)
			if !slices.Contains(items, p.daddr) {
				return false
			}
			i = next
		case w[i] == "meta" && w[i+1] == "nfproto":
			if w[i+2] != "ipv4" {
				return false
			}
			i += 3
		case w[i] == "goto":
			return true
		default:
			t.Fatalf("a word this test can't read: %q in %s", w[i], text)
		}
	}
	return true
}

// walk is what the compiled pair chain does with a new packet: its rule lines and rule maps in order,
// to the rule whose chain it goes to, or the default.
func walk(t *testing.T, o *Output, p probe) string {
	t.Helper()
	for _, r := range o.Chain("pair_LAN.WAN").Rules {
		text := reComment.ReplaceAllString(r.Text, "")
		switch {
		case strings.HasPrefix(r.Tag, "rule-map:"):
			body := text[strings.Index(text, "{ ")+2 : strings.LastIndex(text, " }")]
			for _, el := range strings.Split(body, ", ") {
				key, target, _ := strings.Cut(el, " : goto ")
				pr, port, _ := strings.Cut(key, " . ")
				a, b, isRange := strings.Cut(port, "-")
				lo, _ := strconv.Atoi(a)
				hi := lo
				if isRange {
					hi, _ = strconv.Atoi(b)
				}
				if pr == p.proto && p.port >= lo && p.port <= hi {
					return chainVerdict(o, target)
				}
			}
		case strings.HasSuffix(r.Tag, ":match"):
			if lineHolds(t, o, text, p) {
				return chainVerdict(o, text[strings.LastIndex(text, "goto ")+5:])
			}
		case strings.HasPrefix(r.Tag, "rule:"):
			// A line of a rule that isn't in a chain of its own: its match is its words up to the
			// first statement
			m := text
			for _, stmt := range []string{" counter", " accept", " drop", " reject"} {
				if i := strings.Index(m, stmt); i >= 0 {
					m = m[:i]
				}
			}
			if lineHolds(t, o, m+" goto", p) {
				return strings.Split(r.Tag, ":")[1]
			}
		case r.Tag == "implicit:default":
			return "default"
		}
	}
	return "fell off the chain"
}

// A-769: a run of rules matching on protocol and destination port alone is one verdict map, and a new
// packet still takes the first rule that matches it. Random rule bases, with ports and ranges that
// overlap, both protocols, a service of its own, and rules on an address that break a run; the
// expected rule for each protocol, port and address is the first row, as written, that holds it,
// worked out from the rows alone; the compiled chain, maps included, is walked for each. The controls:
// most bases have a map (one whose address rules break every run has none), and the probes reach
// the default in each.
func TestARuleMapIsTheFirstMatch(t *testing.T) {
	rng := rand.New(rand.NewSource(767))
	withMaps := 0
	services := map[string][]string{"svc1": {"tcp/8-12", "udp/40"}, "svc2": {"tcp/30", "tcp/31", "udp/3-5"}}
	for round := 0; round < 40; round++ {
		n := 4 + rng.Intn(30)
		var rows []map[string]any
		for i := 0; i < n; i++ {
			row := map[string]any{"from": "LAN", "to": "WAN", "name": fmt.Sprintf("r%d", i)}
			switch rng.Intn(10) {
			case 0:
				row["dst-address"] = []string{"198.51.100.7"}
				row["protocol"] = []string{"tcp"}
			case 1:
				row["dst-service"] = []string{[]string{"svc1", "svc2"}[rng.Intn(2)]}
			default:
				row["protocol"] = [][]string{{"tcp"}, {"udp"}, {"tcp", "udp"}}[rng.Intn(3)]
				var ports []string
				for k := 0; k <= rng.Intn(3); k++ {
					lo := rng.Intn(60)
					if rng.Intn(3) == 0 {
						ports = append(ports, fmt.Sprintf("%d-%d", lo, lo+rng.Intn(8)))
					} else {
						ports = append(ports, strconv.Itoa(lo))
					}
				}
				row["dst-port"] = ports
			}
			row["action"] = []string{"accept", "drop", "reject"}[rng.Intn(3)]
			rows = append(rows, row)
		}
		cfg := map[string][]map[string]any{fw.ZonePath: zones(), fw.RulePath: rows}
		// A service with ports on both protocols is a group of two: svc1 is svc1t and svc1u
		cfg[fw.ServicePath] = []map[string]any{{"name": "svc1t", "protocol": []string{"tcp"}, "dst-port": []string{"8-12"}}, {"name": "svc1u", "protocol": []string{"udp"}, "dst-port": []string{"40"}},
			{"name": "svc1", "members": []string{"svc1t", "svc1u"}},
			{"name": "svc2t", "protocol": []string{"tcp"}, "dst-port": []string{"30", "31"}}, {"name": "svc2u", "protocol": []string{"udp"}, "dst-port": []string{"3-5"}},
			{"name": "svc2", "members": []string{"svc2t", "svc2u"}}}
		cfg[fw.PolicyPath] = []map[string]any{{"from": "LAN", "to": "WAN", "default-action": "drop"}}
		o := compile(t, cfg)
		maps := 0
		for _, r := range o.Chain("pair_LAN.WAN").Rules {
			if strings.HasPrefix(r.Tag, "rule-map:") {
				maps++
				disjoint(t, r.Text)
			}
		}
		if maps > 0 {
			withMaps++
		}
		reached := map[string]bool{}
		for _, proto := range []string{"tcp", "udp"} {
			for port := 0; port <= 70; port++ {
				for _, daddr := range []string{"198.51.100.7", "198.51.100.8"} {
					p := probe{proto, port, daddr}
					want := "default"
					for _, row := range rows {
						if ruleHolds(row, services, p) {
							want = row["name"].(string)
							break
						}
					}
					got := walk(t, o, p)
					if got != "default" {
						got = nameOf(o, got)
					}
					if got != want {
						t.Fatalf("round %d: %s %d to %s took %s, the first rule that holds it is %s:\n%s", round, proto, port, daddr, got, want, chain(t, o, "pair_LAN.WAN"))
					}
					reached[want] = true
				}
			}
		}
		if !reached["default"] {
			t.Errorf("round %d: no probe reached the default", round)
		}
	}
	// A base whose address rules break every run has no map, and is the walk checked as it was.
	if withMaps < 30 {
		t.Errorf("only %d of 40 bases had a rule map, so the maps were hardly checked", withMaps)
	}
}

// nameOf is a rule's name from its id, through the record prefix or counter its chain holds.
func nameOf(o *Output, id string) string {
	for _, m := range o.Log {
		if m.RowID == id {
			return m.Name
		}
	}
	return id
}

// A-769's map holds what a protocol and port can reach: an element a line shares with an earlier line
// in the run goes to the earlier one only. The control is a port no line holds, which isn't in it.
func TestARuleMapGivesSharedPortsToTheFirst(t *testing.T) {
	rows := rule(
		map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"10-20"}, "name": "a"},
		map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{"15"}, "action": "drop", "name": "b"},
		map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp", "udp"}, "dst-port": []string{"5-25"}, "action": "reject", "name": "c"},
		map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"udp"}, "dst-port": []string{"53"}, "name": "d"})
	o := compile(t, rows)
	var m string
	for _, r := range o.Chain("pair_LAN.WAN").Rules {
		if strings.HasPrefix(r.Tag, "rule-map:") {
			m = r.Text
		}
	}
	if m == "" {
		t.Fatalf("no map:\n%s", chain(t, o, "pair_LAN.WAN"))
	}
	byName := map[string]string{}
	for _, c := range o.Chains {
		if strings.HasPrefix(c.Name, "rl_") {
			byName[nameOf(o, chainVerdict(o, c.Name))] = c.Name
		}
	}
	for _, want := range []string{
		"tcp . 10-20 : goto " + byName["a"],
		"tcp . 5-9 : goto " + byName["c"], "tcp . 21-25 : goto " + byName["c"], "udp . 5-25 : goto " + byName["c"],
		"udp . 53 : goto " + byName["d"],
	} {
		if !strings.Contains(m, want) {
			t.Errorf("no %q in %s", want, m)
		}
	}
	if strings.Contains(m, byName["b"]) || strings.Contains(m, "tcp . 15 ") || strings.Contains(m, "udp . 54") {
		t.Errorf("b can't be reached, and 54 is no line's: %s", m)
	}
}

// disjoint fails a map whose elements overlap on a protocol, which nft refuses to load.
func disjoint(t *testing.T, text string) {
	t.Helper()
	text = reComment.ReplaceAllString(text, "")
	body := text[strings.Index(text, "{ ")+2 : strings.LastIndex(text, " }")]
	seen := map[string][][2]int{}
	for _, el := range strings.Split(body, ", ") {
		key, _, _ := strings.Cut(el, " : ")
		pr, port, _ := strings.Cut(key, " . ")
		a, b, isRange := strings.Cut(port, "-")
		lo, _ := strconv.Atoi(a)
		hi := lo
		if isRange {
			hi, _ = strconv.Atoi(b)
		}
		for _, r := range seen[pr] {
			if lo <= r[1] && hi >= r[0] {
				t.Fatalf("%s %d-%d overlaps %d-%d in %s", pr, lo, hi, r[0], r[1], text)
			}
		}
		seen[pr] = append(seen[pr], [2]int{lo, hi})
	}
}

// Only a match on protocol and destination port goes into a rule map (A-769): a service an owner sets
// the ports of (it changes without a compile), a port with a time, and a port with a source port each
// stay a line of their own and break the run, which leaves runs of three and two, too short for a map.
// The control is the same base with that rule on a plain port, which is one map of six.
func TestARuleMapHoldsOnlyPorts(t *testing.T) {
	for _, c := range []struct {
		name  string
		row   map[string]any
		owned bool
	}{
		{"an owned service", map[string]any{"dst-service": []string{"app"}}, true},
		{"a time", map[string]any{"protocol": []string{"tcp"}, "dst-port": []string{"103"}, "time": "mon 08:00-17:00"}, false},
		{"a source port", map[string]any{"protocol": []string{"tcp"}, "dst-port": []string{"103"}, "src-port": []string{"1000"}}, false},
		{"a plain port (the control)", map[string]any{"dst-service": []string{"app"}}, false},
	} {
		svc := map[string]any{"name": "app", "protocol": []string{"tcp"}, "dst-port": []string{"7000"}}
		if c.owned {
			svc["owner"] = "addon:app"
		}
		var rows []map[string]any
		for i := 0; i < 6; i++ {
			row := map[string]any{"from": "LAN", "to": "WAN", "protocol": []string{"tcp"}, "dst-port": []string{strconv.Itoa(100 + i)}, "name": fmt.Sprintf("r%d", i)}
			if i == 3 {
				row = map[string]any{"from": "LAN", "to": "WAN", "name": "odd"}
				for k, v := range c.row {
					row[k] = v
				}
			}
			rows = append(rows, row)
		}
		cfg := rule(rows...)
		cfg[fw.ServicePath] = []map[string]any{svc}
		o := compile(t, cfg)
		var maps, lines int
		for _, r := range o.Chain("pair_LAN.WAN").Rules {
			if strings.HasPrefix(r.Tag, "rule-map:") {
				maps++
			} else if strings.HasPrefix(r.Tag, "rule:") {
				lines++
			}
		}
		want := [2]int{0, 6}
		if strings.Contains(c.name, "control") {
			want = [2]int{1, 0}
		}
		if [2]int{maps, lines} != want {
			t.Errorf("%s: %d maps and %d rule lines, want %v:\n%s", c.name, maps, lines, want, chain(t, o, "pair_LAN.WAN"))
		}
	}
}

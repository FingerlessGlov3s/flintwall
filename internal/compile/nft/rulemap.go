package nft

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// RuleMapMin is the shortest run of rules a rule map takes the place of (A-769). Below it the lines
// cost about what one map lookup does.
const RuleMapMin = 4

// portElem is one protocol and port range a rule's match holds.
type portElem struct {
	proto  string
	lo, hi int
}

var (
	// What a rule with a protocol and destination ports and nothing else compiles to: "meta l4proto
	// tcp th dport 443", "meta l4proto { tcp, udp } th dport { 53, 853 }", with ranges as "a-b"
	reLiteralPorts = regexp.MustCompile(`^meta l4proto (\w+|\{ \w+(?:, \w+)* \}) th dport ([0-9]+(?:-[0-9]+)?|\{ [0-9]+(?:-[0-9]+)?(?:, [0-9]+(?:-[0-9]+)?)* \})$`)
	// and one service's set, "meta l4proto . th dport @svc_web"
	reServicePorts = regexp.MustCompile(`^meta l4proto \. th dport @(svc_[A-Za-z0-9_-]+)$`)
	mapProtos      = []string{"tcp", "udp", "sctp", "dccp", "udplite"}
)

// portMatch reads a line's match as protocol and destination port pairs, when that's all it is: the
// whole text, nothing else, and a service set only if the compiler holds all of its elements. Anything
// else isn't a port match, and stays a line of its own.
func (c *compiler) portMatch(text string) ([]portElem, bool) {
	if m := reServicePorts.FindStringSubmatch(text); m != nil {
		set, ok := c.sets[m[1]]
		if !ok || !c.staticSvc[m[1]] || len(set.Elements) == 0 {
			return nil, false
		}
		var out []portElem
		for _, el := range set.Elements {
			proto, port, ok := strings.Cut(el, " . ")
			if !ok {
				return nil, false
			}
			e, ok := portRange(proto, port)
			if !ok {
				return nil, false
			}
			out = append(out, e)
		}
		return out, true
	}
	m := reLiteralPorts.FindStringSubmatch(text)
	if m == nil {
		return nil, false
	}
	var out []portElem
	for _, proto := range listItems(m[1]) {
		for _, port := range listItems(m[2]) {
			e, ok := portRange(proto, port)
			if !ok {
				return nil, false
			}
			out = append(out, e)
		}
	}
	return out, true
}

func listItems(s string) []string {
	s = strings.TrimSuffix(strings.TrimPrefix(s, "{ "), " }")
	return strings.Split(s, ", ")
}

func portRange(proto, port string) (portElem, bool) {
	if !slices.Contains(mapProtos, proto) {
		return portElem{}, false
	}
	a, b, isRange := strings.Cut(port, "-")
	lo, err := strconv.Atoi(a)
	if err != nil || lo < 0 || lo > 65535 {
		return portElem{}, false
	}
	hi := lo
	if isRange {
		if hi, err = strconv.Atoi(b); err != nil || hi < lo || hi > 65535 {
			return portElem{}, false
		}
	}
	return portElem{proto, lo, hi}, true
}

// foldRuleMaps puts each run of at least RuleMapMin rule lines in a pair chain that match on protocol
// and destination port alone, and go to their rule's chain (A-767), into one verdict map: one lookup in
// place of a walk. A packet takes the first rule that matches it, so each protocol and port goes to
// the first line in the run that holds it, and what a later line shares with an earlier one is left
// out of the later one's elements, as it could never be reached there. What no line in the run
// holds finds nothing in the map, and goes on to the line after the run, as it would have.
func (c *compiler) foldRuleMaps(ch *Chain) {
	var out []Rule
	var run []Rule
	var runElems [][]portElem
	flush := func() {
		if len(run) >= RuleMapMin {
			out = append(out, c.ruleMap(run, runElems))
		} else {
			out = append(out, run...)
		}
		run, runElems = nil, nil
	}
	for _, r := range ch.Rules {
		if match, _, ok := matchLine(r); ok {
			if elems, ok := c.portMatch(match); ok {
				run = append(run, r)
				runElems = append(runElems, elems)
				continue
			}
		}
		flush()
		out = append(out, r)
	}
	flush()
	ch.Rules = out
}

// matchLine splits a rule's match line, "<match> goto <rule chain>", into its two parts.
func matchLine(r Rule) (match, target string, ok bool) {
	if !strings.HasSuffix(r.Tag, ":match") {
		return "", "", false
	}
	i := strings.LastIndex(r.Text, " goto rl_")
	if i < 0 {
		return "", "", false
	}
	f := strings.Fields(r.Text[i+len(" goto "):])
	if len(f) == 0 {
		return "", "", false
	}
	return r.Text[:i], f[0], true
}

// ruleMap is one line for a run of port rules: each protocol and port range to the chain of the first
// line that holds it.
func (c *compiler) ruleMap(run []Rule, elems [][]portElem) Rule {
	covered := map[string][][2]int{} // by protocol, what earlier lines took
	var items []string
	for i, r := range run {
		_, target, _ := matchLine(r)
		for _, e := range elems[i] {
			for _, piece := range subtract([2]int{e.lo, e.hi}, covered[e.proto]) {
				p := strconv.Itoa(piece[0])
				if piece[1] != piece[0] {
					p += "-" + strconv.Itoa(piece[1])
				}
				items = append(items, fmt.Sprintf("%s . %s : goto %s", e.proto, p, target))
				covered[e.proto] = append(covered[e.proto], piece)
			}
		}
	}
	first, last := strings.Split(run[0].Tag, ":"), strings.Split(run[len(run)-1].Tag, ":")
	tag := "rule-map:" + first[1] + ":" + last[1]
	// Never empty: nothing comes before the run's first line, so all of its elements are there.
	text := "meta l4proto . th dport vmap { " + strings.Join(items, ", ") + " }"
	r := Rule{Folded: append([]Rule(nil), run...)}
	r.Text = text + " comment " + strconv.Quote(tag)
	r.Tag = tag
	return r
}

// subtract is what of [lo, hi] none of the ranges in taken covers, as ranges in order.
func subtract(r [2]int, taken [][2]int) [][2]int {
	out := [][2]int{r}
	for _, t := range taken {
		var next [][2]int
		for _, o := range out {
			if t[1] < o[0] || t[0] > o[1] {
				next = append(next, o)
				continue
			}
			if o[0] < t[0] {
				next = append(next, [2]int{o[0], t[0] - 1})
			}
			if o[1] > t[1] {
				next = append(next, [2]int{t[1] + 1, o[1]})
			}
		}
		out = next
	}
	return out
}

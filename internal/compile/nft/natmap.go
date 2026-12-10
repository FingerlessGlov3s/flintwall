package nft

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Port forwards as maps (A-819). A dest-nat row on an interface, a protocol and destination ports and
// nothing else is a line in nat_pre, and its companion accept two in its pair's chain (the record
// and the accept, each with the whole match), so a new connection walked every forward ahead of its
// own, three times over: through the last of 250 forwards, 84 to 100 µs of the router's CPU against
// 36 for one, and 12 µs on every other new connection, which walks nat_pre too. A run of at least
// RuleMapMin such rows is one verdict map instead, keyed on what they match, to a chain of each row's
// own holding its lines, as a run of port rules is (A-769): one lookup, wherever the row is. The
// companions' map is keyed on the label each row's translation sets (A-820), not on what it matched.

// foldable is what a line of a foldable row needs to be put in a map: which map it can join, the
// row's chain and its lines there, and the map's elements for it.
type foldable struct {
	key    string // runs fold only with the same key: nat_pre's, or a pair's companions
	group  string // which of the run's maps it goes in: a companion's family, as its address is one
	prefix string // the map line ahead of its key expression, such as "ct status dnat meta nfproto ipv4"
	expr   string // the key expression
	chain  string // the row's own chain
	verb   string // goto unless set: jump where the row's chain can let a packet go on
	body   []string
	elems  []foldElem
}

// foldElem is one element's key: fixed parts and one port range, at its place among them, or a key
// of one row's alone (exact), which no other row's can overlap.
type foldElem struct {
	before, after []string
	lo, hi        int
	exact         string
}

var (
	// What a dest-nat row with an interface, protocols and destination ports alone matches, as
	// expand writes it: `meta nfproto ipv4 iifname "eth2" tcp dport 20000`, or with several
	// protocols `meta l4proto { tcp, udp } th dport { 53, 853 }`
	reNATMatch   = regexp.MustCompile(`^meta nfproto (ipv4|ipv6) iifname "([^"\\]+)" (?:(tcp|udp|sctp|dccp|udplite) dport|meta l4proto (\w+|\{ \w+(?:, \w+)* \}) th dport) ([0-9]+(?:-[0-9]+)?|\{ [0-9]+(?:-[0-9]+)?(?:, [0-9]+(?:-[0-9]+)?)* \})$`)
	reChainChars = regexp.MustCompile(`[^A-Za-z0-9_]`)
)

// natFoldable says how a dest-nat row's line folds, if it does: match is its expansion's text, and
// stmt what it does (counter, log, the translation).
func natFoldable(id string, fam int, match, stmt string) *foldable {
	m := reNATMatch.FindStringSubmatch(match)
	if m == nil {
		return nil
	}
	protos := []string{m[3]}
	if m[3] == "" {
		protos = listItems(m[4])
	}
	f := &foldable{key: "nat", expr: "meta nfproto . iifname . meta l4proto . th dport", chain: "nr_" + reChainChars.ReplaceAllString(id, "_") + "_" + strconv.Itoa(fam)}
	// The translation needs to know the protocol where it names a port
	f.body = []string{"meta l4proto " + setText(protos) + " " + stmt}
	for _, proto := range protos {
		if !mapProto(proto) {
			return nil
		}
		for _, port := range listItems(m[5]) {
			e, ok := portRange(proto, port)
			if !ok {
				return nil
			}
			f.elems = append(f.elems, foldElem{before: []string{m[1], strconv.Quote(m[2]), proto}, lo: e.lo, hi: e.hi})
		}
	}
	return f
}

func mapProto(p string) bool {
	for _, q := range mapProtos {
		if q == p {
			return true
		}
	}
	return false
}

// companionFoldable is a companion row's fold, when its NAT row is a forward to one address on an
// interface, protocols and destination ports, and nothing else: the row's record and accept lines
// in a chain of its own, keyed on the row's label (A-820), which its translation set, so it says
// which row translated the connection, and with it the address, protocol and port before
// translation. The interface, which a packet can change, is checked in the row's chain, which is
// jumped to, so a packet on another interface goes on to the line after the map.
func companionFoldable(pairChain, id string, fam int, to, iface, label string, protos, ports []string, lines []string) *foldable {
	a, err := netip.ParseAddr(to)
	if err != nil || iface == "" || label == "" || len(protos) == 0 || len(ports) == 0 {
		return nil
	}
	if a.Is4() != (fam == 4) {
		return nil
	}
	for _, proto := range protos {
		if !mapProto(proto) {
			return nil
		}
		for _, port := range ports {
			if _, ok := portRange(proto, port); !ok {
				return nil
			}
		}
	}
	body := make([]string, len(lines))
	for i, l := range lines {
		body[i] = "iifname " + strconv.Quote(iface) + " " + l
	}
	return &foldable{
		key:    pairChain + ":companion",
		group:  "label",
		prefix: "ct status dnat",
		expr:   "ct label",
		verb:   "jump",
		chain:  "nc_" + reChainChars.ReplaceAllString(id, "_"),
		body:   body,
		elems:  []foldElem{{exact: label}},
	}
}

// foldKeyed puts each run of at least RuleMapMin rows' foldable lines, all of one key, into one
// verdict map, and their lines into chains of their own. A packet takes the first row that matches
// it, so what a later row shares with an earlier one is left out of the later one's elements, as it
// could never be reached there; what no row holds finds nothing, and goes on to the line after the
// run, as it would have. A run shorter than that stays as it was.
func (c *compiler) foldKeyed(ch *Chain) {
	var out, run []Rule
	flush := func() {
		var rows []*foldable
		for _, r := range run {
			if len(rows) == 0 || rows[len(rows)-1] != r.fold {
				rows = append(rows, r.fold)
			}
		}
		if len(rows) < RuleMapMin {
			out = append(out, run...)
			run = nil
			return
		}
		// One map a group, in the order each first appears: a packet is of one family, so which
		// family's map comes first changes nothing
		var groups []string
		byGroup := map[string][]*foldable{}
		for _, f := range rows {
			if _, ok := byGroup[f.group]; !ok {
				groups = append(groups, f.group)
			}
			byGroup[f.group] = append(byGroup[f.group], f)
		}
		for _, g := range groups {
			covered := map[string][][2]int{}
			var items []string
			for _, f := range byGroup[g] {
				target := c.chain(f.chain, "")
				for _, l := range f.body {
					target.Rules = append(target.Rules, Rule{Text: l + " comment " + strconv.Quote("fold:"+f.chain), Tag: "fold:" + f.chain})
				}
				verb := f.verb
				if verb == "" {
					verb = "goto"
				}
				for _, e := range f.elems {
					if e.exact != "" {
						items = append(items, fmt.Sprintf("%s : %s %s", e.exact, verb, f.chain))
						continue
					}
					k := strings.Join(e.before, " . ") + " / " + strings.Join(e.after, " . ")
					for _, piece := range subtract([2]int{e.lo, e.hi}, covered[k]) {
						p := strconv.Itoa(piece[0])
						if piece[1] != piece[0] {
							p += "-" + strconv.Itoa(piece[1])
						}
						parts := append(append(append([]string{}, e.before...), p), e.after...)
						items = append(items, fmt.Sprintf("%s : %s %s", strings.Join(parts, " . "), verb, f.chain))
						covered[k] = append(covered[k], piece)
					}
				}
			}
			first, last := byGroup[g][0], byGroup[g][len(byGroup[g])-1]
			tag := "fold-map:" + first.chain + ":" + last.chain
			if len(tag) > 120 {
				tag = tag[:120]
			}
			text := strings.TrimSpace(first.prefix+" "+first.expr) + " vmap { " + strings.Join(items, ", ") + " }"
			var folded []Rule
			for _, r := range run {
				if r.fold.group == g {
					folded = append(folded, r)
				}
			}
			out = append(out, Rule{Text: text + " comment " + strconv.Quote(tag), Tag: tag, Folded: folded})
		}
		run = nil
	}
	for _, r := range ch.Rules {
		if r.fold != nil && (len(run) == 0 || run[0].fold.key == r.fold.key) {
			run = append(run, r)
			continue
		}
		flush()
		if r.fold != nil {
			run = append(run, r)
			continue
		}
		out = append(out, r)
	}
	flush()
	ch.Rules = out
}

package firewall

import (
	"fmt"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// Where a match can be true (A-4760). A match a row offers but the place it compiles into can never see
// true is a row that silently never matches, which for a drop is a deny that never happens; a match that
// is always true there says something it doesn't do. Each is refused where the row says enough to know it
// (a form condition, or the object's own check), and the evidence for each is a lab case of
// TestWhereAMatchCanBeTrue (test/net/reach_linux_test.go), named in Evidence, which installs the
// compiler's own match text where the row would sit and counts what the kernel lets reach it.
//
// The contexts a row compiles into:
//
//   - a rule: a stateful pair between zones (forward), to the box (input) or from it (output), after the
//     pair's implicit rows: the established accept (pinned to the pair unless established-pin=no), the
//     invalid drop and the untracked drop; or a stateless pair, where every packet a rule sees is untracked;
//     or raw priority, for a track= rule or stage=raw, ahead of connection tracking.
//   - a NAT row: prerouting at dstnat priority (dest-nat, redirect, netmap of a destination), or
//     postrouting at srcnat priority (source-nat, masquerade, netmap of a source); no-nat is in both. The
//     kernel runs a NAT chain only for a connection's first packet, never for one it calls invalid or
//     untracked, and never again once the connection has its translation.
//   - a mangle row: its chain, each at mangle priority after connection tracking, but raw-prerouting,
//     ahead of it and of the stateless classifier.

// Contexts, as the table below names them.
const (
	CtxForward   = "forward"   // a rule in a stateful pair between zones
	CtxInput     = "input"     // a rule in a stateful pair to self
	CtxOutput    = "output"    // a rule in a stateful pair from self
	CtxStateless = "stateless" // a rule in a stateless pair
	CtxRaw       = "raw"       // a track= rule, or stage=raw
	CtxPre       = "prerouting"
	CtxPost      = "postrouting"
)

// Reach is where one match field, or one value of it, can be true on one object. A field with no entry
// of its own is true wherever the packet carries what it matches (Anywhere).
type Reach struct {
	Field string
	// Value is one value of the field, or empty for the field as a whole.
	Value string
	// Never are the contexts where it can never be true, and Always those where it always is.
	Never, Always []string
	// Pair says that in a stateful pair whether it can be true depends on the pair's own implicit rows:
	// PairEst (established-pin and implicit-established, both ways), PairReply (the reverse pair's),
	// PairInvalid (implicit-invalid-drop), PairUntracked (a track=no rule below it) or PairNew (always
	// true when nothing but new connections reaches the rules).
	Pair string
	// Why says it in words; Evidence names the lab case.
	Why, Evidence string
}

// What a stateful pair's implicit rows leave for its rules to see.
const (
	PairEst       = "established"
	PairReply     = "reply"
	PairInvalid   = "invalid"
	PairUntracked = "untracked"
	PairNew       = "new"
	PairOriginal  = "original"
)

// statefulFields are the fields that read a connection (StatefulMatches, with connection-state).
var statefulFields = []string{"port-map", "connection-mark", "connection-nat-state", "orig-dst-address", "orig-src-address", "connection-bytes", "connection-direction", "connection-limit", "connection-type", "connection-state"}

// Reachability is the table, for /firewall/rule, /firewall/nat and /firewall/mangle. TestReachTableCoversEveryMatch
// (reach_test.go) holds every match field of each object to an entry here or in Anywhere, and every Never and
// Always to the core refusing it.
var Reachability = map[string][]Reach{
	RulePath: {
		{Field: "in-interface", Never: []string{CtxOutput}, Why: "the box's own traffic arrives on no interface", Evidence: "rule/output/in-interface"},
		{Field: "out-interface", Never: []string{CtxInput, CtxRaw}, Why: "traffic to the box leaves by no interface, and raw priority is ahead of routing", Evidence: "rule/input (by reading: the input hook has no output interface)"},
		{Field: "owner-user", Never: []string{CtxForward, CtxInput, CtxStateless, CtxRaw}, Why: "only the box's own traffic has a local socket", Evidence: "rule/output/owner-user, mangle/forward/owner-user"},
		{Field: "src-mac-address", Never: []string{CtxOutput}, Why: "the box's own packets have no link-layer header yet", Evidence: "rule/output/src-mac-address"},
		{Field: "packet-type", Never: []string{CtxOutput}, Why: "the box's own packets are all host: broadcast, multicast and other never match, and host always does", Evidence: "rule/output/packet-type"},
		{Field: "connection-nat-state", Value: "srcnat", Never: []string{CtxInput, CtxStateless, CtxRaw}, Pair: PairEst, Why: "source NAT is applied in postrouting, after the rules: a connection's first packet never has it, and a later one reaches the rules only when the established accept lets it through (a flow that moved to another pair, or implicit-established off); traffic to the box is never source-translated", Evidence: "rule/forward/moved, rule/input/srcnat"},
		{Field: "connection-nat-state", Value: "dstnat", Never: []string{CtxStateless, CtxRaw}, Why: "destination NAT runs in prerouting, ahead of the rules, so a translated connection's first packet has it", Evidence: "rule/input/dstnat"},
		{Field: "connection-state", Value: "new", Never: []string{CtxStateless, CtxRaw}, Pair: PairNew, Why: "a connection's first packet; always true when no established, invalid or untracked packet can reach the rules", Evidence: "rule/forward/new"},
		{Field: "connection-state", Value: "established", Never: []string{CtxStateless, CtxRaw}, Pair: PairEst, Why: "the established accept takes every established packet of a connection that started in this pair, so the rules see one only for a flow that moved here from another pair (established-pin) or with implicit-established off", Evidence: "rule/forward/moved, rule/forward/pin-off, rule/forward/implicit-off"},
		{Field: "connection-state", Value: "related", Never: []string{CtxStateless, CtxRaw}, Pair: PairEst, Why: "as established: a related packet reaches the rules only for a connection the pair's established accept doesn't take, such as an error about a flow that moved here, or an expected connection whose parent is in another pair", Evidence: "rule/forward/moved"},
		{Field: "connection-state", Value: "invalid", Never: []string{CtxStateless, CtxRaw}, Pair: PairInvalid, Why: "the pair's invalid drop runs first, unless implicit-invalid-drop is off", Evidence: "rule/forward/invalid, rule/forward/implicit-off"},
		{Field: "connection-state", Value: "untracked", Never: []string{CtxRaw}, Always: []string{CtxStateless}, Pair: PairUntracked, Why: "a stateful pair drops untracked packets ahead of its rules, so a rule sees one only above a track=no rule; in a stateless pair every packet a rule sees is untracked; at raw priority the notrack decision hasn't been made yet", Evidence: "rule/forward/untracked, rule/stateless/untracked"},
		{Field: "connection-direction", Value: "original", Never: []string{CtxStateless, CtxRaw}, Pair: PairOriginal, Why: "a connection's first packet is original: always true when no reply packet can reach the rules", Evidence: "rule/forward/new"},
		{Field: "connection-direction", Value: "reply", Never: []string{CtxStateless, CtxRaw}, Pair: PairReply, Why: "the reverse pair's established accept takes every reply of its connections, so the rules see a reply only for a flow that moved, or when the reverse pair has implicit-established off", Evidence: "rule/forward/moved, rule/forward/pin-off"},
		{Field: "connection-type", Never: []string{CtxStateless, CtxRaw}, Pair: PairEst, Why: "it matches an expected connection's packets, which are related and then established", Evidence: "by reading, with rule/forward/moved"},
		{Field: "connection-mark", Never: []string{CtxStateless, CtxRaw}, Why: "conntrack has run, and a mangle row can set it first", Evidence: "rule/forward/connection-mark"},
		{Field: "connection-bytes", Never: []string{CtxStateless, CtxRaw}, Why: "the first packet is already counted, with acct on", Evidence: "rule/forward/connection-bytes"},
		{Field: "connection-limit", Never: []string{CtxStateless, CtxRaw}, Why: "it counts conntrack's connections", Evidence: "rule/stateless (by reading: no connection)"},
		{Field: "orig-src-address", Never: []string{CtxStateless, CtxRaw}, Why: "the connection's original tuple, which a stateless packet hasn't got", Evidence: "rule/stateless/ct"},
		{Field: "orig-dst-address", Never: []string{CtxStateless, CtxRaw}, Why: "as orig-src-address", Evidence: "rule/stateless/ct"},
		{Field: "port-map", Never: []string{CtxStateless, CtxRaw}, Why: "a port map's accept reads the connection", Evidence: "rule/stateless/ct"},
		{Field: "packet-mark", Never: []string{CtxRaw}, Why: "raw priority is ahead of every mangle row", Evidence: "by reading: priority -300 runs before -150"},
		{Field: "routing-mark", Never: []string{CtxRaw}, Why: "as packet-mark", Evidence: "by reading: priority -300 runs before -150"},
	},
	NATPath: {
		{Field: "connection-state", Value: "new", Why: "a connection's first packet", Evidence: "nat/prerouting/new"},
		{Field: "connection-state", Value: "related", Why: "the first packet of an expected connection whose parent isn't translated", Evidence: "by reading the kernel's NAT hook (not reproduced on the lab)"},
		{Field: "connection-nat-state", Value: "dstnat", Never: []string{CtxPre}, Why: "in prerouting the row itself is what would translate it; in postrouting a destination-translated connection's first packet has it", Evidence: "nat/prerouting/ct-status, nat/postrouting/dstnat"},
		{Field: "owner-user", Never: []string{CtxPre}, Why: "a packet that arrives has no local socket", Evidence: "nat/prerouting/owner-user, nat/postrouting/owner-user"},
		{Field: "out-interface", Never: []string{CtxPre}, Why: "the route isn't known yet", Evidence: "by reading: prerouting is ahead of routing"},
		{Field: "out-zone", Never: []string{CtxPre}, Why: "as out-interface", Evidence: "by reading: prerouting is ahead of routing"},
		{Field: "icmp-type", Value: "not-a-start", Never: []string{CtxPre, CtxPost}, Why: "a NAT chain sees only the packet that starts a connection, and only echo, timestamp, information and address mask requests (echo request and node information query on IPv6) start one: an error belongs to its connection and an answer with no request is invalid", Evidence: "nat/prerouting/icmp"},
		// Reachable wherever the row compiles.
		{Field: "connection-mark", Why: "conntrack has run, and a mangle row in prerouting can set it first", Evidence: "nat/prerouting/connection-mark"},
		{Field: "connection-bytes", Why: "the first packet is already counted, with acct on", Evidence: "nat/prerouting/connection-bytes"},
		{Field: "connection-limit", Why: "it counts conntrack's connections, this one among them", Evidence: "by reading"},
		{Field: "connection-type", Why: "the first packet of an expected connection whose parent isn't translated", Evidence: "by reading the kernel's NAT hook (not reproduced on the lab)"},
		{Field: "orig-src-address", Why: "the first packet's own addresses", Evidence: "by reading"},
		{Field: "orig-dst-address", Why: "the first packet's own addresses", Evidence: "by reading"},
		{Field: "port-map", Never: []string{CtxPost}, Why: "a port map's entries are destination NAT, in prerouting", Evidence: "by reading: E-WHEN, port-map is for dest-nat"},
		{Field: "src-mac-address", Why: "a packet that arrives has its link-layer header in both chains; the box's own packets, in postrouting, have none, but a row there is for forwarded traffic too", Evidence: "nat/postrouting/src-mac-address"},
		{Field: "packet-type", Why: "how the frame was addressed, for a packet that arrived", Evidence: "by reading"},
		{Field: "in-interface", Why: "forwarded traffic keeps its input interface into postrouting", Evidence: "nat/postrouting/in-interface"},
		{Field: "in-zone", Why: "as in-interface", Evidence: "nat/postrouting/in-interface"},
		{Field: "packet-mark", Why: "a mangle row at mangle priority runs before NAT", Evidence: "by reading: -150 is ahead of -100 and 100"},
		{Field: "routing-mark", Why: "as packet-mark", Evidence: "by reading"},
	},
	ManglePath: {
		{Field: "connection-state", Never: []string{"raw-prerouting"}, Why: "connection tracking hasn't run, and the stateless classifier's notrack comes after the row, so even untracked never holds", Evidence: "mangle/raw-prerouting/untracked"},
		{Field: "connection-nat-state", Never: []string{"raw-prerouting"}, Why: "connection tracking hasn't run", Evidence: "mangle/raw-prerouting (by reading: priority -300 is ahead of -200)"},
		{Field: "connection-direction", Never: []string{"raw-prerouting"}, Why: "connection tracking hasn't run", Evidence: "mangle/raw-prerouting (by reading)"},
		{Field: "connection-mark", Never: []string{"raw-prerouting"}, Why: "connection tracking hasn't run", Evidence: "mangle/raw-prerouting (by reading)"},
		{Field: "connection-bytes", Never: []string{"raw-prerouting"}, Why: "connection tracking hasn't run", Evidence: "mangle/raw-prerouting (by reading)"},
		{Field: "connection-limit", Never: []string{"raw-prerouting"}, Why: "connection tracking hasn't run", Evidence: "mangle/raw-prerouting (by reading)"},
		{Field: "connection-type", Never: []string{"raw-prerouting"}, Why: "connection tracking hasn't run", Evidence: "mangle/raw-prerouting (by reading)"},
		{Field: "orig-src-address", Never: []string{"raw-prerouting"}, Why: "connection tracking hasn't run", Evidence: "mangle/raw-prerouting (by reading)"},
		{Field: "orig-dst-address", Never: []string{"raw-prerouting"}, Why: "connection tracking hasn't run", Evidence: "mangle/raw-prerouting (by reading)"},
		{Field: "owner-user", Never: []string{"raw-prerouting", "prerouting", "forward"}, Why: "only the box's own traffic, and what is delivered to its sockets, has a local socket", Evidence: "mangle/forward/owner-user, mangle/prerouting/owner-user, mangle/input/owner-user"},
		{Field: "src-mac-address", Never: []string{"output"}, Why: "the box's own packets have no link-layer header yet", Evidence: "mangle/output/src-mac-address"},
		{Field: "packet-type", Never: []string{"output"}, Why: "the box's own packets are all host", Evidence: "mangle/output/packet-type"},
		{Field: "out-interface", Never: []string{"raw-prerouting", "prerouting", "input"}, Why: "the route isn't known, or the packet leaves by none", Evidence: "by reading: ahead of routing"},
		{Field: "out-zone", Never: []string{"raw-prerouting", "prerouting", "input"}, Why: "as out-interface", Evidence: "by reading: ahead of routing"},
		{Field: "in-interface", Never: []string{"output"}, Why: "the box's own traffic arrives on no interface", Evidence: "mangle/output/in-interface"},
		{Field: "in-zone", Never: []string{"output"}, Why: "as in-interface", Evidence: "mangle/output/in-interface"},
		{Field: "packet-mark", Why: "a mangle row above it can set it, in every chain", Evidence: "by reading"},
		{Field: "routing-mark", Why: "as packet-mark", Evidence: "by reading"},
	},
}

// Anywhere are the match fields that read only what the packet carries, or the box's own state (a rate,
// a time, a route lookup), the same in every context: the hook doesn't change them. Each object's
// match fields that have no entry in Reachability are among these. Evidence: T-MATCH-1
// (TestMatchesOnWhatAPacketCarries) and the per-field tests it names.
var Anywhere = []string{"src-address", "dst-address", "src-alias", "dst-alias", "dst-address-type", "dst-interface", "protocol", "src-port", "dst-port",
	"dst-service", "src-service", "dscp", "tcp-flags", "tcp-mss", "icmp-type", "limit", "src-address-type", "ttl", "hop-limit",
	"packet-size", "nth", "random", "hash-split", "symmetric-hash", "ip-header", "ipv4-options", "priority", "realm", "flow-label", "time", "dst-limit", "sctp-chunk"}

// PairSees is what a stateful pair's implicit rows leave for its rules to see, besides new connections.
type PairSees struct {
	Stateless bool
	// Established: an established or related packet, of either direction, can reach the rules.
	Established bool
	// Reply: a packet of the reply direction can.
	Reply bool
	// Invalid: a packet conntrack calls invalid can.
	Invalid bool
}

// PairSeesOf reads it from the pair's and the reverse pair's policy rows, as the compiler writes them
// (compilePair): the established row takes the original direction's established and related packets
// unless implicit-established is off, and with established-pin on only those of connections that started
// in the pair; the reverse pair's row takes the replies the same way. A pair with no row is pinned.
func PairSeesOf(c *schema.Config, p Pair) PairSees {
	row, ok := PolicyRow(c, p)
	if ok && row.Get("tracking").Str() == "stateless" {
		return PairSees{Stateless: true}
	}
	get := func(r schema.Row, n string) schema.Value { return Get(&Policy, r, n) }
	origAll := ok && get(row, "implicit-established").Bool() && !get(row, "established-pin").Bool()
	rrow, rok := PolicyRow(c, p.Reverse())
	replyAll := rok && rrow.Get("tracking").Str() != "stateless" && get(rrow, "implicit-established").Bool() && !get(rrow, "established-pin").Bool()
	return PairSees{
		Established: !origAll || !replyAll,
		Reply:       !replyAll,
		Invalid:     ok && !get(row, "implicit-invalid-drop").Bool(),
	}
}

// trackNoBelow says whether a track=no rule after this one in the list lands in pair p: a rule above
// it is compiled for its untracked traffic too (aheadOfTrack), so connection-state=untracked can hold.
func trackNoBelow(c *schema.Config, id string, p Pair) bool {
	after := false
	for _, r := range c.Rows(RulePath) {
		if r.ID == id {
			after = true
			continue
		}
		if !after || r.Get("disabled").Bool() || Get(&Rule, r, "track").Str() != "no" {
			continue
		}
		if slices.Contains(RowPairs(c, r), p) {
			return true
		}
	}
	return false
}

// checkRuleReach is E-FW-96 and E-FW-97 for a rule's connection matches that depend on its pairs (A-4760): a
// value that can be true in none of the pairs the rule lands in, or one that is true in every one of them.
// A disabled row compiles nothing, and a track= or stage=raw row is E-FW-09's.
func checkRuleReach(c *schema.RowCheck, pairs []Pair) {
	r := c.Row
	if r.Get("disabled").Bool() || Get(&Rule, r, "track").Str() != "default" || Get(&Rule, r, "stage").Str() == "raw" || len(pairs) == 0 {
		return
	}
	all := pairs
	var stateful []Pair
	var sees []PairSees
	for _, p := range pairs {
		if s := PairSeesOf(c.Config, p); !s.Stateless {
			stateful = append(stateful, p)
			sees = append(sees, s)
		}
	}
	untrackedHere := func(p Pair) bool { return !Stateless(c.Config, p) && trackNoBelow(c.Config, r.ID, p) }
	// untracked is the one connection state a stateless pair has: every packet there is untracked.
	if hasUntracked(r) {
		can, always := false, true
		for _, p := range all {
			st := Stateless(c.Config, p)
			can = can || st || untrackedHere(p)
			always = always && st
		}
		switch {
		case !can:
			c.Error("E-FW-96", "connection-state", "never", "connection-state=untracked can never be true in "+pairWords(all)+": a stateful pair drops untracked packets before its rules, and no track=no rule below this one lands in the pair")
		case always:
			c.Error("E-FW-97", "connection-state", "always", "connection-state=untracked is always true in "+pairWords(all)+", as every packet a rule sees in a stateless pair is untracked: leave it out")
		}
	}
	// The rest read a connection: in a stateless pair they are E-FW-10's, so only the stateful pairs count.
	if len(stateful) == 0 {
		return
	}
	pairs = stateful
	// can says whether a value can be true in pair i, always whether it is true for every packet there.
	type verdict func(i int) (can, always bool)
	stateVals := map[string]verdict{
		"new": func(i int) (bool, bool) {
			return true, !sees[i].Established && !sees[i].Invalid && !untrackedHere(pairs[i])
		},
		"established": func(i int) (bool, bool) { return sees[i].Established, false },
		"related":     func(i int) (bool, bool) { return sees[i].Established, false },
		"invalid":     func(i int) (bool, bool) { return sees[i].Invalid, false },
	}
	stateWhy := map[string]string{
		"established": "the pair's established accept takes every established packet before the rules: a rule sees one with established-pin on (a flow that moved here) or implicit-established off",
		"related":     "the pair's established accept takes every related packet before the rules",
		"invalid":     "the pair's invalid drop runs before the rules: it reaches a rule only with implicit-invalid-drop off",
	}
	checkList(c, "connection-state", pairs, stateVals, stateWhy, "every packet that reaches the rules there is new")
	dirVals := map[string]verdict{
		"original": func(i int) (bool, bool) { return true, !sees[i].Reply },
		"reply":    func(i int) (bool, bool) { return sees[i].Reply, false },
	}
	if v := r.Get("connection-direction").Str(); dirVals[v] != nil {
		checkOne(c, "connection-direction", v, pairs, dirVals[v], "the reverse pair's established accept takes every reply before the rules", "every packet that reaches the rules there is original")
	}
	natVals := map[string]verdict{
		"srcnat": func(i int) (bool, bool) { return sees[i].Established && pairs[i].To != "self", false },
		"dstnat": func(i int) (bool, bool) { return pairs[i].From != "self" || sees[i].Established, false },
	}
	natWhy := map[string]string{
		"srcnat": "source NAT happens after the rules, so only a later packet of a translated connection has it, and the pair's established accept takes those",
		"dstnat": "the box's own connections are never destination-translated, and the pair's established accept takes the replies of those that were",
	}
	checkList(c, "connection-nat-state", pairs, natVals, natWhy, "")
	if !r.Get("connection-type").IsZero() {
		checkOne(c, "connection-type", "", pairs, verdict(func(i int) (bool, bool) { return sees[i].Established, false }),
			"an expected connection's packets are related and then established, and the pair's established accept takes them", "")
	}
}

// checkList checks each item of a list field: one that can be true in no pair is E-FW-96, and the field
// is E-FW-97 when an item is true for every packet in every pair.
func checkList[V ~func(int) (bool, bool)](c *schema.RowCheck, field string, pairs []Pair, vals map[string]V, why map[string]string, alwaysMsg string) {
	for _, it := range c.Row.Get(field).Items() {
		v := it.Str()
		f, ok := vals[v]
		if !ok {
			continue
		}
		checkOne(c, field, v, pairs, f, why[v], alwaysMsg)
	}
}

func checkOne[V ~func(int) (bool, bool)](c *schema.RowCheck, field, v string, pairs []Pair, f V, why, alwaysMsg string) {
	can, always := false, true
	for i := range pairs {
		cn, al := f(i)
		can = can || cn
		always = always && al
	}
	name := field
	if v != "" {
		name = field + "=" + v
	}
	if !can {
		c.Error("E-FW-96", field, "never", fmt.Sprintf("%s can never be true in %s: %s", name, pairWords(pairs), why))
		return
	}
	if always && alwaysMsg != "" {
		c.Error("E-FW-97", field, "always", fmt.Sprintf("%s is always true in %s, as %s: leave it out", name, pairWords(pairs), alwaysMsg))
	}
}

func pairWords(pairs []Pair) string {
	if len(pairs) == 1 {
		return "zone pair " + pairs[0].From + " -> " + pairs[0].To
	}
	return fmt.Sprintf("any of its %d zone pairs", len(pairs))
}

// NATSide is where a NAT row compiles: prerouting, postrouting, or both (no-nat with no out-interface).
func NATSide(get func(string) schema.Value) (pre, post bool) {
	switch get("action").Str() {
	case "dest-nat", "redirect":
		return true, false
	case "source-nat", "masquerade":
		return false, true
	case "netmap":
		return get("src-address").IsZero(), !get("src-address").IsZero()
	case "no-nat":
		return get("out-interface").IsZero() && get("out-zone").IsZero(), true
	}
	return false, false
}

// ICMPStarts is schema.ICMPStarts: whether an ICMP type can start a connection, which is all a NAT row sees.
func ICMPStarts(item string, fam int) bool { return schema.ICMPStarts(item, fam) }

// checkNATReach is E-FW-96 and E-FW-97 on a NAT row (A-4762, A-4763): what a NAT chain can't see.
func checkNATReach(c *schema.RowCheck) {
	get := func(n string) schema.Value { return Get(&NAT, c.Row, n) }
	pre, post := NATSide(get)
	if pre && !post {
		for _, f := range []string{"owner-user", "connection-nat-state"} {
			if !c.Row.Get(f).IsZero() {
				c.Error("E-FW-96", f, "never", f+" can never be true on a row that translates the destination: it runs in prerouting, where a packet has no local socket and no translation yet")
			}
		}
	}
	fam := map[string]int{"ipv4": 4, "ipv6": 6}[get("family").Str()]
	for _, it := range c.Row.Get("icmp-type").Items() {
		s := it.Str()
		if ICMPStarts(s, fam) {
			continue
		}
		if strings.HasPrefix(s, "!") {
			c.Error("E-FW-97", "icmp-type", "always", fmt.Sprintf("icmp-type %s is always true on a NAT row, which only sees the packet that starts a connection, and %s never starts one: leave it out", s, strings.TrimPrefix(s, "!")))
		} else {
			c.Error("E-FW-96", "icmp-type", "never", fmt.Sprintf("icmp-type %s can never be true on a NAT row: it only sees the packet that starts a connection, and only echo, timestamp, information and address mask requests start one (echo request and node information query on IPv6)", s))
		}
	}
}

// UpgradeNote starts the comment of a row the schema version 5 migration disabled, which N-FW-1 shows.
const UpgradeNote = schema.UpgradeNote

// splitNotice is N-FW-2: a row the schema version 6 upgrade made from a row with the removed port match, or
// disabled for it, named with what became of it until its comment no longer says so.
func splitNotice(c *schema.RowCheck) {
	if cm := c.Row.Get("comment").Str(); strings.HasPrefix(cm, schema.SplitNote) {
		c.Notice("N-FW-2", "comment", "upgrade", "this row was changed when the box was upgraded, as port is gone: "+strings.TrimSpace(strings.TrimPrefix(cm, schema.SplitNote)))
	}
}

// upgradeNotice is N-FW-1: a row disabled on upgrade, as its condition could never match, named with why
// until its comment no longer says so.
func upgradeNotice(c *schema.RowCheck) {
	if cm := c.Row.Get("comment").Str(); c.Row.Get("disabled").Bool() && strings.HasPrefix(cm, UpgradeNote) {
		c.Notice("N-FW-1", "disabled", "upgrade", "this row was disabled when the box was upgraded, as it could never match: "+strings.TrimSpace(strings.TrimPrefix(cm, UpgradeNote)))
	}
}

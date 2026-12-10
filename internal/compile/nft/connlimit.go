package nft

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A pair's per-source connection limit (A-821). After the pair's implicit drops, a new connection
// adds itself to its source's count, keyed on the source's prefix, in a dynamic set of the pair's
// own:
//
//	ct state new add @pcl_<from>.<to>_<count>_<prefix>_<size>_v4 { ip saddr and <mask> ct count over <count> } goto pclo_<from>.<to>
//	ct state new ip saddr and <mask> != @pcl_..._v4 counter name "p_<from>.<to>.source-connection-limit-untracked" [drop]
//
// and the same for IPv6. Only new connections reach it: what's established is accepted ahead of it, so
// a source's open connections carry on whatever its count. An element keeps the limit it was made
// with, measured on 6.18.60, so the count, prefix and size are in the set's name: a change is a new,
// empty set. conntrack drops a source's entry from the count when the connection is gone, and counts
// none in TIME_WAIT or CLOSE (nf_conncount). A set that's full adds nothing, and the add's line then
// doesn't match, so the second line counts what came from a source with no entry. The refusal is a
// chain of the pair's own, which records the source in a timed set with a counter, for status's view
// of who's over, logs if asked, and drops or rejects.

// ConnLimitOverTimeout is how long a source stays in a pair's view of who's over after its last refusal.
const ConnLimitOverTimeout = 60

// ConnLimitOverSize is how many sources a pair's view of who's over holds, each family.
const ConnLimitOverSize = 4096

// ConnLimitSet names a pair's count set for a family.
func ConnLimitSet(p fw.Pair, l fw.ConnLimit, fam int) string {
	return fmt.Sprintf("pcl_%s.%s_%d_%d_%d_v%d", p.From, p.To, l.Count, l.Prefix(fam), l.Sources, fam)
}

// ConnLimitOverSet names a pair's set of sources refused in the last minute, for a family.
func ConnLimitOverSet(p fw.Pair, fam int) string {
	return fmt.Sprintf("pclo_%s.%s_v%d", p.From, p.To, fam)
}

// ConnLimitChain names a pair's refusal chain.
func ConnLimitChain(p fw.Pair) string { return "pclo_" + p.From + "." + p.To }

// sourceKey is a family's source, masked to bits where that's less than the whole address.
func sourceKey(fam, bits int) string {
	key := map[int]string{4: "ip saddr", 6: "ip6 saddr"}[fam]
	if bits < 0 || bits >= map[int]int{4: 32, 6: 128}[fam] {
		return key
	}
	zero := netip.IPv4Unspecified()
	if fam == 6 {
		zero = netip.IPv6Unspecified()
	}
	// The prefix's mask, as an address: all ones, with the host part cleared.
	ones := schema.PrefixLast(netip.PrefixFrom(zero, 0))
	return key + " and " + netip.PrefixFrom(ones, bits).Masked().Addr().String()
}

// connLimitRows writes a stateful pair's limit, where it has one.
func (c *compiler) connLimitRows(pi pairInfo, ch *Chain) {
	p := pi.p
	l := fw.PairConnLimit(c.c, p)
	if l.Count == 0 {
		return
	}
	over := c.refusalChain(pi, l, "source-connection-limit", ConnLimitChain(p), ConnLimitOverSet, "lbc_")
	for _, fam := range []int{4, 6} {
		if !l.On(fam) {
			continue
		}
		set := ConnLimitSet(p, l, fam)
		c.addSet(&Set{Name: set, Type: addrType(fam), Flags: "dynamic", Dyn: true, Size: l.Sources})
		key := sourceKey(fam, l.Prefix(fam))
		c.implicit(p, ch, fmt.Sprintf("ct state new add @%s { %s ct count over %d } goto %s", set, key, l.Count, over.Name), "source-connection-limit")
		c.untrackedLine(p, ch, l, key, set, "source-connection-limit")
	}
}

// untrackedLine counts a new connection from a source the full set had no room for, and drops it if
// the setting says so.
func (c *compiler) untrackedLine(p fw.Pair, ch *Chain, l fw.ConnLimit, key, set, kind string) {
	full := ""
	if l.WhenFull == "drop" {
		full = " drop"
	}
	c.implicit(p, ch, fmt.Sprintf("ct state new %s != @%s %s%s", key, set, c.ctr(p, kind+"-untracked"), full), kind+"-untracked")
}

// refusalChain is a pair's chain for what its count or rate refuses (kind names which): it records
// the source in a timed set with a counter, for status's view of who's over, logs if asked, and drops
// or rejects. logChain is the prefix of the per-source log budget's chain, when there is one.
func (c *compiler) refusalChain(pi pairInfo, l fw.ConnLimit, kind, name string, overSet func(fw.Pair, int) string, logChain string) *Chain {
	p := pi.p
	over := c.chain(name, "")
	if len(over.Rules) > 0 {
		return over
	}
	tag := "implicit:" + kind
	for _, fam := range []int{4, 6} {
		if !l.On(fam) {
			continue
		}
		set := overSet(p, fam)
		c.addSet(&Set{Name: set, Type: addrType(fam), Flags: "dynamic, timeout", Timeout: fmt.Sprintf("%ds", ConnLimitOverTimeout), Dyn: true, Size: ConnLimitOverSize})
		// A full view adds nothing, and this line then stops, but the next still refuses.
		over.add(fmt.Sprintf("update @%s { %s timeout %ds counter }", set, sourceKey(fam, l.Prefix(fam)), ConnLimitOverTimeout), tag)
	}
	if l.Log {
		rate := c.logRate
		if pi.explicit && !pi.get("log-default-rate").IsZero() {
			rate = pi.get("log-default-rate").Str()
		}
		prefix := "fw:" + p.String() + ":" + kind + " "
		over.add(c.pairLog(pi, PairCounter(p, kind), logChain+p.From+"."+p.To, rate, c.logStmt(prefix), tag+"-log-budget"), tag+"-log")
	}
	refused := c.ctr(p, kind)
	if l.Action == "reject" {
		over.add("meta l4proto tcp "+refused+" reject with tcp reset", tag)
		over.add(refused+" reject with icmpx type admin-prohibited", tag)
	} else {
		over.add(refused+" drop", tag)
	}
	return over
}

// A pair's per-source new-connection rate (A-835), ahead of the count, so a source over its rate is
// refused before the count walks its list:
//
//	ct state new update @pcr_<from>.<to>_<n><s|m>_<burst>_<prefix>_<size>_v4 { ip saddr and <mask> limit rate over <n>/<unit> burst <burst> packets } goto pcro_<from>.<to>
//	ct state new ip saddr and <mask> != @pcr_..._v4 counter name "p_<from>.<to>.source-connection-rate-untracked" [drop]
//
// Each source's element holds its own token bucket. An element keeps the limit it was made with, as
// the count's does, so the rate, burst, prefix and size are in the set's name: a change is a new, empty
// set. Elements time out once quiet for ConnRateTimeout, by which time their bucket would be full
// again, so a new one is the same. Every packet of state new is counted: a TCP SYN and its
// retransmissions, and each UDP packet a flow sends before its first reply.

// ConnRateSet names a pair's rate set for a family.
func ConnRateSet(p fw.Pair, r fw.ConnRate, fam int) string {
	return fmt.Sprintf("pcr_%s.%s_%d%c_%d_%d_%d_v%d", p.From, p.To, r.Count, r.Unit[0], r.Burst, r.Prefix(fam), r.Sources, fam)
}

// ConnRateOverSet names a pair's set of sources its rate refused in the last minute, for a family.
func ConnRateOverSet(p fw.Pair, fam int) string {
	return fmt.Sprintf("pcro_%s.%s_v%d", p.From, p.To, fam)
}

// ConnRateChain names a pair's refusal chain for its rate.
func ConnRateChain(p fw.Pair) string { return "pcro_" + p.From + "." + p.To }

// ConnRateTimeout is how long a quiet source's entry is kept: a minute, or as long as its burst takes
// to refill if that's longer, so a source that comes back finds what a kept entry would have given it.
func ConnRateTimeout(r fw.ConnRate) int {
	refill := int(float64(r.Burst)/r.PerSecond()+0.999) + 1
	return max(60, refill)
}

// connRateRows writes a stateful pair's rate, where it has one.
func (c *compiler) connRateRows(pi pairInfo, ch *Chain) {
	p := pi.p
	r := fw.PairConnRate(c.c, p)
	if r.Count == 0 {
		return
	}
	over := c.refusalChain(pi, r.ConnLimit, "source-connection-rate", ConnRateChain(p), ConnRateOverSet, "lbr_")
	for _, fam := range []int{4, 6} {
		if !r.On(fam) {
			continue
		}
		set := ConnRateSet(p, r, fam)
		c.addSet(&Set{Name: set, Type: addrType(fam), Flags: "dynamic, timeout", Timeout: fmt.Sprintf("%ds", ConnRateTimeout(r)), Dyn: true, Size: r.Sources})
		key := sourceKey(fam, r.Prefix(fam))
		c.implicit(p, ch, fmt.Sprintf("ct state new update @%s { %s limit rate over %s } goto %s", set, key, r.Rate(), over.Name), "source-connection-rate")
		c.untrackedLine(p, ch, r.ConnLimit, key, set, "source-connection-rate")
	}
}

// ruleLimitBits is how many bits of a source a rule's limit groups by: the setting's prefix for the
// family, which sits at parts[first] for IPv4 and the next for IPv6, and otherwise each IPv4 address
// and each IPv6 /64, as a host's IPv6 addresses are many in one /64 (A-821).
func ruleLimitBits(parts []string, first, fam int) int {
	bits := map[int]int{4: 32, 6: 64}[fam]
	at := first
	if fam == 6 {
		at = first + 1
	}
	if len(parts) > at {
		if n, err := strconv.Atoi(parts[at]); err == nil {
			bits = n
		}
	}
	return bits
}

// RuleConnLimitSet names a rule's connection-limit set for a family. The count and prefix are in the
// name, as an element keeps the limit it was made with: a new limit is a new set.
func RuleConnLimitSet(id, v string, fam int) string {
	parts := strings.Split(v, ",")
	return fmt.Sprintf("cl_%s_%s_%d_v%d", id, parts[0], ruleLimitBits(parts, 1, fam), fam)
}

// RuleDstLimitSet names a rule's dst-limit set for a family. An element keeps the limit it was made
// with, and a set keeps its type, so the whole setting, as the family reads it, is in the name: a
// change of rate, burst, key, expiry or prefix is a new, empty set.
func RuleDstLimitSet(id, v string, fam int) string {
	parts := strings.Split(v, ",")
	h := fnv.New32a()
	fmt.Fprintf(h, "%s|%s|%s|%d", parts[0], parts[1], strings.Join(parts[min(2, len(parts)):min(3, len(parts))], ""), ruleLimitBits(parts, 3, fam))
	return fmt.Sprintf("dl_%s_%08x_v%d", id, h.Sum32(), fam)
}

// limitLines is the lines that follow a rule's own, for the limit sets in its expansion's text: a
// source or key the full set had no room for adds nothing, so the rule's line doesn't match it, and
// this one counts it and, if the setting says so, refuses it. pre is the expansion's text
// without what keeps state.
func (c *compiler) limitLines(r schema.Row, action, pre, text string) []string {
	out := c.limitCountLines(r.ID, pre, text)
	full := fw.Get(&fw.Rule, r, "limit-when-full").Str()
	if full == "drop" || full == "" && (action == "drop" || action == "reject") {
		if len(out) > 0 {
			name := r.Get("name").Str()
			if name == "" {
				name = r.ID
			}
			c.out.LimitRefused[r.ID] = name
		}
		for i := range out {
			out[i] += " drop"
		}
	}
	return out
}

// limitCountLines is the counting lines alone: a NAT or mangle row has no verdict to refuse with, so
// a source its full set had no room for is counted and left to the rows below (A-3059).
func (c *compiler) limitCountLines(id, pre, text string) []string {
	var out []string
	// A line for a set is reached by the packets that reach its statement. The statements ahead of it
	// are count sets (see evalRank), and the line says them again: the same connection is counted once.
	again := ""
	for _, m := range limitSetRe.FindAllStringSubmatch(text, -1) {
		key, ok := c.limitKeys[m[1]]
		if !ok {
			continue
		}
		stmt := c.counter(RowCounter(id) + ".limit-untracked")
		out = append(out, strings.TrimSpace(pre+" "+again+key+" != @"+m[1]+" "+stmt))
		if strings.HasPrefix(m[0], "add @cl_") {
			again += m[0] + " "
		}
	}
	return out
}

// splitCountRate splits the line of a row with both a connection count and a rate set. head is
// the row's matches and the count statement, which a packet under the count does not pass; tail is what
// follows (the rate set and the gates), which only a packet over the count reaches. Each statement is said
// once: the full-set line of the rate set used to say the count statement again, and the count then took
// each connection twice, so the row acted at half its count.
func splitCountRate(e expansion) (head, count, tail string, ok bool) {
	ev := strings.TrimSpace(strings.TrimPrefix(e.text, e.pre))
	if !strings.HasPrefix(ev, "add @cl_") {
		return "", "", "", false
	}
	count = limitSetRe.FindString(ev)
	rest := strings.TrimSpace(strings.TrimPrefix(ev, count))
	if count == "" || !strings.HasPrefix(rest, "update @dl_") {
		return "", "", "", false
	}
	return strings.TrimSpace(e.pre + " " + count), count, rest, true
}

// splitRowChain gives a NAT or mangle row with both a count and a rate the chain split of a rule (A-3725):
// the count statement is said once, on a line that jumps to a chain of the row's own, and the rate's
// lines are written there, so the rate's full-set line no longer says the count again. It returns the
// chain and expansion the row's line is written into, and the same ones unchanged when the row has no
// both. The count's own full-set line stays ahead of the jump.
func (c *compiler) splitRowChain(r schema.Row, ch *Chain, e expansion, tag string) (*Chain, expansion, bool) {
	head, count, tail, both := splitCountRate(e)
	if !both {
		return ch, e, false
	}
	h := fnv.New32a()
	fmt.Fprintf(h, "%s|%s|%s", ch.Name, tag, e.text)
	sub := c.chain(fmt.Sprintf("rc_%s_%08x", r.ID, h.Sum32()), "")
	ch.add(head+" jump "+sub.Name, tag)
	for _, l := range c.limitCountLines(r.ID, e.pre, count) {
		ch.add(l, tag+":limit-untracked")
	}
	return sub, expansion{fam: e.fam, text: tail}, true
}

var limitSetRe = regexp.MustCompile(`(?:add|update) @((?:cl|dl)_[^ ]+) \{[^}]*\}`)

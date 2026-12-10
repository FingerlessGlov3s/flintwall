package nft

import (
	"fmt"
	"strings"

	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// A per-source log budget (A-763): a pair's log-default line and its rules' log=yes lines first
// spend a budget of the source's network, its /24 on IPv4 and its /64 on IPv6, and only then the
// line's own shared limit. One source, or a flood spoofed from inside one network, then can't take
// the whole shared limit, and another network's drops still reach the log.
const (
	// SourceBudgetSize is how many networks a pair's budget tracks at once, on each family.
	SourceBudgetSize = DynSetSize
	// SourceBudgetTimeout is how long a quiet network's budget is kept.
	SourceBudgetTimeout = "60s"
	// SourceBudgetBurst is a network's burst when the setting doesn't give one.
	SourceBudgetBurst = 2
)

// sourceKeys is what a network's budget is keyed on, by family.
var sourceKeys = map[int]string{
	4: "ip saddr and 255.255.255.0",
	6: "ip6 saddr and ffff:ffff:ffff:ffff::",
}

// LogHeld and LogSetFull name the per-source budget's counters on a log line: what a network's
// own budget kept out of the log, and what came from a network the full set had no room for, which
// the shared limit alone then decides, as if the budget were off. Neither is silent.
func LogHeld(base string) string    { return base + ".log-held" }
func LogSetFull(base string) string { return base + ".log-set-full" }

// SourceBudgetSet names a pair's budget set for a family. The budget is in the name, as a network's
// entry keeps the limit it was made with: a new budget is a new, empty set, not old entries at the old one.
func SourceBudgetSet(p fw.Pair, budget string, fam int) string {
	return fmt.Sprintf("ls_%s.%s_%s_v%d", p.From, p.To, strings.NewReplacer("/", "p", ":", "b").Replace(budget), fam)
}

// SourceBudget is a log-default-per-source as the sets have it: none is "", and a rate with no burst
// gets SourceBudgetBurst.
func SourceBudget(v string) string {
	if v == "" || v == "none" {
		return ""
	}
	if !strings.Contains(v, ":") {
		v = fmt.Sprintf("%s:%d", v, SourceBudgetBurst)
	}
	return v
}

// perSource is the pair's log-default-per-source, or "" for none.
func (pi pairInfo) perSource() string {
	if !pi.explicit {
		return ""
	}
	return SourceBudget(pi.get("log-default-per-source").Str())
}

// pairLog is a log statement on one of a pair's lines that the per-source budget covers: with the
// budget off it's limitedLog, and with it on the line counts what reached it and jumps to a chain of
// its own (name), which spends the network's budget, then the shared limit, and logs.
func (c *compiler) pairLog(pi pairInfo, base, name, rate, stmt, tag string) string {
	per := pi.perSource()
	if per == "" {
		return c.limitedLog(base, rate, stmt)
	}
	if _, ok := c.chains[name]; !ok {
		ch := c.chain(name, "")
		for _, fam := range []int{4, 6} {
			set := SourceBudgetSet(pi.p, per, fam)
			c.addSet(&Set{Name: set, Type: addrType(fam), Flags: "dynamic, timeout", Timeout: SourceBudgetTimeout, Dyn: true})
			key := sourceKeys[fam]
			// Over its network's budget: counted, and back to the line's chain without a log.
			ch.add(fmt.Sprintf("update @%s { %s limit rate over %s } %s return", set, key, rateText(per), c.counter(LogHeld(base))), tag)
			// The set was full, so the network has no entry, and no budget: counted, and on to the
			// shared limit.
			ch.add(fmt.Sprintf("%s != @%s %s", key, set, c.counter(LogSetFull(base))), tag)
		}
		ch.add(fmt.Sprintf("limit rate %s %s %s", rateText(rate), c.counter(LogLines(base)), stmt), tag)
	}
	return c.counter(LogSeen(base)) + " jump " + name
}

package routing

import (
	"fmt"
	"net/netip"

	"flintwall.org/flintwall/internal/schema"
)

// CheckTargetStatus is one target's row in a check's status (A-5172).
var CheckTargetStatus = schema.Record(
	st("target", anyStr, "The address probed."),
	st("state", schema.StateWords("unknown=unknown,up=ok,down=error"), "unknown until it has answered or failed enough, then up or down, by fail-threshold, recover-threshold and the thresholds over its window."),
	st("last-probe", anyStr, "When it was last probed, and the result."),
	st("last-error", anyStr, "Why its last probe failed, or why its window breaks a threshold."),
	st("latency", anyStr, "Its last reply's time."),
	st("latency-avg", anyStr, "Its average reply time over the window."),
	st("loss", schema.Gauge("percent"), "Its probes lost over the window."),
	st("jitter", anyStr, "Variation in its reply time over the window."),
	st("consecutive-failures", schema.Counter("count"), "Its failures in a row so far."),
	st("consecutive-successes", schema.Counter("count"), "Its successes in a row so far."),
	st("sent", schema.Counter("count"), "Probes sent to it since the check last restarted."),
	st("received", schema.Counter("count"), "Replies from it since the check last restarted."),
)

// CheckTargets is a check row's targets as written, in order: the list's items, or one value as a list of
// one (A-5171).
func CheckTargets(v schema.Value) []string {
	if v.IsZero() {
		return nil
	}
	if s := v.Str(); s != "" {
		return []string{s}
	}
	var out []string
	for _, it := range v.Items() {
		out = append(out, it.Str())
	}
	return out
}

// CheckTargetAddrs is a check's targets that are addresses, in order. A word or a host name is left out.
func CheckTargetAddrs(v schema.Value) []netip.Addr {
	var out []netip.Addr
	for _, t := range CheckTargets(v) {
		if a, err := netip.ParseAddr(t); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// CheckFollowsRouter says whether a check's target is current-router (A-3729), which is only ever alone.
func CheckFollowsRouter(v schema.Value) bool {
	t := CheckTargets(v)
	return len(t) == 1 && t[0] == CheckCurrentRouter
}

// CheckQuorum is how many failing targets take a check down, and how many passing bring it up, for n
// targets (A-5170): down-when a number, majority or all; up-when a number, majority, all or auto, the
// fewest passing that rule out down-when. A value it can't read is taken as the default.
func CheckQuorum(downWhen, upWhen string, n int) (down, up int) {
	word := func(s string, auto int) int {
		switch s {
		case "", "majority":
			return n/2 + 1
		case "all":
			return n
		case "auto":
			return auto
		}
		var k int
		if _, err := fmt.Sscanf(s, "%d", &k); err != nil || k < 1 {
			return n/2 + 1
		}
		return k
	}
	if n < 1 {
		return 1, 1
	}
	down = word(downWhen, 0)
	up = word(upWhen, max(n-down+1, 1))
	if upWhen == "" {
		up = max(n-down+1, 1)
	}
	// Validation refuses more than there are targets (E-CHECK-QUORUM); a check that got one anyway
	// still goes down when all its targets fail.
	return min(down, n), min(up, n)
}

// QuorumWord is a down-when or up-when value as text: a number's digits, or the word.
func QuorumWord(v schema.Value) string {
	if s := v.Str(); s != "" {
		return s
	}
	if v.IsZero() {
		return ""
	}
	return v.String()
}

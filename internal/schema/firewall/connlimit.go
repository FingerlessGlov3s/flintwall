package firewall

import (
	"fmt"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// A pair's per-source connection limit (A-821). conntrack's table is one for the whole box and keeps
// no room back for anyone, so a table full of established connections refuses every new connection,
// the box's own SSH and pings included. A limit per source on a pair stops one network filling it: a
// source, or its prefix, that holds count of this pair's connections has its next new ones refused,
// while its connections already open, and every other source, carry on.

// DefaultWANConnLimit is source-connection-limit=auto on a pair from a zone with role=wan: well under the
// table's size at every box size, as max-entries is RAM / 16 KiB unless set: 65,536 at 1 GiB, so 64
// sources to fill it, 262,144 at 4 GiB, so 256. A client of a service here rarely holds more than a
// few hundred at once (A-821).
const DefaultWANConnLimit = 1024

// ConnLimit is a pair's limit as the compiler writes it.
type ConnLimit struct {
	// Count is the most connections a source holds in this pair; 0 is no limit.
	Count int
	// V4 and V6 are the prefix a source is grouped by, 32 and 128 for each address on its own.
	V4, V6 int
	// Family is both, ipv4 or ipv6: the families the limit is on.
	Family string
	// Action is drop or reject, for a new connection over the limit.
	Action string
	// Log says whether a refusal is logged, under the pair's log rate.
	Log bool
	// Sources is how many sources, or prefixes, each family's set tracks at once.
	Sources int
	// WhenFull is accept or drop: what a new source gets when its family's set is full.
	WhenFull string
	// Why says in words where the limit comes from, or why there's none.
	Why string
}

// On says the limit is on for a family.
func (l ConnLimit) On(fam int) bool {
	return l.Count > 0 && (l.Family == "both" || l.Family == fmt.Sprintf("ipv%d", fam))
}

// Prefix is a family's source prefix.
func (l ConnLimit) Prefix(fam int) int {
	if fam == 4 {
		return l.V4
	}
	return l.V6
}

// String is the limit as status shows it.
func (l ConnLimit) String() string {
	if l.Count == 0 {
		return "none: " + l.Why
	}
	fams := map[string]string{
		"both": fmt.Sprintf("an IPv4 /%d and an IPv6 /%d", l.V4, l.V6),
		"ipv4": fmt.Sprintf("an IPv4 /%d, not on IPv6", l.V4),
		"ipv6": fmt.Sprintf("an IPv6 /%d, not on IPv4", l.V6),
	}[l.Family]
	return fmt.Sprintf("%d new connections held per %s, then %s (%s)", l.Count, fams, l.Action, l.Why)
}

// PairConnLimit is a pair's per-source connection limit. A pair with no row has its settings'
// defaults, so auto on a pair from a WAN zone limits whatever its rules accept.
func PairConnLimit(c *schema.Config, p Pair) ConnLimit {
	r, explicit := PolicyRow(c, p)
	if !explicit {
		r = schema.NewRow("", "")
	}
	get := func(n string) schema.Value { return Get(&Policy, r, n) }
	l := sourceSettings(get, "source-connection-limit")
	v := get("source-connection-limit").Str()
	switch {
	case explicit && get("tracking").Str() == "stateless":
		l.Why = "a stateless pair has no connections to count"
		return l
	case v == "none":
		l.Why = "source-connection-limit=none"
		return l
	case v == "auto" || v == "":
		if p.From == "self" || ZoneRole(c, p.From) != RoleWAN {
			l.Why = autoOff(c, p)
			return l
		}
		l.Count, l.Why = DefaultWANConnLimit, "auto, from "+p.From+", a zone with role=wan"
	default:
		n, _ := strconv.Atoi(v)
		l.Count, l.Why = n, "set on this pair"
	}
	return l
}

// autoOff is why auto puts no per-source default on a pair: only a pair from a WAN zone has one. A
// management port's zone never does (A-839), whatever else changes, so a flood elsewhere filling the
// table, or the operator's own many sessions, can't have the operator's way in refused by a limit
// they didn't set.
func autoOff(c *schema.Config, p Pair) string {
	if p.From != "self" && ZoneRole(c, p.From) == RoleManagement {
		return "auto, and " + p.From + " is a management port's zone (role=management), which has no default"
	}
	return "auto, and " + p.From + " isn't a zone with role=wan"
}

// sourceSettings are the settings a pair's count and rate share, under their own names.
func sourceSettings(get func(string) schema.Value, name string) ConnLimit {
	return ConnLimit{
		V4: int(get(name + "-ipv4-prefix").Int()), V6: int(get(name + "-ipv6-prefix").Int()),
		Family: get(name + "-family").Str(), Action: get(name + "-action").Str(),
		Log: get(name + "-log").Bool(), Sources: int(get(name + "-size").Int()),
		WhenFull: get(name + "-when-full").Str(),
	}
}

// A pair's per-source new-connection rate (A-835). The count above leaves out connections in TIME_WAIT
// and CLOSE, so a source that opens and closes quickly isn't held by it, while each closed connection
// keeps a table entry for tcp-time-wait-timeout: 1,000 a second from one address is 120,000 entries. A
// rate per source bounds that: past its rate and burst, a source's next new connections are refused.

// DefaultWANConnRate is source-connection-rate=auto on a pair from a zone with role=wan. See A-835 for
// the measurement it was picked from.
const DefaultWANConnRate = "25/second:1000"

// ConnRate is a pair's rate as the compiler writes it: the shared settings, with Count the number of
// new connections a Unit, and Burst how many may come at once.
type ConnRate struct {
	ConnLimit
	// Unit is second or minute.
	Unit string
	// Burst is how many new connections a source may open at once, past the rate.
	Burst int
}

// Rate is the rate as nft writes it, such as 50/second burst 500 packets.
func (r ConnRate) Rate() string {
	return fmt.Sprintf("%d/%s burst %d packets", r.Count, r.Unit, r.Burst)
}

// PerSecond is the rate in new connections a second.
func (r ConnRate) PerSecond() float64 {
	if r.Unit == "minute" {
		return float64(r.Count) / 60
	}
	return float64(r.Count)
}

// String is the rate as status shows it.
func (r ConnRate) String() string {
	if r.Count == 0 {
		return "none: " + r.Why
	}
	fams := map[string]string{
		"both": fmt.Sprintf("an IPv4 /%d and an IPv6 /%d", r.V4, r.V6),
		"ipv4": fmt.Sprintf("an IPv4 /%d, not on IPv6", r.V4),
		"ipv6": fmt.Sprintf("an IPv6 /%d, not on IPv4", r.V6),
	}[r.Family]
	return fmt.Sprintf("%d new connections a %s, %d at once, per %s, then %s (%s)", r.Count, r.Unit, r.Burst, fams, r.Action, r.Why)
}

// ParseConnRate reads a rate's text, n/unit with an optional :burst. With no burst, it's one unit's
// worth: n. ok is false for anything else, auto and none among them.
func ParseConnRate(v string) (n int, unit string, burst int, ok bool) {
	a, b, hasBurst := strings.Cut(v, ":")
	num, unit, found := strings.Cut(a, "/")
	if !found || (unit != "second" && unit != "minute") {
		return 0, "", 0, false
	}
	n, err := strconv.Atoi(num)
	if err != nil || n <= 0 {
		return 0, "", 0, false
	}
	burst = n
	if hasBurst {
		if burst, err = strconv.Atoi(b); err != nil || burst <= 0 {
			return 0, "", 0, false
		}
	}
	return n, unit, burst, true
}

// PairConnRate is a pair's per-source new-connection rate. A pair with no row has its settings'
// defaults, so auto on a pair from a WAN zone limits whatever its rules accept.
func PairConnRate(c *schema.Config, p Pair) ConnRate {
	row, explicit := PolicyRow(c, p)
	if !explicit {
		row = schema.NewRow("", "")
	}
	get := func(n string) schema.Value { return Get(&Policy, row, n) }
	r := ConnRate{ConnLimit: sourceSettings(get, "source-connection-rate")}
	v := get("source-connection-rate").Str()
	switch {
	case explicit && get("tracking").Str() == "stateless":
		r.Why = "a stateless pair has no new connections to count"
		return r
	case v == "none":
		r.Why = "source-connection-rate=none"
		return r
	case v == "auto" || v == "":
		if p.From == "self" || ZoneRole(c, p.From) != RoleWAN {
			r.Why = autoOff(c, p)
			return r
		}
		v, r.Why = DefaultWANConnRate, "auto, from "+p.From+", a zone with role=wan"
	default:
		r.Why = "set on this pair"
	}
	r.Count, r.Unit, r.Burst, _ = ParseConnRate(v)
	return r
}

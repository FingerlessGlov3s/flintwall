package firewall

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/wan/pool"
)

// SelfZone is the number self has in the connection mark's zone fields. The pool stops below it.
const SelfZone = 63

// The connection mark's fields, from the layout in settings/firewall.md. The routing mark's field
// in the packet mark is routing.RoutingMarkField.
const (
	CTConnMask    uint32 = 0x00000fff
	CTFromShift          = 12
	CTToShift            = 18
	CTZonesMask   uint32 = 0x00fff000
	CTReturnMask  uint32 = 0x1f000000
	CTReturnShift        = 24
	// CTNoOffload is a rule's offload=no, on its connections: the first spare bit (A-157).
	CTNoOffload uint32 = 0x20000000
	PacketMask  uint32 = 0x00000fff
	RouteMask   uint32 = 0x000ff000
)

// Get reads a field with its default applied, for anything holding a plain row.
func Get(o *schema.Object, r schema.Row, name string) schema.Value {
	if v := r.Get(name); !v.IsZero() {
		return v
	}
	if own := declared().Object(o.Path); own != nil {
		o = own // Another package's object has already been through a registry
	}
	if fd := o.Field(name); fd != nil {
		return fd.DefaultValue()
	}
	return schema.Value{}
}

// declared is this package's objects, through a registry, as that's what works defaults out.
var declared = sync.OnceValue(func() *schema.Registry {
	reg, err := schema.NewRegistry(Objects())
	if err != nil {
		panic(err)
	}
	return reg
})

// ZoneNames maps a zone's row id to its name, for enabled and disabled rows alike.
func ZoneNames(c *schema.Config) map[string]string {
	out := map[string]string{}
	for _, r := range c.Rows(ZonePath) {
		out[r.ID] = r.Get("name").Str()
	}
	return out
}

// ZoneOf says which enabled zone holds an interface.
func ZoneOf(c *schema.Config, ifname string) (string, bool) {
	for _, r := range c.Rows(ZonePath) {
		if r.Get("disabled").Bool() {
			continue
		}
		for _, it := range r.Get("interfaces").Items() {
			if it.Str() == ifname {
				return r.Get("name").Str(), true
			}
		}
	}
	return "", false
}

// PortMembers is what's a port of a bridge, a member of a bond or the Ethernet parent of an enabled PPPoE
// client. The firewall never sees these as the place IP traffic goes through: routed traffic arrives on
// the bridge, the bond or the session's own interface (which has its own zone), traffic between a
// bridge's ports stays at layer 2, and a PPPoE session's frames on its parent aren't IP (A-862).
func PortMembers(c *schema.Config) map[string]bool {
	out := map[string]bool{}
	for _, r := range c.Rows("/interface/bridge/port") {
		out[r.Get("interface").Str()] = true
	}
	for _, r := range c.Rows("/interface/bond") {
		for _, m := range r.Get("slaves").Items() {
			out[m.Str()] = true
		}
	}
	for _, r := range c.Rows("/interface/pppoe-client") {
		if !r.Get("disabled").Bool() && r.Get("interface").Str() != "" {
			out[r.Get("interface").Str()] = true
		}
	}
	return out
}

// ZoneInterfaces lists an enabled zone's interfaces.
func ZoneInterfaces(c *schema.Config, zone string) []string {
	var out []string
	for _, r := range c.Rows(ZonePath) {
		if r.Get("disabled").Bool() || r.Get("name").Str() != zone {
			continue
		}
		for _, it := range r.Get("interfaces").Items() {
			out = append(out, it.Str())
		}
	}
	return out
}

// EnabledZones lists enabled zones' names, in the config's order.
func EnabledZones(c *schema.Config) []string {
	var out []string
	for _, r := range c.Rows(ZonePath) {
		if !r.Get("disabled").Bool() {
			out = append(out, r.Get("name").Str())
		}
	}
	return out
}

// zoneWord turns a from or to into a name: self, any, or the zone's.
func zoneWord(names map[string]string, v schema.Value) string {
	s := v.Str()
	if s == "self" || s == "any" {
		return s
	}
	if n, ok := names[s]; ok {
		return n
	}
	return s
}

// Pair is an ordered pair of zones' names, or self.
type Pair struct{ From, To string }

func (p Pair) String() string { return p.From + ">" + p.To }

// Reverse swaps a pair.
func (p Pair) Reverse() Pair { return Pair{p.To, p.From} }

// PolicyRow finds a pair's row. A disabled row counts as no row, so its pair denies.
func PolicyRow(c *schema.Config, p Pair) (schema.Row, bool) {
	r, ok := policies(c)[p]
	return r, ok
}

type policiesKey struct{}

// policies is each pair's row, the first enabled one in Rows order, once per config: the compiler
// asks for a pair's row several times for each of the Z^2 pairs, and validation for each rule
// Shared: never change it.
func policies(c *schema.Config) map[Pair]schema.Row {
	return schema.Derived(c, policiesKey{}, func(c *schema.Config) map[Pair]schema.Row {
		names := ZoneNames(c)
		out := map[Pair]schema.Row{}
		for _, r := range c.Rows(PolicyPath) {
			if r.Get("disabled").Bool() {
				continue
			}
			p := Pair{zoneWord(names, r.Get("from")), zoneWord(names, r.Get("to"))}
			if _, dup := out[p]; !dup {
				out[p] = r
			}
		}
		return out
	})
}

// Stateless reports a pair's tracking. A pair with no row is stateful.
func Stateless(c *schema.Config, p Pair) bool {
	r, ok := PolicyRow(c, p)
	return ok && r.Get("tracking").Str() == "stateless"
}

// RulePairs expands a rule's from and to into pairs. Rule says any matches every zone, and self
// only where the rule says self: an any rule isn't a rule about the router's own traffic.
func RulePairs(c *schema.Config, from, to string) []Pair {
	expand := func(w string) []string {
		if w == "any" {
			return EnabledZones(c)
		}
		return []string{w}
	}
	var out []Pair
	for _, a := range expand(from) {
		for _, b := range expand(to) {
			if a == "self" && b == "self" {
				continue
			}
			out = append(out, Pair{a, b})
		}
	}
	return out
}

// RowPairs is RulePairs for a row of /firewall/rule, with both-directions adding the mirror.
func RowPairs(c *schema.Config, r schema.Row) []Pair {
	names := ZoneNames(c)
	return RulePairs(c, zoneWord(names, r.Get("from")), zoneWord(names, r.Get("to")))
}

func validateZone(c *schema.RowCheck) {
	name := c.Get("name").Str()
	if name == "self" || name == "any" {
		c.Error("E-FW-02", "name", "reserved", name+" is built in, so a zone can't have that name")
	}
	for _, it := range c.Row.Get("interfaces").Items() {
		if it.Str() == "self" || it.Str() == "any" {
			c.Error("E-FW-02", "interfaces", "reserved", it.Str()+" is built in, so an interface can't be assigned to it")
		}
	}
	if len(c.Row.Get("interfaces").Items()) == 0 {
		c.Warn("W-FW-02", "interfaces", "empty", "this zone has no interfaces, so its rules match nothing")
	}
}

func validatePolicy(c *schema.RowCheck) {
	names := ZoneNames(c.Config)
	from, to := zoneWord(names, c.Get("from")), zoneWord(names, c.Get("to"))
	if from == "any" || to == "any" {
		c.Error("E-FW-04", "from", "any", "a policy row is for one pair, so any isn't valid here")
	}
	if c.Get("offload").Bool() && (from == "self" || to == "self") {
		c.Error("E-FW-06", "offload", "self", "flow offload is for what's forwarded, and traffic to or from this box isn't")
	}
	if c.Get("tracking").Str() == "stateless" {
		if c.Get("offload").Bool() {
			c.Error("E-FW-06", "offload", "stateless", "flow offload needs a conntrack entry, which a stateless pair doesn't have")
		}
		if from == "self" || to == "self" {
			c.Error("E-FW-12", "tracking", "self", "a stateless pair can't involve self yet: the route lookup returns nothing usable for local traffic")
		}
	}
	if from == "self" && to == "self" {
		c.Error("E-FW-04", "to", "self-self", "the router's traffic to itself is the loopback row, not a pair")
	}
	for _, off := range []struct{ field, what string }{
		{"implicit-established", "established traffic needs its own rule, so most traffic breaks"},
		{"implicit-icmp-errors", "ICMP errors stop, so path MTU discovery breaks"},
	} {
		if !c.Get(off.field).Bool() {
			c.Warn("W-FW-08", off.field, "implicit-off", "with this off, "+off.what)
		}
	}
	if !c.Get("implicit-invalid-drop").Bool() {
		c.Warn("W-FW-08", "implicit-invalid-drop", "implicit-off", "with this off, what conntrack calls invalid carries on to the rules")
	}
	validatePairConnLimit(c, from)
	validatePairConnRate(c, from)
}

// validatePairConnRate is a pair's per-source new-connection rate (A-835): E-FW-59 on a stateless
// pair; W-FW-66 when the closed connections one source at its rate leaves in the table, for
// tcp-time-wait-timeout, are more than a sixteenth of a set max-entries; W-FW-67 when it's set to none
// on a pair from a WAN zone.
func validatePairConnRate(c *schema.RowCheck, from string) {
	v := c.Get("source-connection-rate").Str()
	stateless := c.Get("tracking").Str() == "stateless"
	if _, _, _, ok := ParseConnRate(v); ok && stateless {
		c.Error("E-FW-59", "source-connection-rate", "stateless", "a connection rate counts conntrack's new connections, which a stateless pair doesn't have")
	}
	wan := from != "self" && ZoneRole(c.Config, from) == "wan"
	if v == "auto" && wan {
		v = DefaultWANConnRate
	}
	n, unit, burst, ok := ParseConnRate(v)
	ct := Singleton(c.Config, CTPath)
	if ok && !stateless && !ct.Get("max-entries").IsZero() {
		r := ConnRate{ConnLimit: ConnLimit{Count: n}, Unit: unit, Burst: burst}
		tw := Get(&Conntrack, ct, "tcp-time-wait-timeout").Int()
		held := int64(r.PerSecond()*float64(tw)) + int64(burst)
		if max := ct.Get("max-entries").Int(); held*16 > max {
			c.Warn("W-FW-66", "source-connection-rate", "table", fmt.Sprintf("one source at %s leaves about %d closed connections in the table, for tcp-time-wait-timeout's %d s, more than a sixteenth of conntrack's max-entries, %d, so %d sources could fill it, and a full table refuses the box's own new connections too",
				v, held, tw, max, (max+held-1)/held))
		}
	}
	if v == "none" && wan && !stateless {
		c.Warn("W-FW-67", "source-connection-rate", "wan-off", "with no rate on a pair from a WAN zone, one source opening and closing connections quickly can fill conntrack's table with closed ones, and a full table refuses the box's own new connections too")
	}
}

// validatePairConnLimit is a pair's per-source connection limit (A-821): E-FW-58 on a stateless
// pair, which has no connections to count; W-FW-64 when a few sources could still fill the table;
// W-FW-65 when it's set to none on a pair from a WAN zone.
func validatePairConnLimit(c *schema.RowCheck, from string) {
	v := c.Get("source-connection-limit").Str()
	n, _ := strconv.Atoi(v)
	if n > 0 && c.Get("tracking").Str() == "stateless" {
		c.Error("E-FW-58", "source-connection-limit", "stateless", "a connection limit counts conntrack's connections, which a stateless pair doesn't have")
	}
	if v == "auto" && from != "self" && ZoneRole(c.Config, from) == "wan" {
		n = DefaultWANConnLimit
	}
	if ct := Singleton(c.Config, CTPath); n > 0 && !ct.Get("max-entries").IsZero() && int64(n)*16 > ct.Get("max-entries").Int() {
		c.Warn("W-FW-64", "source-connection-limit", "table", fmt.Sprintf("%d connections a source is more than a sixteenth of conntrack's max-entries, %d, so %d sources could fill the table, and a full table refuses the box's own new connections too",
			n, ct.Get("max-entries").Int(), (ct.Get("max-entries").Int()+int64(n)-1)/int64(n)))
	}
	if v == "none" && from != "self" && ZoneRole(c.Config, from) == "wan" && c.Get("tracking").Str() != "stateless" {
		c.Warn("W-FW-65", "source-connection-limit", "wan-off", "with no limit on a pair from a WAN zone, one source can fill conntrack's table, and a full table refuses the box's own new connections too")
	}
}

// stateful-only matches, for E-FW-09 and E-FW-10.
// StatefulMatches lists what a row matches on that needs a connection.
func StatefulMatches(get func(string) schema.Value) []string {
	var out []string
	for _, n := range []string{"port-map", "connection-mark", "connection-nat-state", "orig-dst-address", "orig-src-address", "connection-bytes", "connection-direction", "connection-limit", "connection-type"} {
		if !get(n).IsZero() {
			out = append(out, n)
		}
	}
	for _, it := range get("connection-state").Items() {
		if it.Str() != "untracked" {
			out = append(out, "connection-state")
			break
		}
	}
	return out
}

// hasUntracked says whether a row's connection-state names untracked.
func hasUntracked(r schema.Row) bool {
	return slices.ContainsFunc(r.Get("connection-state").Items(), func(v schema.Value) bool { return v.Str() == "untracked" })
}

// numericICMP says whether a value is a number a family has to give meaning to.
var numericICMP = regexp.MustCompile(`^!?[0-9]`)

func validateRule(c *schema.RowCheck) {
	names := ZoneNames(c.Config)
	from, to := zoneWord(names, c.Get("from")), zoneWord(names, c.Get("to"))
	fam := c.Get("family").Str()
	checkICMP(c, fam)

	if from == "self" && !c.Row.Get("in-interface").IsZero() {
		c.Error("E-FW-15", "in-interface", "self", "the router's own traffic has no in-interface")
	}
	if to == "self" && !c.Row.Get("out-interface").IsZero() {
		c.Error("E-FW-15", "out-interface", "self", "traffic to the router has no out-interface")
	}
	if from != "self" && !c.Row.Get("owner-user").IsZero() {
		c.Error("E-FW-15", "owner-user", "self", "only the router's own traffic has a user: owner-user needs from=self")
	}
	// Where a match can be true (A-4760): what the box's own traffic, and traffic to it, can't have.
	if from == "self" {
		if !c.Row.Get("src-mac-address").IsZero() {
			c.Error("E-FW-96", "src-mac-address", "never", "src-mac-address can never be true for the box's own traffic, which has no link-layer header yet")
		}
		if !c.Row.Get("packet-type").IsZero() {
			c.Error("E-FW-96", "packet-type", "never", "the box's own packets are all host, so packet-type can only be always true or never true here: leave it out")
		}
	}
	if to == "self" && slices.ContainsFunc(c.Row.Get("connection-nat-state").Items(), func(v schema.Value) bool { return v.Str() == "srcnat" }) {
		c.Error("E-FW-96", "connection-nat-state", "never", "connection-nat-state=srcnat can never be true on a rule to self: nothing is source-translated before it is delivered to the box")
	}
	if c.Get("reject-with").Str() == "tcp-reset" && !onlyTCP(c.Row.Get("protocol")) {
		c.Error("E-FW-15", "reject-with", "tcp-reset", "tcp-reset needs protocol=tcp")
	}
	checkInterfaceInZone(c, "in-interface", from)
	checkInterfaceInZone(c, "out-interface", to)
	checkPortMapUser(c)
	track := c.Get("track").Str()
	if track != "default" && c.Get("action").Str() != "accept" {
		c.Error("E-FW-09", "action", "track-accepts", "a track= rule only accepts: it decides tracking for what it passes. To drop this, use a rule with track=default")
	}
	if track != "default" && !c.Row.Get("out-interface").IsZero() {
		c.Error("E-FW-09", "out-interface", "raw", "a track= rule compiles at raw priority, ahead of routing, where nothing has an out-interface yet. to= still applies")
	}
	if track != "default" && (from == "self" || to == "self") {
		c.Error("E-FW-16", "track", "self", "a tracking exception can't involve self yet: the route lookup returns nothing usable for local traffic")
	}
	if track != "default" {
		for _, m := range StatefulMatches(c.Row.Get) {
			c.Error("E-FW-09", m, "raw", "a track= rule compiles at raw priority, where "+m+" isn't valid, as conntrack hasn't run")
		}
		for _, mk := range []string{"packet-mark", "routing-mark"} {
			if !c.Row.Get(mk).IsZero() {
				c.Error("E-FW-09", mk, "raw", "a track= rule compiles at raw priority, ahead of any mark a mangle row sets")
			}
		}
		if hasUntracked(c.Row) {
			c.Error("E-FW-09", "connection-state", "raw", "a track= rule compiles at raw priority, where the notrack decision hasn't been made, so connection-state=untracked can't be true there")
		}
		for _, f := range []string{"add-src-to-alias", "add-dst-to-alias"} {
			if !c.Row.Get(f).IsZero() {
				c.Error("E-FW-09", f, "raw-alias", "a track= rule decides tracking at raw priority and adds nothing to an alias. Put the add on an ordinary rule above it")
			}
		}
	}
	if c.Get("stage").Str() == "raw" {
		// It runs ahead of conntrack and routing, so it can only drop, by what a packet carries.
		if c.Get("action").Str() != "drop" {
			c.Error("E-FW-09", "stage", "raw-drops", "stage=raw only drops: it runs ahead of connection tracking, where accepting would decide nothing")
		}
		for _, m := range StatefulMatches(c.Row.Get) {
			c.Error("E-FW-09", m, "raw", "stage=raw runs ahead of conntrack, where "+m+" isn't valid")
		}
		for _, mk := range []string{"packet-mark", "routing-mark"} {
			if !c.Row.Get(mk).IsZero() {
				c.Error("E-FW-09", mk, "raw", "stage=raw runs ahead of any mark a mangle row sets")
			}
		}
		if hasUntracked(c.Row) {
			c.Error("E-FW-09", "connection-state", "raw", "stage=raw runs ahead of the notrack decision, so connection-state=untracked can't be true there")
		}
		if !c.Row.Get("out-interface").IsZero() && from != "self" {
			c.Error("E-FW-09", "out-interface", "raw", "stage=raw runs ahead of routing, where nothing has an out-interface yet. to= still applies")
		}
		for _, f := range []string{"add-src-to-alias", "add-dst-to-alias"} {
			if !c.Row.Get(f).IsZero() {
				c.Error("E-FW-09", f, "raw-alias", "stage=raw drops ahead of connection tracking and adds nothing to an alias. Put the add on an ordinary rule")
			}
		}
		if track != "default" || c.Get("both-directions").Bool() {
			c.Error("E-FW-09", "stage", "raw-alone", "stage=raw is a drop of its own: it takes no track= and no both-directions. Write the reverse as a row of its own")
		}
	}
	if (!c.Row.Get("log-level").IsZero() || !c.Row.Get("log-flags").IsZero()) && Get(&Settings, Singleton(c.Config, SetPath), "log-target").Str() != "kernel" {
		c.Warn("W-FW-51", "log-level", "nflog", "log-level and log-flags are the kernel log's, and log-target is nflog, so they do nothing")
	}
	for _, p := range RulePairs(c.Config, from, to) {
		if Stateless(c.Config, p) {
			if track != "yes" {
				for _, m := range StatefulMatches(c.Row.Get) {
					c.Error("E-FW-10", m, "stateless", fmt.Sprintf("this matches %s, but zone pair %s -> %s is stateless and has no connection state", m, p.From, p.To))
				}
			}
		}
	}
	checkRuleReach(c, RulePairs(c.Config, from, to))
	upgradeNotice(c)
	splitNotice(c)
	checkLimits(c)
	if c.Row.Get("add-src-to-alias").Str() != "" || c.Row.Get("add-dst-to-alias").Str() != "" {
		if !c.Row.Get("alias-timeout").IsZero() && c.Get("alias-timeout").Str() == "0s" || c.Get("alias-timeout").Int() == 0 && c.Row.Get("alias-timeout").String() == "0" {
			c.Warn("W-FW-19", "alias-timeout", "no-timeout", "a rule adding to an alias with no timeout grows the set until its limit")
		}
	}
}

func checkLimits(c *schema.RowCheck) {
	if s := c.Row.Get("src-port"); !s.IsZero() && !portBearing(c) {
		c.Error("E-FW-18", "src-port", "no-protocol", "src-port needs a protocol with ports, or a service")
	}
	if s := c.Row.Get("dst-port"); !s.IsZero() && !portBearing(c) {
		c.Error("E-FW-18", "dst-port", "no-protocol", "dst-port needs a protocol with ports, or a service")
	}
	for _, d := range []string{"dst", "src"} {
		if !c.Row.Get(d+"-service").IsZero() && !c.Row.Get(d+"-port").IsZero() {
			c.Error("E-FW-43", d+"-port", "service-and-port", "this has both "+d+"-service and "+d+"-port, and it isn't clear whether both have to match. Make a service of your own with what you mean")
		}
	}
	for _, field := range []string{"src-port", "dst-port"} {
		for _, it := range c.Row.Get(field).Items() {
			lo, hi, ok := PortRange(strings.TrimPrefix(it.Str(), "!"))
			if !ok || lo > hi {
				c.Error("E-FW-18", field, "range", "a port is 0 to 65535, and a range goes low to high")
			}
		}
	}
	checkMatchValues(c)
}

// checkMatchValues is E-FW-60: the numbers in a row's matches that a field's pattern lets through
// but that nft refuses or that can never be true.
func checkMatchValues(c *schema.RowCheck) {
	bad := func(field, why string) {
		c.Error("E-FW-60", field, "range", fmt.Sprintf("%s %q is out of range: %s", field, c.Row.Get(field).Str(), why))
	}
	// A 16-bit size or a range of them, optionally negated.
	for _, field := range []string{"tcp-mss", "packet-size"} {
		if v := c.Row.Get(field).Str(); v != "" {
			if lo, hi, ok := PortRange(strings.TrimPrefix(v, "!")); !ok || lo > hi {
				bad(field, "a size is 0 to 65535, and a range goes low to high")
			}
		}
	}
	// A TTL or hop limit: 8 bits, with gt:, lt: or ne:, or a range.
	for _, field := range []string{"ttl", "hop-limit"} {
		v := c.Row.Get(field).Str()
		if v == "" {
			continue
		}
		if _, n, rel := strings.Cut(v, ":"); rel {
			if x, err := strconv.Atoi(n); err != nil || x > 255 {
				bad(field, "a value is 0 to 255")
			}
			continue
		}
		a, b, isRange := strings.Cut(v, "-")
		x, err1 := strconv.Atoi(a)
		y := x
		var err2 error
		if isRange {
			y, err2 = strconv.Atoi(b)
		}
		if err1 != nil || err2 != nil || x > 255 || y > 255 || x > y {
			bad(field, "a value is 0 to 255, and a range goes low to high")
		}
	}
	// every:index and denominator:remainder, where the index counts from 0 below the divisor.
	pair := func(field, v, what string) {
		a, b, _ := strings.Cut(v, ":")
		d, err1 := strconv.Atoi(a)
		r, err2 := strconv.Atoi(b)
		if err1 != nil || err2 != nil || d < 1 || r >= d {
			bad(field, what+" is at least 1, and the second number is from 0 to one below it, or the row can never match")
		}
	}
	if v := c.Row.Get("nth").Str(); v != "" {
		pair("nth", v, "every")
	}
	if v := c.Row.Get("symmetric-hash").Str(); v != "" {
		pair("symmetric-hash", v, "the denominator")
	}
	if v := c.Row.Get("hash-split").Str(); v != "" {
		if i := strings.Index(v, ":"); i >= 0 {
			pair("hash-split", v[i+1:], "the denominator")
		}
	}
	if v := c.Row.Get("dst-limit").Str(); v != "" {
		parts := strings.Split(v, ",")
		if len(parts) > 3 {
			if x, err := strconv.Atoi(parts[3]); err != nil || x < 1 || x > 32 {
				bad("dst-limit", "an IPv4 prefix length is 1 to 32")
			}
		}
		if len(parts) > 4 {
			if x, err := strconv.Atoi(parts[4]); err != nil || x < 1 || x > 128 {
				bad("dst-limit", "an IPv6 prefix length is 1 to 128")
			}
		}
		if len(parts) > 3 && !strings.Contains(parts[1], "src") && parts[1] != "addresses-and-dst-port" {
			bad("dst-limit", "prefixes group the source address, and this key has none")
		}
	}
	if v := c.Row.Get("connection-limit").Str(); v != "" {
		parts := strings.Split(v, ",")
		if len(parts) > 1 {
			if x, err := strconv.Atoi(parts[1]); err != nil || x > 32 {
				bad("connection-limit", "an IPv4 prefix length is 0 to 32")
			}
		}
		if len(parts) > 2 {
			if x, err := strconv.Atoi(parts[2]); err != nil || x > 128 {
				bad("connection-limit", "an IPv6 prefix length is 0 to 128")
			}
		}
	}
}

// PortRange reads "443" or "1000-2000".
func PortRange(s string) (lo, hi int, ok bool) {
	a, b, isRange := strings.Cut(s, "-")
	x, err := strconv.Atoi(a)
	if err != nil || x > 65535 {
		return 0, 0, false
	}
	if !isRange {
		return x, x, true
	}
	y, err := strconv.Atoi(b)
	if err != nil || y > 65535 {
		return 0, 0, false
	}
	return x, y, true
}

func portBearing(c *schema.RowCheck) bool {
	if !c.Row.Get("dst-service").IsZero() || !c.Row.Get("src-service").IsZero() {
		return true
	}
	items := c.Row.Get("protocol").Items()
	if len(items) == 0 {
		return false
	}
	for _, it := range items {
		if !slices.Contains([]string{"tcp", "udp", "sctp", "udplite", "dccp", "6", "17", "132", "136", "33"}, it.Str()) {
			return false
		}
	}
	return true
}

func onlyTCP(v schema.Value) bool {
	items := v.Items()
	return len(items) == 1 && items[0].Str() == "tcp"
}

func checkICMP(c *schema.RowCheck, fam string) {
	for _, it := range c.Row.Get("icmp-type").Items() {
		if numericICMP.MatchString(it.Str()) && fam == "both" {
			c.Error("E-FW-08", "icmp-type", "numeric-both", "ICMP and ICMPv6 use different numbers. Use a type's name, or set family=ipv4 or family=ipv6")
		}
		name := strings.TrimPrefix(it.Str(), "!")
		if strings.HasPrefix(it.Str(), "!") && strings.Contains(name, ":") {
			c.Error("E-FW-08", "icmp-type", "negated-code", "a type with a code can't be negated: nft can't say not this type and code together. Negate the type")
		}
		if !numericICMP.MatchString(name) && !KnownICMP(name) {
			c.Error("E-FW-08", "icmp-type", "unknown", "there's no ICMP type called "+name)
		}
	}
	for _, it := range c.Row.Get("protocol").Items() {
		p := strings.TrimPrefix(it.Str(), "!")
		if p == "ipv6-icmp" && fam == "ipv4" || p == "58" && fam == "ipv4" {
			c.Error("E-FW-08", "protocol", "family", "ipv6-icmp can't match on family=ipv4")
		}
		if !KnownProto(p) {
			c.Error("E-FW-08", "protocol", "unknown", "there's no protocol called "+p)
		}
	}
}

func KnownProto(p string) bool {
	if n, err := strconv.Atoi(p); err == nil {
		return n >= 0 && n <= 255
	}
	return slices.Contains(protoNames, p)
}

// protoHelp says what the offered protocol words that are easy to mistake for something else are: ipv6 is a
// protocol (IPv6 inside another packet), not the IP family the rule's family field chooses.
var protoHelp = map[string]string{
	"icmp":      "ICMP; ICMPv6 on an IPv6 rule.",
	"ipv6-icmp": "ICMPv6, for family ipv6 or both.",
	"ipv6":      "IPv6 inside another IP packet (protocol 41). Not the IP family: that is family.",
	"ipip":      "IPv4 inside another IPv4 packet.",
}

var protoNames = []string{"tcp", "udp", "icmp", "ipv6-icmp", "sctp", "udplite", "dccp", "gre", "esp", "ah", "ipip", "ipv6", "ospf", "vrrp", "pim", "igmp", "l2tp"}

func checkInterfaceInZone(c *schema.RowCheck, field, zone string) {
	v := c.Row.Get(field).Str()
	if v == "" || zone == "any" || zone == "self" {
		return
	}
	name := strings.TrimPrefix(v, "!")
	got, ok := ZoneOf(c.Config, name)
	if !ok || got != zone {
		c.Error("E-FW-14", field, "not-in-zone", name+" isn't in zone "+zone)
	}
}

// nptFields are what an nptv6 row is: everything else is refused, as it translates all traffic between
// its prefixes on out-interface, both ways, and a no-nat row above it is how to leave some out.
var nptFields = []string{"action", "family", "inside-prefix", "outside-prefix", "inside-pool", "outside-pool", "proxy-ndp", "proxy-ndp-hold", "proxy-ndp-max", "proxy-ndp-addresses", "out-interface", "name", "comment", "disabled", "log", "log-prefix", "counters", "persistent", "static-port"}

// MapPrefix moves an address from one prefix to another of the same length, keeping its host part, as
// nft's prefix translation does.
func MapPrefix(a netip.Addr, from, to netip.Prefix) netip.Addr {
	x, net := a.As16(), to.Masked().Addr().As16()
	bits := from.Bits()
	if a.Is4() {
		x, net = netip.AddrFrom16(a.As16()).As16(), netip.AddrFrom16(to.Masked().Addr().As16()).As16()
		bits += 96
	}
	for i := 0; i < 16; i++ {
		keep := 0
		switch {
		case bits >= (i+1)*8:
			keep = 8
		case bits > i*8:
			keep = bits - i*8
		}
		mask := byte(0xff << (8 - keep))
		x[i] = net[i]&mask | x[i]&^mask
	}
	out := netip.AddrFrom16(x)
	if a.Is4() {
		return out.Unmap()
	}
	return out
}

// validateNPT is A-173: E-FW-49 for what's wrong with the prefixes, IPv4 above all, and E-WHEN for
// what an nptv6 row can't take.
func validateNPT(c *schema.RowCheck) {
	// A NAT row's family is ipv4 unless it says otherwise, so nptv6 has to say ipv6.
	if f := c.Get("family").Str(); f != "ipv6" {
		c.Error("E-FW-49", "family", "ipv6-only", "nptv6 is IPv6 prefix translation, and IPv4 has none, so this needs family=ipv6, and is "+f+". For IPv4, use netmap, source-nat or masquerade")
	}
	var ps [2]netip.Prefix
	known := true
	for i, field := range []string{"inside-prefix", "outside-prefix"} {
		poolField := strings.TrimSuffix(field, "-prefix") + "-pool"
		v, pv := c.Row.Get(field).Str(), c.Row.Get(poolField).Str()
		switch {
		case v != "" && pv != "":
			c.Error("E-FW-22", poolField, "both", "nptv6 takes "+field+" or "+poolField+", not both")
			return
		case v == "" && pv == "":
			c.Error("E-FW-22", field, "required", "nptv6 needs "+field+" or "+poolField)
			return
		case pv != "":
			// From a pool: its prefix now, which a delegated pool only knows at runtime.
			p, ok, exists := poolPrefix(c.Config, pv)
			if !exists {
				c.Error("E-FW-22", poolField, "no-such-pool", "no /ipv6/pool, or no address on that interface from it, is "+pv)
				return
			}
			if !ok {
				known = false
				continue
			}
			ps[i] = p
			continue
		}
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return
		}
		if p.Addr().Is4() {
			c.Error("E-FW-49", field, "ipv6-only", field+" "+v+" is IPv4, and nptv6 is for IPv6 alone: for IPv4 use netmap or source-nat")
			return
		}
		ps[i] = p
	}
	if known && ps[0].Bits() != ps[1].Bits() {
		c.Error("E-FW-49", "outside-prefix", "length", fmt.Sprintf("the prefixes are /%d and /%d, and the kernel maps n addresses to n, so they have to be one length", ps[0].Bits(), ps[1].Bits()))
	}
	if known && ps[0].Overlaps(ps[1]) {
		c.Error("E-FW-49", "outside-prefix", "overlap", "inside-prefix and outside-prefix overlap, so a translated address could be translated again")
	}
	if c.Row.Get("out-interface").IsZero() {
		c.Error("E-FW-22", "out-interface", "required", "nptv6 needs out-interface: it translates what leaves by it, and what arrives by it for outside-prefix")
	} else if strings.HasPrefix(c.Row.Get("out-interface").Str(), "!") {
		c.Error("E-WHEN", "out-interface", "negated", "nptv6 needs one interface, not all but one")
	}
	for _, f := range c.Object.Fields {
		if !slices.Contains(nptFields, f.Name) && !c.Row.Get(f.Name).IsZero() && !(f.Name == "hairpin" && c.Row.Get(f.Name).IsWord("no")) && !(f.Name == "to-ports" && c.Row.Get(f.Name).IsWord("same")) {
			c.Error("E-WHEN", f.Name, "nptv6", "nptv6 takes no "+f.Name+": it translates everything between its prefixes on out-interface. Put a no-nat row above it to leave some traffic out")
		}
	}
	// On the link's own prefix, nothing answers neighbour discovery for a translated address unless
	// the box does: W-FW-55 without proxy-ndp, and E-FW-50 with it but the interface not answering.
	out := c.Row.Get("out-interface").Str()
	onLink := false
	for _, r := range ipfam.Addresses(c.Config) {
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && !r.Get("disabled").Bool() && r.Get("interface").Str() == out && p.Masked().Overlaps(ps[1]) {
			onLink = true
		}
	}
	proxy := c.Get("proxy-ndp").Bool()
	if onLink && !proxy {
		c.Warn("W-FW-55", "proxy-ndp", "on-link", fmt.Sprintf("outside-prefix %s is on %s's own subnet, and nothing answers neighbour discovery for its translated addresses, so replies won't arrive. Set proxy-ndp, or have the prefix routed to the box", ps[1], out))
	}
	// The hold and the addresses always answered for are proxy-ndp's own, and an address has to be
	// one the row translates: a host's inside address or its outside one. With a pool on a side the
	// prefix isn't known here, so the compiler says which it left out.
	for _, field := range []string{"proxy-ndp-hold", "proxy-ndp-max", "proxy-ndp-addresses"} {
		if !proxy && !c.Row.Get(field).IsZero() {
			c.Error("E-WHEN", field, "when", field+" is for an nptv6 row with proxy-ndp=yes")
		}
	}
	if known {
		for _, it := range c.Row.Get("proxy-ndp-addresses").Items() {
			if a, err := netip.ParseAddr(it.Str()); err == nil && !ps[0].Contains(a) && !ps[1].Contains(a) {
				c.Error("E-FW-49", "proxy-ndp-addresses", "outside-prefixes", fmt.Sprintf("%s is in neither inside-prefix %s nor outside-prefix %s, so this row never translates it and there's nothing to answer for", a, ps[0], ps[1]))
			}
		}
	}
	if proxy {
		answers := false
		for _, r := range c.Config.Rows(ipfam.SettingsIf6) {
			if r.Get("interface").Str() == out && r.Get("proxy-ndp").Bool() {
				answers = true
			}
		}
		if !answers {
			c.Error("E-FW-50", "proxy-ndp", "interface", fmt.Sprintf("proxy-ndp needs proxy-ndp=yes on %s in /ipv6/settings/interface, as the kernel only answers for a proxy entry on an interface that has it", out))
		}
	}
}

// snatUngated warns about a source-nat to an address held on, or routed to the box by, an interface,
// with no out-interface or out-zone tying the rule to that interface (the owner's answer,
// A-1302). When that interface's default fails over, even new flows would leave by the next WAN with
// its address. An address held on a loopback, such as one from a block announced over every WAN,
// is valid by any of them, and isn't warned of.
func snatUngated(c *schema.RowCheck, to string) {
	_, first, last, ok := schema.SplitAddrMatch(to)
	if !ok {
		return
	}
	first, last = first.Unmap(), last.Unmap()
	in := func(a netip.Addr) bool { a = a.Unmap(); return first.Compare(a) <= 0 && a.Compare(last) <= 0 }
	loop := map[string]bool{"lo": true}
	for _, r := range c.Config.Rows("/interface/loopback") {
		loop[r.Get("name").Str()] = true
	}
	held := map[string]bool{}
	for _, r := range ipfam.Addresses(c.Config) {
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && in(p.Addr()) && !r.Get("disabled").Bool() && !loop[r.Get("interface").Str()] {
			held[r.Get("interface").Str()] = true
		}
	}
	for _, r := range ipfam.SettingsIfRows(c.Config) {
		for _, it := range r.Get("routed-prefix").Items() {
			if p, err := netip.ParsePrefix(it.Str()); err == nil && (p.Contains(first) || p.Contains(last)) && !loop[r.Get("interface").Str()] {
				held[r.Get("interface").Str()] = true
			}
		}
	}
	if len(held) == 0 {
		return
	}
	// The gate: every interface the rule can leave by is one that holds the address.
	var out []string
	if v := c.Row.Get("out-interface").Str(); v != "" && !strings.HasPrefix(v, "!") {
		out = append(out, v)
	}
	for _, z := range c.Row.Get("out-zone").Items() {
		for _, zr := range c.Config.Rows(ZonePath) {
			if zr.Get("name").Str() == z.Str() {
				for _, i := range zr.Get("interfaces").Items() {
					out = append(out, i.Str())
				}
			}
		}
	}
	gated := len(out) > 0
	for _, i := range out {
		gated = gated && held[i]
	}
	if gated {
		return
	}
	var names []string
	for n := range held {
		names = append(names, n)
	}
	slices.Sort(names)
	c.Warn("W-FW-70", "to-addresses", "ungated", to+" is on "+strings.Join(names, ", ")+", and this rule can translate traffic leaving by another interface: when that one's default fails over, its flows leave by the next WAN with this address, which that provider drops. Set out-interface to "+names[0]+", or an out-zone of it alone")
}

func validateNAT(c *schema.RowCheck) {
	action := c.Get("action").Str()
	if action == "source-nat" && !c.Row.Get("to-addresses").IsZero() {
		snatUngated(c, c.Row.Get("to-addresses").Str())
	}
	fam := c.Get("family").Str()
	if action == "nptv6" {
		validateNPT(c)
		return
	}
	for _, field := range []string{"inside-prefix", "outside-prefix", "inside-pool", "outside-pool", "proxy-ndp", "proxy-ndp-hold", "proxy-ndp-max", "proxy-ndp-addresses"} {
		if !c.Row.Get(field).IsZero() && !(field == "proxy-ndp" && !c.Row.Get(field).Bool()) {
			c.Error("E-WHEN", field, "when", field+" is for nptv6")
		}
	}
	dest := action == "dest-nat" || action == "redirect"
	checkICMP(c, fam)
	checkLimits(c)
	checkNATReach(c)
	upgradeNotice(c)
	splitNotice(c)
	if dest {
		for _, n := range []string{"out-interface", "out-zone"} {
			if !c.Row.Get(n).IsZero() {
				c.Error("E-FW-17", n, "before-routing", "a destination-side action runs before the route is known, so "+n+" can't apply")
			}
		}
	}
	to := c.Row.Get("to-addresses")
	pm := !c.Row.Get("port-map").IsZero()
	if pm {
		checkPortMapUser(c)
		if action != "dest-nat" {
			c.Error("E-WHEN", "port-map", "when", "port-map is for dest-nat")
		}
		if fam != "ipv4" {
			c.Error("E-FW-19", "port-map", "family", "a port map translates IPv4 only, so the row must be family=ipv4. Its IPv6 entries are pinholes, which a filter row with port-map allows")
		}
		for _, n := range []string{"to-addresses", "hairpin", "companion-accept"} {
			if v := c.Row.Get(n); !v.IsZero() && !v.IsWord("no") && !(n == "companion-accept" && !v.Bool()) {
				c.Error("E-FW-57", n, "port-map", "the port map's entries are the targets, so port-map takes no "+n+". A filter row with port-map is the accept")
			}
		}
		if !c.Get("to-ports").IsWord("same") {
			c.Error("E-FW-57", "to-ports", "port-map", "the port map's entries are the targets, so port-map takes no to-ports")
		}
	}
	switch action {
	case "source-nat", "dest-nat", "netmap":
		if to.IsZero() && !(pm && action == "dest-nat") {
			c.Error("E-FW-22", "to-addresses", "required", action+" needs to-addresses")
		}
	case "masquerade", "no-nat":
		if !to.IsZero() {
			c.Error("E-WHEN", "to-addresses", "when", action+" takes no to-addresses")
		}
		if action == "no-nat" && !c.Get("to-ports").IsWord("same") {
			c.Error("E-WHEN", "to-ports", "when", "no-nat takes no to-ports")
		}
	case "redirect":
		if !to.IsZero() {
			c.Error("E-WHEN", "to-addresses", "when", "redirect goes to the box itself, so it takes no to-addresses")
		}
	}
	if !to.IsZero() {
		if fam == "both" {
			c.Error("E-FW-19", "to-addresses", "family", "a rule of family=both can't take to-addresses, as each family needs its own")
		} else if _, first, _, ok := schema.SplitAddrMatch(to.Str()); ok {
			if first.Is6() != (fam == "ipv6") {
				c.Error("E-FW-19", "to-addresses", "family", "to-addresses is the wrong family for this rule")
			}
		}
		if strings.HasPrefix(to.Str(), "!") {
			c.Error("E-TYPE", "to-addresses", "type", "a target can't be negated")
		}
	}
	checkNATTarget(c, action)
	if !c.Row.Get("static-port").IsZero() && action != "source-nat" && action != "masquerade" {
		c.Warn("W-FW-50", "static-port", "no-effect", "static-port is for source-nat and masquerade, and does nothing on "+action)
	}
	if fam == "both" && action != "masquerade" && action != "no-nat" {
		c.Error("E-FW-19", "family", "both", "family=both is only for masquerade and no-nat")
	}
	if tp := c.Get("to-ports"); !tp.IsWord("same") {
		if !portBearing(c) {
			c.Error("E-FW-18", "to-ports", "no-protocol", "to-ports needs a protocol with ports, or a service")
		}
		if lo, hi, ok := PortRange(tp.Str()); !ok || lo > hi {
			c.Error("E-FW-18", "to-ports", "range", "a port is 0 to 65535, and a range goes low to high")
		}
	}
	if action == "redirect" && c.Get("to-ports").IsWord("same") {
		c.Error("E-FW-22", "to-ports", "required", "redirect needs to-ports")
	}
	if action == "netmap" {
		p := c.Row.Get("src-address")
		if dest || p.IsZero() && c.Row.Get("dst-address").IsZero() {
			c.Error("E-FW-22", "src-address", "netmap", "netmap maps a src-address or dst-address prefix onto to-addresses, so it needs one")
		}
		if !strings.Contains(to.Str(), "/") {
			c.Error("E-FW-22", "to-addresses", "netmap", "netmap needs a prefix")
		}
	}
	if !c.Row.Get("hairpin").IsZero() && !c.Row.Get("hairpin").IsWord("no") && action != "dest-nat" {
		c.Error("E-WHEN", "hairpin", "when", "hairpin is for dest-nat")
	}
	if c.Get("companion-accept").Bool() && !dest {
		c.Error("E-FW-20", "companion-accept", "dest-only", "a companion accept is for destination NAT")
	}
	if action == "dest-nat" {
		if c.Row.Get("dst-address").IsZero() && c.Row.Get("dst-alias").IsZero() && c.Row.Get("dst-interface").IsZero() &&
			c.Row.Get("in-interface").IsZero() && c.Row.Get("in-zone").IsZero() && c.Row.Get("dst-address-type").IsZero() {
			// dst-address-type (local: the box's own addresses, as a container's publish writes) is a
			// destination match too: on the lab every publish drew this warning.
			c.Warn("W-FW-14", "dst-address", "wide", "this has no destination or interface match, so it applies to all routed traffic on this port")
		}
	}
}

// checkPortMapUser is E-FW-57: the map's entries say the protocol and ports, so a row naming one
// can't narrow them as well.
func checkPortMapUser(c *schema.RowCheck) {
	if c.Row.Get("port-map").IsZero() {
		return
	}
	for _, n := range []string{"protocol", "dst-port", "dst-service"} {
		if !c.Row.Get(n).IsZero() {
			c.Error("E-FW-57", n, "port-map", "the port map's entries say the protocol and ports, so port-map takes no "+n)
		}
	}
}

// ManyAddresses says a NAT target holds more than one address, so persistent means something.
func ManyAddresses(s string) bool {
	_, first, last, ok := schema.SplitAddrMatch(s)
	return ok && first != last
}

// checkNATTarget is E-FW-42, W-FW-48 and W-FW-49 (A-110).
func checkNATTarget(c *schema.RowCheck, action string) {
	to := c.Row.Get("to-addresses").Str()
	if to == "" {
		return
	}
	if strings.Contains(to, "/") {
		p, err := netip.ParsePrefix(to)
		if err == nil && p != p.Masked() {
			c.Error("E-FW-42", "to-addresses", "host-bits", fmt.Sprintf("%s has host bits set. It's in %s, which is %s-%s. Write that prefix, or the range of the addresses you mean",
				to, p.Masked(), p.Masked().Addr(), schema.PrefixLast(p)))
		}
	}
	if a, b, isRange := strings.Cut(to, "-"); isRange {
		x, err1 := netip.ParseAddr(a)
		y, err2 := netip.ParseAddr(b)
		if err1 == nil && err2 == nil && y.Less(x) {
			c.Error("E-FW-42", "to-addresses", "range-order", fmt.Sprintf("the range %s ends below where it starts. Did you mean %s-%s?", to, y, x))
		}
	}
	if action != "source-nat" && action != "dest-nat" && action != "netmap" {
		return
	}
	_, first, last, ok := schema.SplitAddrMatch(to)
	if !ok || last.Less(first) {
		return
	}
	// The interfaces it leaves by, as far as config says.
	var ifs []string
	if v := c.Row.Get("out-interface").Str(); v != "" && !strings.HasPrefix(v, "!") {
		ifs = append(ifs, v)
	}
	for _, z := range c.Row.Get("out-zone").Items() {
		if !strings.HasPrefix(z.Str(), "!") {
			ifs = append(ifs, ZoneInterfaces(c.Config, z.Str())...)
		}
	}
	if action == "dest-nat" || len(ifs) == 0 {
		return
	}
	own := map[netip.Addr]bool{}
	for _, r := range ipfam.Addresses(c.Config) {
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && !r.Get("disabled").Bool() {
			own[p.Addr()] = true
		}
	}
	for _, r := range ipfam.Addresses(c.Config) {
		if r.Get("disabled").Bool() || !slices.Contains(ifs, r.Get("interface").Str()) {
			continue
		}
		p, err := netip.ParsePrefix(r.Get("address").Str())
		if err != nil || p.Addr().Is4() != first.Is4() || !p.Masked().Contains(first) && !p.Masked().Contains(last) {
			continue
		}
		var notOurs []string
		for a, n := first, 0; !last.Less(a) && n < 4096; a, n = a.Next(), n+1 {
			if p.Masked().Contains(a) && !own[a] {
				notOurs = append(notOurs, a.String())
			}
		}
		if len(notOurs) > 0 {
			c.Warn("W-FW-48", "to-addresses", "not-ours", fmt.Sprintf("%s is on %s's subnet %s, and %s isn't an address of this box, so nothing answers ARP or neighbour discovery for it and replies won't arrive. Add it to %s, or use addresses routed to the box",
				to, r.Get("interface").Str(), p.Masked(), strings.Join(notOurs[:min(len(notOurs), 4)], ", "), r.Get("interface").Str()))
		}
		if q, err := netip.ParsePrefix(to); err == nil && q.Addr().Is4() && q.Bits() < 31 {
			c.Warn("W-FW-49", "to-addresses", "network-broadcast", fmt.Sprintf("%s includes its network and broadcast addresses, %s and %s, and it's on %s's subnet. Use the range between them", to, q.Masked().Addr(), schema.PrefixLast(q), r.Get("interface").Str()))
		}
	}
}

func validateMangle(c *schema.RowCheck) {
	action := c.Get("action").Str()
	chain := c.Get("chain").Str()
	fam := c.Get("family").Str()
	checkICMP(c, fam)
	checkLimits(c)
	// A row with a count and a rate runs the rate in a chain of its own, and a row that stops the rows
	// of prerouting or output there stops them in a chain of their own (A-3725): the two together have
	// no way to carry on with the rows after, so they are refused.
	if (chain == "prerouting" || chain == "output") && !c.Get("passthrough").Bool() && c.Row.Get("connection-limit").Str() != "" && c.Row.Get("dst-limit").Str() != "" {
		c.Error("E-FW-94", "dst-limit", "count-and-rate", "a mangle row in "+chain+" that stops the rows after it can't carry both connection-limit and dst-limit: set passthrough=yes, or use one of the two, or split it into two rows")
	}
	need := map[string]string{"mark-packet": "new-packet-mark", "mark-connection": "new-connection-mark", "mark-routing": "new-routing-mark", "mark-tin": "new-tin", "set-priority": "set-priority",
		"change-dscp": "new-dscp", "change-ttl": "new-ttl", "change-hop-limit": "new-hop-limit"}
	if n := need[action]; n != "" && c.Row.Get(n).IsZero() {
		c.Error("E-FW-22", n, "required", action+" needs "+n)
	}
	if v := c.Row.Get("new-dscp").Str(); v != "" {
		if x, err := strconv.Atoi(v); err == nil && x > 63 {
			c.Error("E-FW-60", "new-dscp", "range", fmt.Sprintf("new-dscp %q is out of range: a DSCP is 0 to 63", v))
		}
	}
	for _, n := range []string{"new-ttl", "new-hop-limit"} {
		if _, num, set := strings.Cut(c.Row.Get(n).Str(), "set:"); set {
			if x, err := strconv.Atoi(num); err != nil || x > 255 {
				c.Error("E-FW-60", n, "range", fmt.Sprintf("%s %q is out of range: a value is 0 to 255", n, c.Row.Get(n).Str()))
			}
		}
	}
	for _, n := range []string{"new-packet-mark", "new-connection-mark", "new-routing-mark", "new-tin", "new-dscp", "new-ttl", "new-hop-limit"} {
		if !c.Row.Get(n).IsZero() && need[action] != n {
			c.Error("E-WHEN", n, "when", n+" does nothing with action="+action)
		}
	}
	upgradeNotice(c)
	splitNotice(c)
	if chain == "raw-prerouting" {
		if m := StatefulMatches(c.Row.Get); len(m) > 0 {
			c.Error("E-FW-23", m[0], "raw", "conntrack hasn't run at raw priority, so "+m[0]+" can't be matched")
		} else if hasUntracked(c.Row) {
			c.Error("E-FW-23", "connection-state", "raw", "raw-prerouting runs ahead of the notrack decision, so connection-state=untracked can't be true there")
		}
		if !c.Row.Get("owner-user").IsZero() {
			c.Error("E-FW-96", "owner-user", "never", "owner-user can never be true in raw-prerouting: a packet that arrives has no local socket")
		}
		if action == "mark-connection" || action == "restore-mark" || action == "save-mark" {
			c.Error("E-FW-23", "action", "raw", "conntrack hasn't run at raw priority, so "+action+" has nothing to work on")
		}
	}
	if action == "mark-routing" && (chain == "forward" || chain == "input" || chain == "postrouting") {
		c.Error("E-FW-24", "new-routing-mark", "after-routing", "the route is already decided in "+chain)
	}
	if action == "change-mss" {
		clamp := c.Get("new-mss").IsWord("clamp-to-pmtu")
		if clamp && (chain == "prerouting" || chain == "raw-prerouting") {
			c.Error("E-FW-25", "new-mss", "before-routing", "clamp-to-pmtu needs a route, which isn't known yet in "+chain)
		}
		if !c.Row.Get("clamp-interface").IsZero() && chain != "forward" && chain != "output" {
			c.Error("E-WHEN", "clamp-interface", "when", "clamp-interface is for chain=forward or output")
		}
		if v := c.Row.Get("tcp-mss"); !v.IsZero() && !clamp {
			_, hi, ok := PortRange(strings.TrimPrefix(v.Str(), "!"))
			if ok && c.Get("new-mss").Int() > int64(hi) {
				c.Error("E-FW-26", "new-mss", "above-range", "a clamp only lowers, so this can never fire on an MSS at or below that range's top")
			}
		}
		if clamp && c.Row.Get("clamp-interface").IsZero() && len(c.Config.Rows("/routing/rule")) > 0 {
			c.Warn("W-FW-35", "new-mss", "policy-routing", "replies arriving on a link that's only in another routing table won't be clamped. Use clamp-interface, or a fixed value")
		}
	} else {
		for _, n := range []string{"clamp-interface"} {
			if !c.Row.Get(n).IsZero() {
				c.Error("E-WHEN", n, "when", n+" is for change-mss")
			}
		}
		if !c.Row.Get("new-mss").IsZero() {
			c.Error("E-WHEN", "new-mss", "when", "new-mss is for change-mss")
		}
	}
	if action == "change-ttl" && fam == "ipv6" {
		c.Error("E-FW-22", "family", "ttl", "IPv6 has a hop limit: use change-hop-limit")
	}
	if action == "change-hop-limit" && fam == "ipv4" {
		c.Error("E-FW-22", "family", "hop-limit", "IPv4 has a TTL: use change-ttl")
	}
	if chain == "raw-prerouting" || chain == "prerouting" || chain == "input" {
		for _, n := range []string{"out-interface", "out-zone"} {
			if !c.Row.Get(n).IsZero() {
				c.Error("E-FW-17", n, "before-routing", chain+" runs before an out-interface is known")
			}
		}
	}
	if chain == "output" {
		for _, n := range []string{"in-interface", "in-zone"} {
			if !c.Row.Get(n).IsZero() {
				c.Error("E-FW-15", n, "output", "the router's own traffic has no in-interface")
			}
		}
		if !c.Row.Get("src-mac-address").IsZero() {
			c.Error("E-FW-96", "src-mac-address", "never", "src-mac-address can never be true in output: the box's own packets have no link-layer header yet")
		}
		if !c.Row.Get("packet-type").IsZero() {
			c.Error("E-FW-96", "packet-type", "never", "the box's own packets are all host, so packet-type can only be always true or never true in output: leave it out")
		}
	}
	if (chain == "prerouting" || chain == "forward") && !c.Row.Get("owner-user").IsZero() {
		c.Error("E-FW-96", "owner-user", "never", "owner-user can never be true in "+chain+": only the box's own traffic, and what is delivered to its sockets, has a local socket")
	}
}

func validateAlias(c *schema.RowCheck) {
	typ := c.Get("type").Str()
	has := func(n string) bool { return !c.Row.Get(n).IsZero() }
	mustHave := map[string]string{"url-import": "url", "url-refresh": "url", "geoip": "geoip-country", "bgp-asn": "asn", "dynamic-ipv6-host": "interface", "nested": "members"}
	for t, n := range mustHave {
		if typ == t && !has(n) && !(n == "geoip-country" && has("geoip-continent")) {
			c.Error("E-FW-37", n, "required", typ+" needs "+n)
		}
	}
	for _, it := range c.Row.Get("entries").Items() {
		if msg := checkEntry(typ, it.Str()); msg != "" {
			c.Error("E-FW-37", "entries", "suit", msg)
		}
	}
	dup := map[string]bool{}
	for _, it := range c.Row.Get("entries").Items() {
		n := NormalEntry(it.Str())
		if dup[n] {
			c.Error("E-FW-28", "entries", "duplicate", it.Str()+" is listed twice")
		}
		dup[n] = true
	}
	if has("url") {
		u := c.Row.Get("url").Str()
		if !strings.HasPrefix(u, "https://") && !(c.Get("allow-http").Bool() && strings.HasPrefix(u, "http://")) {
			c.Error("E-FW-37", "url", "scheme", "a feed must be HTTPS, unless allow-http is set")
		}
		if has("url-auth") && strings.HasPrefix(u, "http://") {
			c.Warn("W-FW-54", "url-auth", "clear", "url-auth goes to this feed over plain HTTP, where anyone on the way can read it")
		}
	}
}


// NormalEntry gives one spelling of an entry, so two spellings can be compared.
func NormalEntry(s string) string {
	if v, err := schema.AddrMatch.Normalize(s); err == nil {
		return v.Str()
	}
	return strings.ToLower(s)
}

// checkEntry says what's wrong with an entry for its alias's type, or nothing.
func checkEntry(typ, s string) string {
	switch typ {
	case "host":
		if strings.HasPrefix(s, "!") {
			return "an entry can't be negated"
		}
		if strings.Contains(s, "/") {
			return s + " is a prefix. A host alias takes addresses, ranges and hostnames"
		}
		if strings.Contains(s, "-") {
			if _, err := schema.Range.Normalize(s); err == nil {
				return ""
			}
		}
		if _, err := schema.IP.Normalize(s); err == nil {
			return ""
		}
		if _, err := (schema.HostType{}).Normalize(s); err == nil {
			return ""
		}
		return s + " isn't an address, a range or a hostname"
	case "network":
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return s + " isn't a prefix"
		}
		if p != p.Masked() {
			return s + " has bits beyond its mask"
		}
	case "url-import":
		if _, err := schema.AddrMatch.Normalize(s); err != nil || strings.HasPrefix(s, "!") {
			return s + " isn't an address, a prefix or a range"
		}
	case "dynamic-ipv6-host":
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is6() || a.Is4In6() {
			return s + " isn't a host part such as ::10"
		}
		b := a.As16()
		for i := 0; i < 8; i++ {
			if b[i] != 0 {
				return s + " is longer than a host part, as it reaches the first 64 bits"
			}
		}
	}
	return ""
}

type entryIndexKey struct{}

// entryIndex is what validateEntry looks up, built once per config rather than for each entry
// The aliases by name, the last of a name winning, and how many entry rows each alias has
// of each normalised address. Shared: never change it.
type entryIndex struct {
	aliases map[string]schema.Row
	entries map[[2]string]int
}

func entries(c *schema.Config) entryIndex {
	return schema.Derived(c, entryIndexKey{}, func(c *schema.Config) entryIndex {
		x := entryIndex{aliases: map[string]schema.Row{}, entries: map[[2]string]int{}}
		for _, r := range c.Rows(AliasPath) {
			x.aliases[r.Get("name").Str()] = r
		}
		for _, r := range c.Rows(EntryPath) {
			x.entries[[2]string{r.Get("alias").Str(), NormalEntry(r.Get("address").Str())}]++
		}
		return x
	})
}

func validateEntry(c *schema.RowCheck) {
	name := c.Get("alias").Str()
	x := entries(c.Config)
	alias, found := x.aliases[name]
	if !found {
		c.Error("E-REF", "alias", "reference", "there's no alias called "+name)
		return
	}
	typ := alias.Get("type").Str()
	if typ != "host" && typ != "network" && typ != "dynamic-ipv6-host" && typ != "url-import" {
		c.Error("E-FW-37", "alias", "suit", "a "+typ+" alias takes no entries")
		return
	}
	if msg := checkEntry(typ, c.Get("address").Str()); msg != "" {
		c.Error("E-FW-37", "address", "suit", msg)
	}
	if typ == "dynamic-ipv6-host" {
		if a, err := netip.ParseAddr(c.Get("address").Str()); err == nil {
			b := a.As16()
			if b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 && b[12] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 0 {
				c.Warn("W-FW-34", "address", "empty-host", "this host part is zero, so it names the prefix's own router anycast address")
			}
			if b[0] != 0 || b[1] != 0 || b[2] != 0 || b[3] != 0 || b[4] != 0 || b[5] != 0 || b[6] != 0 || b[7] != 0 {
				c.Warn("W-FW-34", "address", "too-long", "this host part is longer than a /64 leaves room for. On a shorter prefix it may fit, and where it doesn't, it's left out")
			}
		}
	}
	norm := NormalEntry(c.Get("address").Str())
	others := x.entries[[2]string{name, norm}]
	if r, ok := c.Config.Row(EntryPath, c.Row.ID); ok && r.Get("alias").Str() == name && NormalEntry(r.Get("address").Str()) == norm {
		others-- // the row itself
	}
	if others > 0 {
		c.Error("E-FW-28", "address", "duplicate", "this alias already has this entry")
	}
	for _, it := range alias.Get("entries").Items() {
		if NormalEntry(it.Str()) == norm {
			c.Error("E-FW-28", "address", "duplicate", "this alias already has this entry in its entries")
			break
		}
	}
}

func validateDatabase(c *schema.RowCheck) {
	switch c.Get("provider").Str() {
	case "maxmind":
		if c.Row.Get("account-id").IsZero() || c.Row.Get("license-key").IsZero() {
			c.Error("E-FW-37", "account-id", "credentials", "provider=maxmind needs account-id and license-key")
		}
	case "file":
		if c.Row.Get("file").IsZero() && c.Row.Get("asn-file").IsZero() {
			c.Error("E-FW-37", "file", "required", "provider=file needs file or asn-file")
		}
	}
	if u := c.Row.Get("url").Str(); u != "" {
		switch {
		case !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://"):
			c.Error("E-FW-48", "url", "scheme", "url must start with https://, or http:// with allow-http")
		case !strings.Contains(u, "{edition}"):
			c.Error("E-FW-48", "url", "edition", "url needs {edition} where each edition's name goes, as each is a file of its own")
		case strings.HasPrefix(u, "http://") && !c.Get("allow-http").Bool():
			c.Error("E-FW-48", "url", "clear", "the licence key would go to this mirror over plain HTTP, where anyone on the way can read it. Use https://, or set allow-http if the path is trusted")
		case strings.HasPrefix(u, "http://"):
			c.Warn("W-FW-54", "url", "clear", "the licence key goes to this mirror over plain HTTP, where anyone on the way can read it")
		}
	}
	for field, provider := range map[string]string{"url": "maxmind", "city-file": "file"} {
		if !c.Row.Get(field).IsZero() && c.Get("provider").Str() != provider {
			c.Error("E-WHEN", field, "when", field+" is for provider="+provider)
		}
	}
}

func validateService(c *schema.RowCheck) {
	protos := c.Row.Get("protocol").Items()
	portful := len(protos) > 0
	for _, p := range protos {
		if !slices.Contains([]string{"tcp", "udp", "sctp", "udplite", "dccp"}, p.Str()) {
			portful = false
		}
		if !KnownProto(p.Str()) {
			c.Error("E-FW-31", "protocol", "unknown", "there's no protocol called "+p.Str())
		}
	}
	for _, field := range []string{"dst-port", "src-port"} {
		if !c.Row.Get(field).IsZero() && !portful {
			c.Error("E-FW-31", field, "no-ports", field+" needs protocols that all have ports")
		}
		for _, it := range c.Row.Get(field).Items() {
			if lo, hi, ok := PortRange(it.Str()); !ok || lo > hi {
				c.Error("E-FW-31", field, "range", "a port is 0 to 65535, and a range goes low to high")
			}
		}
	}
	for _, it := range c.Row.Get("icmp-type").Items() {
		if !KnownICMP(it.Str()) {
			c.Error("E-FW-31", "icmp-type", "unknown", "there's no ICMP type called "+it.Str())
		}
	}
	if len(protos) == 0 && c.Row.Get("members").IsZero() && c.Row.Get("icmp-type").IsZero() {
		c.Error("E-FW-31", "protocol", "empty", "a service needs a protocol, ICMP types or members")
	}
}


// TimeoutValues is every state of a policy, as the object holds it: its own value, or
// /firewall/conntrack's, or the kernel's default where that's unset too.
func TimeoutValues(c *schema.Config, policy schema.Row) []TimeoutValue {
	ct := singleton(c, CTPath)
	proto := Get(&CTTimeout, policy, "protocol").Str()
	var out []TimeoutValue
	for _, s := range TimeoutStates {
		if s.Proto != proto {
			continue
		}
		v := TimeoutValue{State: s, Seconds: int64(s.Default)}
		switch {
		case !policy.Get(s.Field).IsZero():
			v.Seconds, v.Own = policy.Get(s.Field).Int(), true
		case s.Conntrack != "":
			v.Seconds = Get(&Conntrack, ct, s.Conntrack).Int()
		}
		out = append(out, v)
	}
	return out
}

// TimeoutValue is one state's seconds, and whether the policy set it itself.
type TimeoutValue struct {
	State   TimeoutState
	Seconds int64
	Own     bool
}

// TimeoutPolicy finds an enabled or disabled policy by name.
func TimeoutPolicy(c *schema.Config, name string) (schema.Row, bool) {
	for _, r := range c.Rows(TimeoutPath) {
		if r.Get("name").Str() == name {
			return r, true
		}
	}
	return schema.Row{}, false
}

func validateConntrack(c *schema.RowCheck) {
	if m, b := c.Row.Get("max-entries"), c.Row.Get("buckets"); !m.IsZero() && !b.IsZero() && m.Int() > b.Int()*8 {
		c.Warn("W-FW-21", "max-entries", "chains", "max-entries much above buckets makes long hash chains, which slow every lookup")
	}
	if hi, lo := c.Get("frag6-high-thresh").Int(), c.Get("frag6-low-thresh").Int(); hi < lo {
		c.Error("E-FW-61", "frag6-high-thresh", "order", "frag6-high-thresh has to be at least frag6-low-thresh, as the kernel refuses a high threshold below the low one")
	}
	if !c.Get("acct").Bool() {
		c.Warn("W-FW-22", "acct", "acct", "with this off, bytes and packets disappear from /firewall/connection")
	}
	if !c.Get("timestamp").Bool() {
		c.Warn("W-FW-22", "timestamp", "timestamp", "with this off, age disappears from /firewall/connection")
	}
	if c.Get("liberal-tcp-tracking").Bool() {
		c.Warn("W-FW-24", "liberal-tcp-tracking", "liberal", "this is for troubleshooting: only out-of-window RSTs are invalid")
	}
}

func validateSettings(c *schema.RowCheck) {
	if !c.Get("implicit-nd").Bool() {
		c.Warn("W-FW-08", "implicit-nd", "implicit-off", "with this off, IPv6 stops on the router, as neighbour discovery is dropped")
	}
	if c.Get("flow-offload").Str() == "hardware-if-available" {
		c.Warn("W-FW-27", "flow-offload", "hardware", "hardware offload isn't built, so this behaves as software")
	}
}

// poolPrefix is what an nptv6 pool field names, where config alone says: a static pool's prefix,
// or its piece at an address's explicit subnet-id. ok is false for what's only known at runtime,
// and exists says whether the pool, and the address for <interface>@<pool>, are there at all.
func poolPrefix(c *schema.Config, ref string) (p netip.Prefix, ok, exists bool) {
	iface, name, piece := "", ref, false
	if i := strings.Index(ref, "@"); i > 0 {
		iface, name, piece = ref[:i], ref[i+1:], true
	}
	var row schema.Row
	for _, r := range c.Rows("/ipv6/pool") {
		if r.Get("name").Str() == name {
			row, exists = r, true
		}
	}
	if !exists {
		return p, false, false
	}
	pp, err := netip.ParsePrefix(row.Get("prefix").Str())
	static := err == nil
	if !piece {
		return pp.Masked(), static, true
	}
	exists = false
	sid := ""
	for _, a := range ipfam.Addresses(c) {
		if a.Get("interface").Str() == iface && a.Get("from-pool").Str() == name {
			exists, sid = true, a.Get("subnet-id").Str()
		}
	}
	if !exists || !static || sid == "" || sid == "auto" {
		return p, false, exists
	}
	length := 64
	if v := row.Get("prefix-length"); !v.IsZero() {
		length = int(v.Int())
	}
	n, perr := strconv.ParseUint(sid, 16, 64)
	if perr != nil || length < pp.Bits() {
		return p, false, true
	}
	return pool.Nth(pp, length, n), true, true
}

// ProtoNames are the protocol names a rule takes, for the compiler's test that each reaches nft in
// a form nft takes on the target.
func ProtoNames() []string { return slices.Clone(protoNames) }

// Package services declares the M7 services the core runs or configures: the mDNS relay, SNMP and
// NTP. Each object's catalogue is in docs/spec/settings/services.md.
package services

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// MDNSRelayPath is the mDNS relay (A-109).
const MDNSRelayPath = "/ip/mdns-relay"

const (
	live    = schema.Live
	restart = schema.Restart
	general = "General"
)

var anyStr = schema.String(1 << 16)
var anyList = schema.List(schema.String(1<<16), 0)
var counter = schema.Int(0, 1<<62)

func f(name string, t schema.Type, def any, impact schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Default: def, Impact: impact, Group: group, Help: help}
}

func req(name string, t schema.Type, impact schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Required: true, Impact: impact, Group: group, Help: help}
}

func st(name string, t schema.Type, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: t, Help: help}
}

var plainName = schema.Matching(64, `^[A-Za-z0-9][A-Za-z0-9._-]*$`, "must be a name: letters, digits, dots, dashes and underscores, starting with a letter or digit")

// ServiceType is an RFC 6763 service type as written, such as _googlecast._tcp, or the word any.
var ServiceType = schema.Canonical(64, func(s string) (string, error) {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")), nil
})

var serviceTypeRE = regexp.MustCompile(`^_[a-z0-9]([a-z0-9-]{0,13}[a-z0-9])?\._(tcp|udp)$`)

// ValidServiceType reports whether s is _name._tcp or _name._udp, with RFC 6335's name rules.
func ValidServiceType(s string) bool {
	return serviceTypeRE.MatchString(s) && !strings.Contains(s, "--")
}

// MDNSRelay is one relay rule.
var MDNSRelay = schema.Object{
	Path: MDNSRelayPath, Title: "mDNS relay", Kind: schema.Collection, Key: "name",
	Help: "Relays mDNS discovery one way, by service type, from where devices are to where clients are. The IoT side learns nothing of the LAN, and casting itself still needs a firewall rule.",
	Fields: []schema.Field{
		req("name", plainName, live, general, "The rule's name."),
		req("from", schema.Set(schema.IfName, 64), live, general, "The interfaces the devices are on: where discovery is relayed from."),
		req("to", schema.Set(schema.IfName, 64), live, general, "The interfaces the clients are on: where discovery is relayed to."),
		f("direction", schema.Enum("one-way", "both"), "one-way", live, general, "one-way relays from from to to. both also relays to's services back to from, with the same filters."),
		req("services", schema.Set(ServiceType, 64), live, general, "Service types to relay, such as _googlecast._tcp, or any. any tells to everything from has."),
		f("family", schema.Enum("both", "ipv4", "ipv6"), "both", live, general, "Which multicast groups to relay: 224.0.0.251 (ipv4), ff02::fb (ipv6), or both."),
		f("from-address", schema.Set(schema.String(256), 256), nil, live, "Filters", "Only answers from these addresses, prefixes, or host and network aliases are relayed. Empty is any."),
		f("instance-name", schema.Set(schema.String(64), 64), nil, live, "Filters", "Patterns for instance names, * matching any run of characters, without case. Empty is any."),
		f("rate-limit", schema.Int(1, 10000).In("packet/s"), 50, live, "Filters", "Packets a second, per family, that the rule relays. What's over is dropped and counted."),
		f("disabled", schema.Bool, false, live, general, "Keep the rule, and stop relaying."),
	},
	Status: []schema.StatusField{
		st("state", schema.StateWords("running=ok,waiting=warning,disabled=off,failed=error").Detailed(), "running, waiting (some of the rule's interfaces aren't there) or disabled."),
		st("waiting", anyList, "The rule's interfaces that aren't there."),
		st("queries-relayed", schema.JSON(256), "mDNS queries relayed, per family."),
		st("answers-relayed", schema.JSON(256), "mDNS answers relayed, per family."),
		st("goodbyes-relayed", schema.JSON(256), "Records with a TTL of 0 (a device going away) relayed, per family."),
		st("dropped", schema.JSON(1024), "Packets dropped, counted by reason."),
		st("seen", schema.JSON(1<<20), "Each service instance relayed: name, type, host, addresses, interface, last seen."),
		st("name-conflicts", schema.JSON(1<<16), "Each name not relayed because a host on the other side claims it."),
	},
	Actions: []schema.Action{
		{Name: "browse", Shows: schema.ShowsTable, ShowsKey: "instances", Needs: "read", ReadOnly: true, Scope: schema.ScopeRow, Help: "What's on from for the rule's types now, without relaying anything.", Args: []schema.Field{
			{Name: "wait", Type: schema.Duration(100e6, 10e9), Default: "2s", Help: "How long to listen for answers."},
		}},
	},
	Validate: validateMDNS,
}

func validateMDNS(c *schema.RowCheck) {
	from, to := strs(c.Get("from")), strs(c.Get("to"))
	for _, i := range from {
		if slices.Contains(to, i) {
			c.Error("E-MDNS-1", "to", "both-sides", i+" is in both from and to")
		}
	}
	for _, s := range strs(c.Get("services")) {
		if s == "any" {
			c.Warn("W-MDNS-3", "services", "any", "services=any relays every type, so to learns everything from has")
			continue
		}
		if !ValidServiceType(s) {
			c.Error("E-MDNS-2", "services", "form", s+" isn't a service type: _name._tcp or _name._udp, the name 1 to 15 letters, digits and dashes")
		}
	}
	for _, a := range strs(c.Get("from-address")) {
		if _, err := netip.ParsePrefix(a); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(a); err == nil {
			continue
		}
		typ := ""
		for _, r := range c.Config.Rows("/firewall/alias-list") {
			if r.Get("name").Str() == a {
				typ = r.Get("type").Str()
			}
		}
		switch typ {
		case "host", "network":
			checkAliasReadable(c, a)
		case "":
			c.Error("E-MDNS-3", "from-address", "unknown", a+" isn't an address, a prefix, or an alias's name")
		default:
			c.Error("E-MDNS-3", "from-address", "alias-type", "alias "+a+" is "+typ+": only host and network aliases, whose entries are in config, can be read here")
		}
	}
	for _, p := range strs(c.Get("instance-name")) {
		if p == "" || len(p) > 63 {
			c.Error("E-MDNS-4", "instance-name", "length", "a pattern is 1 to 63 bytes, an instance label's limit")
		}
	}
}

func strs(v schema.Value) []string {
	var out []string
	for _, it := range v.Items() {
		out = append(out, it.Str())
	}
	return out
}

// LintMDNS is the relay's whole-config rules: zones, WANs and overlapping rules.
func LintMDNS(c *schema.LintCheck) {
	rows := c.Config.Rows(MDNSRelayPath)
	if len(rows) == 0 {
		return
	}
	wans := wanInterfaces(c.Config)
	into := map[string]map[string]string{} // interface, then type, to the rule and set it came from
	for _, r := range rows {
		if r.Get("disabled").Bool() {
			continue
		}
		name := r.Get("name").Str()
		from, to := strs(r.Get("from")), strs(r.Get("to"))
		for _, i := range append(slices.Clone(from), to...) {
			zone, zoneID, ok := zoneOf(c.Config, i)
			switch {
			case !ok:
				c.Warn(schema.Problem{Code: "W-MDNS-1", Path: MDNSRelayPath, ID: r.ID, Field: "from", Rule: "no-zone",
					Message: i + " is in no zone, so nothing lets mDNS reach the box there"})
			case !zoneAllowsMDNS(c.Config, zoneID):
				c.Warn(schema.Problem{Code: "W-MDNS-1", Path: MDNSRelayPath, ID: r.ID, Field: "from", Rule: "zone",
					Message: "zone " + zone + " doesn't allow mdns to the box, so the rule hears nothing on " + i + " until it does"})
			}
			if wans[i] {
				c.Warn(schema.Problem{Code: "W-MDNS-2", Path: MDNSRelayPath, ID: r.ID, Field: "from", Rule: "wan",
					Message: i + " looks like a WAN: a NAT row or a default route goes out of it"})
			}
		}
		sides := [][2][]string{{from, to}}
		if r.Get("direction").Str() == "both" {
			sides = append(sides, [2][]string{to, from})
		}
		for _, s := range sides {
			set := strings.Join(sortedCopy(s[0]), ",")
			for _, dst := range s[1] {
				if into[dst] == nil {
					into[dst] = map[string]string{}
				}
				for _, typ := range strs(r.Get("services")) {
					if was, ok := into[dst][typ]; ok && !strings.HasSuffix(was, " "+set) {
						c.Warn(schema.Problem{Code: "W-MDNS-4", Path: MDNSRelayPath, ID: r.ID, Field: "services", Rule: "overlap",
							Message: "rules " + strings.SplitN(was, " ", 2)[0] + " and " + name + " both relay " + typ + " into " + dst + " from different interfaces, which a client there sees as one list"})
					} else if !ok {
						into[dst][typ] = name + " " + set
					}
				}
			}
		}
	}
}

func sortedCopy(s []string) []string {
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}

// zoneOf names an interface's zone, and gives its row id, which policies and rules refer to it by.
func zoneOf(c *schema.Config, iface string) (string, string, bool) {
	for _, z := range c.Rows("/firewall/zone") {
		if z.Get("disabled").Bool() {
			continue
		}
		if slices.Contains(strs(z.Get("interfaces")), iface) {
			return z.Get("name").Str(), z.ID, true
		}
	}
	return "", "", false
}

// zoneAllowsMDNS reads the config the way the firewall does, roughly: the zone's pair to self
// accepts by default, or an accept rule from the zone (or any) to self covers UDP 5353 with no
// narrowing by address or interface. It's for a warning, so a narrower rule that does let mDNS
// through only costs a warning that's wrong.
func zoneAllowsMDNS(c *schema.Config, zone string) bool {
	return allowsToSelf(c, zone, "mdns", "udp", 5353)
}

// allowsToSelf is that check for any service: zone is the zone's row id.
func allowsToSelf(c *schema.Config, zone, service, proto string, port int) bool {
	for _, p := range c.Rows("/firewall/policy") {
		if p.Get("from").Str() == zone && p.Get("to").Str() == "self" && !p.Get("disabled").Bool() {
			if a := p.Get("default-action"); a.Str() == "accept" {
				return true
			}
		}
	}
	for _, r := range c.Rows("/firewall/rule") {
		if r.Get("disabled").Bool() {
			continue
		}
		from := r.Get("from").Str()
		if (from != zone && from != "any") || r.Get("to").Str() != "self" {
			continue
		}
		if a := r.Get("action"); !a.IsZero() && a.Str() != "accept" {
			continue
		}
		if fam := r.Get("family"); !fam.IsZero() && fam.Str() != "both" {
			continue
		}
		narrowed := false
		for _, n := range []string{"src-address", "dst-address", "src-alias", "dst-alias", "in-interface", "src-port", "src-service"} {
			if v := r.Get(n); len(v.Items()) > 0 || v.Str() != "" {
				narrowed = true
			}
		}
		if narrowed {
			continue
		}
		svcs := strs(r.Get("dst-service"))
		protos := strings.Join(strs(r.Get("protocol")), ",") + r.Get("protocol").Str()
		ports := strs(r.Get("dst-port"))
		switch {
		case slices.Contains(svcs, service):
			return true
		case len(svcs) == 0 && protos == "" && len(ports) == 0:
			return true
		case len(svcs) == 0 && strings.Contains(protos, proto) && (len(ports) == 0 || portsCover(ports, port)):
			return true
		}
	}
	return false
}

func portsCover(ports []string, port int) bool {
	for _, p := range ports {
		lo, hi, _ := strings.Cut(p, "-")
		if hi == "" {
			hi = lo
		}
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil {
			continue
		}
		if a <= port && port <= b {
			return true
		}
	}
	return false
}

// wanInterfaces are the out-interfaces of masquerade and source NAT rows, and the interfaces of
// default routes.
func wanInterfaces(c *schema.Config) map[string]bool {
	out := map[string]bool{}
	for _, r := range c.Rows("/firewall/nat") {
		if a := r.Get("action").Str(); a == "masquerade" || a == "source-nat" {
			for _, i := range strs(r.Get("out-interface")) {
				out[strings.TrimPrefix(i, "!")] = true
			}
			if s := r.Get("out-interface").Str(); s != "" {
				out[strings.TrimPrefix(s, "!")] = true
			}
		}
	}
	for _, r := range ipfam.Routes(c) {
		p, err := netip.ParsePrefix(r.Get("dst-address").Str())
		if err != nil || p.Bits() != 0 {
			continue
		}
		for _, g := range strs(r.Get("gateway")) {
			if _, dev := schema.SplitGateway(g); dev != "" {
				out[dev] = true
			}
		}
	}
	return out
}

// Objects returns this package's objects.
func Objects() []*schema.Object {
	return append([]*schema.Object{&MDNSRelay, &SNMP, &SNMPUser, &SNMPTarget, &NTPClient, &NTPSource, &NTPServer}, LLDPObjects()...)
}

// Lint is this package's whole-config rules.
func Lint(c *schema.LintCheck) {
	LintMDNS(c)
	LintSNMP(c)
	LintLLDP(c)
	LintServiceFirewall(c)
}

// Package nd declares router advertisements: /ipv6/nd for each interface that advertises,
// and /ipv6/nd/prefix for each prefix it advertises (services.md).
package nd

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

const (
	live    = schema.Live
	general = "General"
)

// Paths.
const (
	NDPath      = "/ipv6/nd"
	PrefixPath  = "/ipv6/nd/prefix"
	PoolPath    = "/ipv6/pool"
	AddressPath = "/ipv6/address"
)

func f(name string, t schema.Type, def any, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Default: def, Impact: live, Group: group, Help: help}
}

func st(name string, t schema.Type, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: t, Help: help}
}

var (
	anyStr   = schema.String(512)
	counter  = schema.Int(0, 1<<62)
	lifetime = schema.Or(schema.Int(0, 1<<32-2).In("s"), "unlimited")
	pref     = schema.Enum("low", "medium", "high")
	poolName = regexpLabel
)

var regexpLabel = `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`

// DNSEntry is what `dns` takes: an IPv6 address, an interface, or <interface>@<pool>.
var DNSEntry = schema.Canonical(64, canonDNS)

// RouteEntry is what `route` takes: an IPv6 prefix, or a pool's name.
var RouteEntry = schema.Canonical(64, canonRoute)

// ClientEntry is what clients takes: an IPv6 address, or one after ! to leave out.
var ClientEntry = schema.Canonical(64, canonClient).WithSample("2001:db8::9")

func canonClient(s string) (string, error) {
	neg := strings.HasPrefix(s, "!")
	a, err := netip.ParseAddr(strings.TrimPrefix(s, "!"))
	if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
		return "", errors.New("must be an IPv6 address with no zone, with ! before it to leave it out")
	}
	if neg {
		return "!" + a.String(), nil
	}
	return a.String(), nil
}

func canonDNS(s string) (string, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		if !a.Is6() || a.Is4In6() || a.Zone() != "" {
			return "", errors.New("must be an IPv6 address with no zone, an interface, or <interface>@<pool>")
		}
		return a.String(), nil
	}
	ifn, pool, at := strings.Cut(s, "@")
	if _, err := schema.IfName.Normalize(ifn); err != nil {
		return "", errors.New("must be an IPv6 address, an interface, or <interface>@<pool>")
	}
	if at {
		if _, err := schema.Label.Normalize(pool); err != nil {
			return "", errors.New("the part after @ must be a pool's name")
		}
	}
	return s, nil
}

func canonRoute(s string) (string, error) {
	if strings.Contains(s, ":") || strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() {
			return "", errors.New("must be an IPv6 prefix or a pool's name")
		}
		if p.Masked() != p {
			return "", errors.New("a route's prefix has no host bits, as 2001:db8:5::/48")
		}
		return p.String(), nil
	}
	if _, err := schema.Label.Normalize(s); err != nil {
		return "", errors.New("must be an IPv6 prefix or a pool's name")
	}
	return s, nil
}

// ND is one interface's router advertisements.
var ND = schema.Object{
	Path: NDPath, Title: "Router advertisements", Kind: schema.Collection, Key: "interface",
	Help:     "Router advertisements on one interface, from radvd: the prefixes on it, DNS, routes and timers.",
	Validate: validateND,
	Fields: []schema.Field{
		{Name: "interface", Type: schema.IfName, Required: true, Impact: live, Group: general, Help: "May not exist yet: radvd starts advertising when it appears."},
		f("advertise", schema.Bool, true, general, "Send router advertisements on this interface. Off, none are sent and hosts here learn nothing from this box."),
		f("managed-address-configuration", schema.Bool, false, "Flags", "The M (managed) flag: hosts ask DHCPv6 for their addresses. A warning is raised when no /ipv6/dhcp-server serves the interface."),
		f("other-configuration", schema.Bool, false, "Flags", "The O (other) flag: hosts ask DHCPv6 for other settings, such as DNS servers, while still making their own addresses."),
		f("reachable-time", schema.Int(0, 3600000).In("ms"), 0, "Timers", "Milliseconds hosts treat a neighbour as reachable after it confirms. 0 leaves it to hosts."),
		f("retransmit-interval", schema.Int(0, 1<<32-1).In("ms"), 0, "Timers", "Milliseconds between the neighbour solicitations hosts send. 0 leaves it to hosts."),
		f("hop-limit", schema.Int(0, 255), 64, "Timers", "The hop limit hosts put in the packets they send. 0 leaves it to hosts."),
		f("ra-lifetime", schema.Int(0, 65535).In("s"), nil, "Router", "Seconds hosts keep this router as a default router: 0, or from ra-interval's max up to 9000. 0 means this box is not a default router. Unset is 3 times ra-interval's max."),
		f("ra-preference", pref, "medium", "Router", "The preference hosts give this router as a default router: low, medium or high."),
		f("ra-interval", schema.Matching(16, `^[0-9]{1,5}-[0-9]{1,5}$`, "must be min-max in seconds, as 198-600").WithSample("198-600"), "198-600", "Timers", "The time between unsolicited advertisements, as min-max in seconds. The max is 4 to 1800, and the min at least 3 and at most 0.75 times the max."),
		f("mtu", schema.Int(0, 65535).In("bytes"), 0, "Router", "The MTU hosts use on this link, in bytes, 1280 or more. 0 sends none."),
		f("advertise-mac-address", schema.Bool, true, "Router", "Send the source link-layer address option, so hosts needn't ask for this router's MAC."),
		f("advertise-dns", schema.Bool, true, "DNS", "Send the dns servers to hosts as RDNSS (RFC 8106)."),
		f("dns", schema.List(DNSEntry, 127), nil, "DNS", "DNS servers: IPv6 addresses, <interface> for its one global IPv6 address, or <interface>@<pool> for its address from that pool, each followed with no commit."),
		f("dns-lifetime", lifetime, nil, "DNS", "Seconds hosts keep the DNS servers, or unlimited. Unset is 3 times ra-interval's max."),
		f("dns-register", schema.Enum("none", "static-only", "all"), "all", "DNS", "Whether addresses hosts made for themselves on this interface are named in /ip/dns from the neighbour table. The method only names hosts with a static IPv4 lease, so static-only is all; none names nothing here, whether the row advertises or not."),
		f("dnssl", schema.List(dhcpsrv.DomainName, 64), nil, "DNS", "The DNS search domains sent to hosts, as DNSSL (RFC 8106)."),
		f("dnssl-lifetime", lifetime, nil, "DNS", "Seconds hosts keep the search domains, or unlimited. Unset is 3 times ra-interval's max."),
		f("route", schema.List(RouteEntry, 64), nil, "Routes", "Route Information Options: IPv6 prefixes, or a pool's name for its whole prefix."),
		f("route-lifetime", lifetime, nil, "Routes", "Seconds hosts keep the routes, or unlimited. Unset is 3 times ra-interval's max."),
		f("route-preference", pref, "medium", "Routes", "The preference hosts give every route of this entry: low, medium or high."),
		f("advertise-pool-route", schema.Bool, true, "Routes", "A route for each delegated pool a prefix here comes from, as RFC 7084 L-3 asks."),
		f("remove-adv-on-exit", schema.Bool, false, "Router", "Have radvd send a zero router lifetime when it stops. Off, so a restart doesn't drop hosts' default route."),
		f("pref64", schema.PrefixType{Family: "ipv6"}, nil, "NAT64", "The NAT64 prefix hosts should use (RFC 8781): /32, /40, /48, /56, /64 or /96. Flintwall does no NAT64, so something on the path has to translate for this prefix."),
		f("pref64-lifetime", schema.Int(0, 65528).In("s"), nil, "NAT64", "Seconds hosts keep the NAT64 prefix. Unset is the lesser of 3 times ra-interval's max and 65528."),
		f("captive-portal-url", schema.String(2048), nil, general, "An external captive portal's API URL, RFC 8910, as https://."),
		f("default-router", schema.Enum("auto", "always", "never"), "auto", "Router", "auto advertises ra-lifetime only while the table this LAN's traffic uses has an IPv6 default route, and a ULA-only LAN only behind nptv6, as RFC 7084 G-4, G-5 and ULA-5 ask, and 0 at once when it goes. always and never don't look."),
		f("ra-delay", schema.Int(1, 65535).In("s"), 3, "Timers", "The least time between multicast RAs, solicited ones included."),
		f("dns-flush-on-exit", schema.Bool, false, "DNS", "When radvd stops, its last RA sends the DNS servers at a lifetime of 0."),
		f("dnssl-flush-on-exit", schema.Bool, false, "DNS", "When radvd stops, its last RA sends the search list at a lifetime of 0."),
		f("route-remove-on-exit", schema.Bool, false, "Routes", "When radvd stops, its last RA sends the routes at a lifetime of 0."),
		f("unicast-only", schema.Bool, false, "Delivery", "No unsolicited RAs: each solicitation is answered by unicast. For links with no multicast."),
		f("unrestricted-unicast", schema.Bool, false, "Delivery", "With clients, still answer solicitations from hosts not in the list."),
		f("ra-solicited-unicast", schema.Bool, true, "Delivery", "Answer a solicitation by unicast rather than multicast, as RFC 7772 recommends."),
		f("advertise-interval", schema.Bool, false, "Timers", "Send the Advertisement Interval option, so hosts can tell sooner when this router has gone."),
		f("clients", schema.List(ClientEntry, 64), nil, "Delivery", "Only these hosts, by unicast: IPv6 addresses, and ! before one to never advertise to it."),
		f("ra-src-address", schema.List(schema.IPType{Family: "ipv6"}, 16), nil, "Router", "Send from the first of these the interface has. Link-local, as hosts drop RAs from anything else."),
	},
	Status: []schema.StatusField{
		st("state", schema.StateWords("running=ok,waiting-for-interface=warning,retiring=warning,disabled=off,not-advertising=off,radvd-down=error"), "running, waiting-for-interface, retiring, disabled, not-advertising or radvd-down."),
		st("advertised-prefixes", schema.List(anyStr, 512), "Each prefix with its lifetimes, deprecating ones too."),
		st("advertised-routes", schema.List(anyStr, 128), "Each route with its lifetime."),
		st("advertised-dns", schema.List(anyStr, 128), "The DNS servers the dns entries resolved to, and any still waiting to resolve."),
		st("warnings", schema.List(anyStr, 64), "What the commit checker said about this entry."),
		st("ras-sent", schema.Counter("count"), "Router advertisements sent on the interface."),
		st("rss-received", schema.Counter("count"), "Router solicitations received on the interface."),
		st("ras-received", schema.Counter("count"), "Router advertisements received on the interface. Above zero means another router advertises here."),
		st("last-ra-sent", schema.Time, "When ras-sent last went up."),
		st("other-routers", schema.List(anyStr, 64), "Other routers heard advertising here, with their prefixes."),
		st("advertised-router-lifetime", schema.Timespan("s").OrUnlimited(), "The router lifetime going out now, after default-router."),
		st("default-route", anyStr, "With default-router auto: the table this LAN's traffic uses, and whether it has an IPv6 default route now."),
	},
	Actions: []schema.Action{
		{Name: "send-now", Scope: schema.ScopeObject, Help: "Has radvd reread its config, which sends an RA on every interface at once."},
	},
}

// Prefix is one advertised prefix.
var Prefix = schema.Object{
	Path: PrefixPath, Title: "Advertised prefixes", Kind: schema.Collection,
	Help:     "A prefix advertised on an interface, literal or from a pool.",
	Validate: validatePrefix,
	Fields: []schema.Field{
		f("prefix", schema.PrefixType{Family: "ipv6"}, nil, general, "The prefix to advertise. Set this or from-pool."),
		f("from-pool", schema.Matching(63, poolName, "must be a pool's name").Suggesting(PoolPath, "name"), nil, general, "Take the prefix from this /ipv6/pool, following it with no commit."),
		f("subnet-id", schema.Matching(4, `^[0-9a-fA-F]{1,4}$`, "must be up to 4 hex digits").WithSample("1"), nil, general, "Which piece of the pool. Unset is the piece the interface's own address from that pool takes."),
		{Name: "interface", Type: schema.IfName, Required: true, Impact: live, Group: general, Help: "Where it's advertised."},
		f("on-link", schema.Bool, true, "Flags", "The L flag: hosts treat addresses in the prefix as on this link, and send traffic for them directly."),
		f("autonomous", schema.Bool, true, "Flags", "The A flag: hosts make their own addresses in the prefix (SLAAC). Needs a /64."),
		f("valid-lifetime", lifetime, 86400, "Lifetimes", "Seconds addresses made from the prefix stay valid, or unlimited. Capped for a prefix from a delegation to what is left upstream."),
		f("preferred-lifetime", lifetime, 14400, "Lifetimes", "Seconds addresses made from the prefix are preferred, or unlimited. Capped for a prefix from a delegation to what is left upstream."),
		f("decrement-lifetimes", schema.Bool, false, "Lifetimes", "Count the advertised lifetimes down in real time, so hosts see them run out, rather than restarting them in every advertisement."),
		f("deprecate-on-remove", schema.Bool, true, "Removal", "Keep advertising it with a preferred lifetime of 0 for deprecate-for when it's removed or disabled."),
		f("deprecate-for", schema.Duration(0, 7*24*time.Hour), "2h", "Removal", "How long a removed prefix is deprecated for."),
		f("deprecate-valid-lifetime", schema.Int(0, 1<<32-2).In("s"), 7200, "Removal", "Seconds. The valid lifetime advertised while the prefix is deprecating."),
		f("deprecate-on-exit", schema.Bool, false, "Removal", "When radvd stops, its last RA deprecates this prefix: preferred 0, valid a little over 2 hours. Only with one router advertising it."),
		f("router-address", schema.Bool, false, "Flags", "Send the box's own address on the interface in place of the prefix, the R flag, as Mobile IPv6 needs."),
		f("dhcp6-pd-preferred", schema.Bool, false, "Flags", "The P flag, RFC 9762: hosts should ask for a prefix by DHCPv6 rather than make addresses."),
	},
	Status: []schema.StatusField{
		st("state", schema.StateWords("advertised=ok,deprecating=warning,waiting-for-pool=warning,waiting-for-nd=warning,disabled=off"), "advertised, deprecating, waiting-for-pool, waiting-for-nd or disabled."),
		st("on-interface", schema.Bool, "Whether an address on the interface lies in the prefix."),
		st("deprecating-until", anyStr, "When a deprecating prefix stops being advertised."),
		st("effective-prefix", schema.InterfaceAddress, "The prefix now, from the pool or as written."),
		st("advertised-valid-lifetime", schema.Timespan("s").OrUnlimited(), "The valid lifetime going out now, after the caps."),
		st("advertised-preferred-lifetime", schema.Timespan("s").OrUnlimited(), "The preferred lifetime going out now, after the caps."),
	},
	Actions: []schema.Action{
		{Name: "remove-now", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Skips deprecation: the prefix goes out once more with preferred and valid lifetimes of 0, and then not at all."},
	},
}

// Objects returns this package's objects.
func Objects() []*schema.Object { return []*schema.Object{&ND, &Prefix} }

// Interval reads ra-interval as min and max seconds.
func Interval(s string) (lo, hi int, ok bool) {
	a, b, cut := strings.Cut(s, "-")
	if !cut {
		return 0, 0, false
	}
	x, err1 := strconv.Atoi(a)
	y, err2 := strconv.Atoi(b)
	return x, y, err1 == nil && err2 == nil
}

func validateND(c *schema.RowCheck) {
	iface := c.Row.Get("interface").Str()
	for _, o := range c.Config.Rows(NDPath) {
		if o.ID != c.Row.ID && o.Get("interface").Str() == iface {
			c.Error("E-ND-1", "interface", "two-entries", "another /ipv6/nd entry already advertises on "+iface)
		}
	}
	lo, hi, ok := Interval(c.Get("ra-interval").Str())
	switch {
	case !ok:
		c.Error("E-ND-2", "ra-interval", "form", "ra-interval is min-max in seconds, as 198-600")
	case hi < 4 || hi > 1800:
		c.Error("E-ND-2", "ra-interval", "max", "ra-interval's max is 4 to 1800 seconds (RFC 4861; radvd refuses more)")
	case lo < 3 || float64(lo) > 0.75*float64(hi):
		c.Error("E-ND-2", "ra-interval", "min", fmt.Sprintf("ra-interval's min is at least 3 and at most 0.75 times its max, %d here", hi*3/4))
	}
	if v := c.Row.Get("ra-lifetime"); !v.IsZero() {
		if n := v.Int(); n == 0 {
			c.Warn("W-ND-3", "ra-lifetime", "not-a-router", "with ra-lifetime 0 hosts here get no default router from this box")
		} else if n > 9000 {
			c.Error("E-ND-3", "ra-lifetime", "above-9000", "a router lifetime is at most 9000 seconds (RFC 4861; radvd refuses more)")
		} else if ok && n < int64(hi) {
			c.Error("E-ND-3", "ra-lifetime", "below-interval", fmt.Sprintf("a router lifetime is 0 or at least ra-interval's max, %d", hi))
		}
	}
	if m := c.Get("mtu").Int(); m != 0 && m < 1280 {
		c.Error("E-ND-4", "mtu", "below-1280", "IPv6 needs an MTU of at least 1280")
	} else if m != 0 {
		if im := ifaceMTU(c.Config, iface); im > 0 && m > im {
			c.Warn("W-ND-6", "mtu", "above-interface", fmt.Sprintf("the interface's own MTU is %d, so hosts would send packets it can't take", im))
		}
	}
	pools := map[string]bool{}
	for _, p := range c.Config.Rows(PoolPath) {
		pools[p.Get("name").Str()] = true
	}
	for _, it := range c.Row.Get("route").Items() {
		s := it.Str()
		if !strings.Contains(s, ":") && !pools[s] {
			c.Error("E-ND-5", "route", "no-such-pool", "no /ipv6/pool is called "+s)
		}
	}
	for _, it := range c.Row.Get("dns").Items() {
		s := it.Str()
		if _, err := netip.ParseAddr(s); err == nil {
			continue
		}
		ifn, pool, at := strings.Cut(s, "@")
		if at {
			if !pools[pool] {
				c.Error("E-ND-6", "dns", "no-such-pool", "no /ipv6/pool is called "+pool)
			}
			continue
		}
		if n := globalV6(c.Config, ifn); n > 1 {
			c.Error("E-ND-6", "dns", "more-than-one", fmt.Sprintf("%s has %d global IPv6 addresses, so name the one with %s@<pool> or as an address", ifn, n, ifn))
		}
	}
	if s := c.Row.Get("pref64").Str(); s != "" {
		p, err := netip.ParsePrefix(s)
		switch {
		case err != nil || !p.Addr().Is6():
			c.Error("E-ND-7", "pref64", "ipv6", "pref64 is an IPv6 prefix")
		case p.Bits() != 32 && p.Bits() != 40 && p.Bits() != 48 && p.Bits() != 56 && p.Bits() != 64 && p.Bits() != 96:
			c.Error("E-ND-7", "pref64", "length", "pref64 is a /32, /40, /48, /56, /64 or /96")
		default:
			c.Warn("W-ND-5", "pref64", "no-nat64", "Flintwall does no NAT64, so something on the path has to translate for this prefix")
		}
	}
	for _, it := range c.Row.Get("ra-src-address").Items() {
		if a, err := netip.ParseAddr(it.Str()); err == nil && !a.IsLinkLocalUnicast() {
			c.Error("E-ND-9", "ra-src-address", "link-local", it.Str()+" isn't link-local, and hosts drop an RA from anything else (RFC 4861 6.1.2)")
		}
	}
	if !c.Get("remove-adv-on-exit").Bool() {
		for _, name := range []string{"dns-flush-on-exit", "dnssl-flush-on-exit", "route-remove-on-exit"} {
			if c.Get(name).Bool() {
				c.Warn("W-ND-8", name, "no-last-ra", "radvd sends its last RA only with remove-adv-on-exit on, so this does nothing")
			}
		}
	}
	if c.Get("unrestricted-unicast").Bool() && len(c.Row.Get("clients").Items()) == 0 {
		c.Warn("W-ND-7", "unrestricted-unicast", "no-clients", "unrestricted-unicast only changes anything with clients")
	}
	if s := c.Row.Get("captive-portal-url").Str(); s != "" {
		if u, err := url.Parse(s); err != nil || u.Scheme != "https" || u.Host == "" {
			c.Error("E-ND-8", "captive-portal-url", "https", "the captive portal API is an https:// URL")
		}
	}
	if ok {
		floor := int64(3 * hi)
		for _, name := range []string{"dns-lifetime", "dnssl-lifetime"} {
			if v := c.Row.Get(name); !v.IsZero() && !v.IsWord("unlimited") && v.Int() != 0 && v.Int() < floor {
				c.Warn("W-ND-1", name, "below-3x", fmt.Sprintf("RFC 8106 asks for at least 3 times ra-interval's max, %d", floor))
			}
		}
	}
	dhcp6 := false
	for _, r := range c.Config.Rows("/ipv6/dhcp-server") {
		if r.Get("interface").Str() == iface && !r.Get("disabled").Bool() {
			dhcp6 = true
		}
	}
	if c.Get("managed-address-configuration").Bool() && !dhcp6 {
		c.Warn("W-ND-2", "managed-address-configuration", "no-server", "no /ipv6/dhcp-server row serves "+iface+", so hosts need a DHCPv6 server elsewhere")
	}
	if c.Get("advertise").Bool() && !dhcp6 && (!c.Get("advertise-dns").Bool() || len(c.Row.Get("dns").Items()) == 0) {
		c.Warn("W-ND-4", "dns", "no-dns", "hosts on "+iface+" that use SLAAC get no IPv6 DNS server: set dns, or serve one by DHCPv6")
	}
}

// globalV6 counts the global IPv6 addresses an interface has in config, a pool's included.
func globalV6(c *schema.Config, iface string) int {
	n := 0
	for _, a := range ipfam.Addresses(c) {
		if a.Get("interface").Str() != iface || a.Get("disabled").Bool() {
			continue
		}
		if a.Get("from-pool").Str() != "" {
			n++
			continue
		}
		p, err := netip.ParsePrefix(a.Get("address").Str())
		if err == nil && p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() && !p.Addr().IsLoopback() {
			n++
		}
	}
	return n
}

func ifaceMTU(c *schema.Config, iface string) int64 {
	for _, path := range []string{"/interface/ethernet", "/interface/vlan", "/interface/bridge", "/interface/bond", "/interface/wireguard", "/interface/usb-tether"} {
		for _, r := range c.Rows(path) {
			if r.Get("name").Str() == iface || (r.Get("name").Str() == "" && r.Get("default-name").Str() == iface) {
				if v := r.Get("mtu"); !v.IsZero() && !v.IsWord("auto") {
					return v.Int()
				}
				return 0
			}
		}
	}
	return 0
}

func validatePrefix(c *schema.RowCheck) {
	p := c.Row.Get("prefix").Str()
	pool := c.Row.Get("from-pool").Str()
	if (p == "") == (pool == "") {
		c.Error("E-NDP-1", "prefix", "one-of", "set prefix or from-pool, one of them")
	}
	pl, vl := c.Get("preferred-lifetime"), c.Get("valid-lifetime")
	if !vl.IsWord("unlimited") && (pl.IsWord("unlimited") || pl.Int() > vl.Int()) {
		c.Error("E-NDP-2", "preferred-lifetime", "above-valid", "preferred-lifetime can't be above valid-lifetime")
	}
	iface := c.Row.Get("interface").Str()
	if pool != "" {
		found := false
		for _, r := range c.Config.Rows(PoolPath) {
			if r.Get("name").Str() == pool {
				found = true
			}
		}
		if !found {
			c.Error("E-NDP-4", "from-pool", "no-such-pool", "no /ipv6/pool is called "+pool)
		}
	} else if !c.Row.Get("subnet-id").IsZero() {
		c.Error("E-NDP-4", "subnet-id", "needs-from-pool", "a subnet-id picks a piece of a pool, so it needs from-pool")
	}
	if p != "" {
		pp, err := netip.ParsePrefix(p)
		if err != nil || !pp.Addr().Is6() {
			c.Error("E-NDP-5", "prefix", "ipv6", "an advertised prefix is IPv6")
			return
		}
		for _, o := range c.Config.Rows(PrefixPath) {
			if o.ID != c.Row.ID && o.Get("interface").Str() == iface && o.Get("prefix").Str() != "" {
				if op, err := netip.ParsePrefix(o.Get("prefix").Str()); err == nil && op.Masked() == pp.Masked() {
					c.Error("E-NDP-3", "prefix", "twice", pp.Masked().String()+" is already advertised on "+iface)
				}
			}
		}
		if c.Get("autonomous").Bool() && pp.Bits() != 64 {
			c.Warn("W-NDP-2", "autonomous", "not-64", "hosts only make addresses in a /64, so autonomous does nothing here")
		}
		on := false
		for _, a := range ipfam.Addresses(c.Config) {
			if a.Get("interface").Str() != iface || a.Get("from-pool").Str() != "" {
				continue
			}
			if ap, err := netip.ParsePrefix(a.Get("address").Str()); err == nil && pp.Masked().Contains(ap.Addr()) {
				on = true
			}
		}
		if !on {
			c.Warn("W-NDP-1", "prefix", "not-on-interface", "no address on "+iface+" lies in "+pp.Masked().String())
		}
	}
	if c.Get("deprecate-on-exit").Bool() {
		for _, r := range c.Config.Rows(NDPath) {
			if r.Get("interface").Str() == iface && !r.Get("remove-adv-on-exit").Bool() {
				c.Warn("W-NDP-5", "deprecate-on-exit", "no-last-ra", "radvd sends its last RA only with remove-adv-on-exit on the interface's /ipv6/nd entry, so this does nothing")
			}
		}
	}
	if c.Get("dhcp6-pd-preferred").Bool() {
		served := false
		for _, r := range c.Config.Rows("/ipv6/dhcp-server") {
			if r.Get("interface").Str() == iface && r.Get("delegate-pool").Str() != "" && !r.Get("disabled").Bool() {
				served = true
			}
		}
		if !served {
			c.Warn("W-NDP-4", "dhcp6-pd-preferred", "no-delegation", "the P flag asks hosts for prefix delegation, and no /ipv6/dhcp-server row delegates on "+iface)
		}
	}
	nd := false
	for _, r := range c.Config.Rows(NDPath) {
		if r.Get("interface").Str() == iface && !r.Get("disabled").Bool() {
			nd = true
		}
	}
	if !nd {
		c.Warn("W-NDP-3", "interface", "no-nd", "no enabled /ipv6/nd entry on "+iface+", so nothing advertises this")
	}
}

package routing

import (
	"net/netip"
	"sort"
	"strconv"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/iface"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// routeInfo is one enabled unicast route, as the rules below need it.
type routeInfo struct {
	row      schema.Row
	dst      netip.Prefix
	gateways []string
	table    string
}

func mainRoutes(c *schema.Config) []routeInfo {
	var out []routeInfo
	for _, r := range ipfam.Routes(c) {
		if r.Get("disabled").Bool() {
			continue
		}
		if t := r.Get("type").Str(); t != "" && t != "unicast" {
			continue
		}
		dst, err := netip.ParsePrefix(r.Get("dst-address").Str())
		if err != nil {
			continue
		}
		table := r.Get("routing-table").Str()
		if table == "" {
			table = "main"
		}
		out = append(out, routeInfo{row: r, dst: dst, gateways: Gateways(r), table: table})
	}
	return out
}

// through reports whether a route goes through an interface, by name or by a gateway on it.
func (r routeInfo) through(name string) bool {
	for _, g := range r.gateways {
		if _, dev := schema.SplitGateway(g); dev == name {
			return true
		}
	}
	return false
}

// escapes reports a route for this address, at least as specific as the tunnel's own, that
// doesn't go through the tunnel, so the outer packets have a way out.
func escapes(routes []routeInfo, a netip.Addr, tunnel string, than int) bool {
	for _, r := range routes {
		if r.table == "main" && !r.through(tunnel) && r.dst.Contains(a) && r.dst.Bits() > than {
			return true
		}
	}
	return false
}

// markHasRule reports a rule that matches a mark. A mask counts: the rule sees the bits it asks for.
func markHasRule(c *schema.Config, mark int64) bool {
	for _, r := range c.Rows(Rule.Path) {
		v := r.Get("fwmark")
		if v.IsZero() || r.Get("disabled").Bool() {
			continue
		}
		mask := int64(0xffffffff)
		if m := r.Get("fwmask"); !m.IsZero() {
			mask = m.Int()
		}
		if v.Int()&mask == mark&mask {
			return true
		}
	}
	return false
}

func wgFwmark(r schema.Row) int64 {
	v := r.Get("fwmark")
	if v.IsZero() || v.IsWord("none") {
		return 0
	}
	return v.Int()
}

// InterfaceOf gives the interface a route's first gateway leaves by, from the config alone.
func InterfaceOf(c *schema.Config, gateway string) string {
	a, dev := schema.SplitGateway(gateway)
	if dev != "" || !a.IsValid() {
		return dev
	}
	for _, r := range ipfam.Addresses(c) {
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && p.Masked().Contains(a) && !r.Get("disabled").Bool() {
			return r.Get("interface").Str()
		}
		if n, err := netip.ParseAddr(r.Get("network").Str()); err == nil && n == a {
			return r.Get("interface").Str()
		}
	}
	return ""
}

// endpointPathMTU is the smallest MTU the outer packets meet leaving the box, from the config
// alone. Longest match in main, connected first. Not knowing is not a finding.
func endpointPathMTU(c *schema.Config, routes []routeInfo, a netip.Addr) (int64, string, bool) {
	best := -1
	dev := ""
	var mtu int64
	for _, r := range ipfam.Addresses(c) {
		p, err := netip.ParsePrefix(r.Get("address").Str())
		if err == nil && !r.Get("disabled").Bool() && p.Masked().Contains(a) && p.Bits() > best {
			best, dev, mtu = p.Bits(), r.Get("interface").Str(), 0
		}
	}
	for _, r := range routes {
		if r.table != "main" || !r.dst.Contains(a) || r.dst.Bits() <= best || len(r.gateways) == 0 {
			continue
		}
		best, dev, mtu = r.dst.Bits(), InterfaceOf(c, r.gateways[0]), 0
		if v := r.row.Get("mtu"); !v.IsZero() {
			mtu = v.Int()
		}
	}
	if mtu > 0 {
		return mtu, "this route's mtu", true
	}
	if dev == "" {
		return 0, "", false
	}
	if m, ok := iface.EffectiveMTU(c, dev); ok && m > 0 {
		return m, dev, true
	}
	return 0, "", false
}

// Lint is what no single row can see: routes against tunnels and peers (T-WG-1), and interface
// names the routing objects use (A-27).
func Lint(c *schema.LintCheck) {
	routes := mainRoutes(c.Config)
	lintWireGuard(c, routes)
	lintTunnels(c, routes)
	lintReturnPath(c)
	lintInterfaceNames(c)
}

func lintWireGuard(c *schema.LintCheck, routes []routeInfo) {
	cfg := c.Config
	for _, t := range cfg.Rows(iface.WireGuard.Path) {
		name := t.Get("name").Str()
		disabled := t.Get("disabled").Bool()
		mark := wgFwmark(t)
		if mark != 0 && !markHasRule(cfg, mark) {
			c.Warn(schema.Problem{Code: "W-WG-MARK", Path: iface.WireGuard.Path, ID: t.ID, Field: "fwmark", Rule: "no-rule",
				Message: "no routing rule refers to this mark, so it does nothing"})
		}
		// A marked tunnel's outer packets go wherever the rule says, not by main.
		keptOut := mark != 0 && markHasRule(cfg, mark)
		var allowed []netip.Prefix
		mtu := int64(1420)
		if v := t.Get("mtu"); !v.IsZero() {
			mtu = v.Int()
		}
		for _, p := range c.EffectiveRows(iface.WireGuardPeer.Path) {
			if p.Get("interface").Str() != t.ID || p.Get("disabled").Bool() {
				continue
			}
			for _, it := range p.Get("allowed-address").Items() {
				if a, err := netip.ParsePrefix(it.Str()); err == nil {
					allowed = append(allowed, a)
				}
			}
			ep, err := netip.ParseAddr(p.Get("endpoint-address").Str())
			if err != nil || disabled {
				continue // no endpoint, or a hostname, which the watcher checks when it has an answer
			}
			if !keptOut {
				for _, r := range routes {
					if r.table == "main" && r.through(name) && r.dst.Contains(ep) && !escapes(routes, ep, name, r.dst.Bits()) {
						c.Error(schema.Problem{Code: "E-WG-LOOP", Path: ipfam.RoutePathOf(r.row), ID: r.row.ID, Field: "dst-address", Rule: "covers-endpoint",
							Message: "this route through " + name + " covers a peer's endpoint, " + ep.String() + ", and nothing more specific gets it out another way, so encrypted packets would go back into the tunnel. Add a route for the endpoint by the WAN"})
					}
				}
			}
			if pm, via, ok := endpointPathMTU(cfg, routes, ep); ok && mtu+80 > pm {
				c.Warn(schema.Problem{Code: "W-WG-PATHMTU", Path: iface.WireGuard.Path, ID: t.ID, Field: "mtu", Rule: "over-path",
					Message: "mtu " + strconv.FormatInt(mtu, 10) + " plus 80 of overhead is over the " + strconv.FormatInt(pm, 10) + " of " + via + ", the way to a peer's endpoint"})
			}
		}
		for _, r := range routes {
			if !r.through(name) {
				continue
			}
			ok := false
			for _, a := range allowed {
				if a.Overlaps(r.dst) {
					ok = true
				}
			}
			if !ok {
				c.Warn(schema.Problem{Code: "W-WG-NOPEER", Path: ipfam.RoutePathOf(r.row), ID: r.row.ID, Field: "dst-address", Rule: "no-peer-allows",
					Message: "no enabled peer of " + name + " allows this, so the kernel would drop it, reporting Required key not available"})
			}
		}
	}
}

func lintTunnels(c *schema.LintCheck, routes []routeInfo) {
	for _, o := range []*schema.Object{&iface.GRE, &iface.IPIP, &iface.SIT, &iface.VXLAN} {
		for _, t := range c.Config.Rows(o.Path) {
			name := t.Get("name").Str()
			remote, err := netip.ParseAddr(t.Get("remote-address").Str())
			if err != nil || t.Get("disabled").Bool() {
				continue
			}
			for _, r := range routes {
				if r.table == "main" && r.through(name) && r.dst.Contains(remote) && !escapes(routes, remote, name, r.dst.Bits()) {
					c.Error(schema.Problem{Code: "E-TUN-LOOP", Path: ipfam.RoutePathOf(r.row), ID: r.row.ID, Field: "dst-address", Rule: "covers-remote",
						Message: "this route through " + name + " covers its far end, " + remote.String() + ", and nothing more specific gets it out another way, so the tunnel's own packets would go back into it"})
				}
			}
		}
	}
}

// ReturnLimit is how many interfaces the return path can pin. The connection mark holds a field
// this wide. See settings/routing.md.
const ReturnLimit = 31

// DefaultInterfaces lists the interfaces with a default route in the config, on any table. It's
// what return-path=auto counts. An address gateway counts by the address that reaches it, so a
// route that can't be placed from the config alone doesn't count. A PPP client's default counts by
// its add-default-route settings: the route is a dynamic row only while the session is up, and the
// session's interface is a WAN either way, whose table holds its blackhole while it's down.
func DefaultInterfaces(c *schema.Config) []string {
	seen := map[string]bool{}
	for _, r := range mainRoutes(c) {
		if r.dst.Bits() != 0 {
			continue
		}
		for _, g := range r.gateways {
			if dev := InterfaceOf(c, g); dev != "" {
				seen[dev] = true
			}
		}
	}
	// By path, as the PPP schema imports this package.
	for _, path := range []string{"/interface/pppoe-client", "/interface/l2tp-client"} {
		for _, r := range c.Rows(path) {
			if r.Get("disabled").Bool() || r.Get("name").Str() == "" {
				continue
			}
			if r.Get("use-ipv4").Str() != "no" && r.Get("add-default-route").Bool() || r.Get("use-ipv6").Str() != "no" && r.Get("add-default-route6").Bool() {
				seen[r.Get("name").Str()] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func lintReturnPath(c *schema.LintCheck) {
	if defaults := DefaultInterfaces(c.Config); len(defaults) > ReturnLimit {
		c.Error(schema.Problem{Code: "E-RET-MAX", Path: settingsPath, Field: "return-path", Rule: "too-many",
			Message: "more than " + strconv.Itoa(ReturnLimit) + " interfaces have a default route, which is more than the return path can pin"})
	}
}

// lintInterfaceNames extends A-27 to routing: an interface name a row used to define, that a
// route, rule or check still uses, is refused. A name no row ever defined can still be waiting.
func lintInterfaceNames(c *schema.LintCheck) {
	if c.Previous == nil {
		return
	}
	names := iface.Names(c.Config)
	prev := iface.Names(c.Previous)
	report := func(path, id, field, name string) {
		if _, ok := names[name]; ok || name == "" {
			return
		}
		if p, was := prev[name]; was {
			c.Error(schema.Problem{Code: "E-IF-REF", Path: path, ID: id, Field: field, Rule: "reference",
				Message: "this names " + name + ", which " + p + " no longer defines. Change this first, or in the same commit"})
		}
	}
	for _, r := range ipfam.Routes(c.Config) {
		for _, g := range Gateways(r) {
			_, dev := schema.SplitGateway(g)
			report(ipfam.RoutePathOf(r), r.ID, "gateway", dev)
		}
	}
	for _, r := range c.Config.Rows(Rule.Path) {
		report(Rule.Path, r.ID, "interface", r.Get("interface").Str())
		report(Rule.Path, r.ID, "oif", r.Get("oif").Str())
	}
	for _, r := range c.Config.Rows(Check.Path) {
		report(Check.Path, r.ID, "source-interface", r.Get("source-interface").Str())
	}
}

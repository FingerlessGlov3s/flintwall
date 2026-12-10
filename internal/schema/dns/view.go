package dns

import (
	"fmt"
	"net/netip"
	"slices"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// Resolver views (A-331, A-716): a firewall zone's clients get a resolver of their own, which
// forwards only to the view's upstreams and sends only from its outgoing interface's addresses, so
// a VPN-only network's names go through the tunnel and never out of the WAN. unbound 1.25.2's
// view: clause can't carry a forward-zone or an outgoing-interface (its grammar takes names, local
// zones and data, view-first and response-ip alone), so each view is an unbound of its own,
// listening on the zone's interfaces, which the main one leaves.
const (
	ViewPath       = "/ip/dns/view"
	ViewServerPath = "/ip/dns/view-server"
)

var viewName = schema.Matching(32, `^[a-z0-9][a-z0-9-]{0,31}$`, "must be 1 to 32 lower case letters, digits and dashes, starting with a letter or digit")

// View is /ip/dns/view.
var View = schema.Object{
	Path: ViewPath, Title: "DNS resolver views", Kind: schema.Collection, Key: "name",
	Help: "A resolver of its own for one firewall zone's clients: it answers on the zone's interfaces in place of the main resolver, forwards only to its own servers and those published into it, such as a VPN provider's in-tunnel resolvers, and sends only from outgoing-interface's addresses. With no server or no address it doesn't answer, rather than asking anywhere else.",
	Fields: []schema.Field{
		req("name", viewName, restart, general, "Its name. unbound's files for it are under the view's own directory."),
		req("zone", schema.String(16).Suggesting("/firewall/zone", "name"), restart, general, "The firewall zone whose clients it answers, on the addresses /ip/address gives the zone's interfaces. The main resolver stops listening there, and refuses the zone's prefixes."),
		req("outgoing-interface", schema.IfName, restart, general, "Where its queries leave from: outgoing-interface takes this interface's addresses, configured or published, such as a VPN tunnel's. With the tunnel down, its routing's blackhole fails lookups rather than letting them out elsewhere."),
		f("servers", schema.List(ServerType, 32), nil, live, general, "Its own upstreams, as address[@port][#tls-name], asked before the published ones."),
		f("use-published", schema.Bool, true, live, general, "Also forward to the servers published into this view in /ip/dns/view-server, such as the resolvers vpn-manager's provider gives each tunnel."),
		f("use-tls", schema.Bool, false, live, general, "DNS over TLS to servers, port 853 unless one says otherwise. Each needs its #tls-name, so published servers, which have none, aren't used."),
		f("tcp-upstream", schema.Bool, false, live, general, "Ask upstream over TCP only."),
		f("dnssec", schema.Bool, true, live, general, "Validate, from the root's key, as the main resolver does."),
		f("local-records", schema.Bool, true, live, general, "Answer /ip/dns/static's records here too, so a name the operator defined answers the same in every zone."),
		f("comment", schema.String(1024), nil, live, general, "A note for operators. Has no effect."),
		f("disabled", schema.Bool, false, restart, general, "Keep the row, but run no resolver for it: the main resolver answers the zone again."),
	},
	Status: []schema.StatusField{
		st("state", schema.StateWords("running=ok,stopped=off,waiting=warning").Detailed(), "running, stopped, or waiting with why: no servers, or no outgoing address."),
		st("pid", schema.ID, "Its unbound's process."),
		st("listen", list, "The addresses it answers on: the zone's interfaces'."),
		st("outgoing", list, "The addresses its queries leave from."),
		st("servers", list, "What it forwards to now: its own servers, then the published ones, each saying which."),
		st("refused-servers", list, "Published servers left out, and why, such as having no TLS name with use-tls."),
		st("ipv6", anyStr, "ok, or why the zone's IPv6 has no way out of the tunnel."),
	},
	Actions: []schema.Action{
		{Name: "flush-cache", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Empty this view's cache."},
	},
}

// ViewServer is /ip/dns/view-server: servers published into a view, as an addon granted it does.
var ViewServer = schema.Object{
	Path: ViewServerPath, Title: "DNS view servers", Kind: schema.Collection,
	Help: "Upstreams for a resolver view, after its own servers, while its use-published is on. Usually published by an addon granted the view, such as vpn-manager with a tunnel's resolver-view; an operator can write one too.",
	Fields: []schema.Field{
		req("view", schema.Ref(ViewPath), live, general, "The /ip/dns/view it's for."),
		req("address", ServerType, live, general, "The server, as address[@port][#tls-name]."),
		f("description", schema.String(256), nil, live, general, "Where it came from, such as the tunnel it's the resolver of."),
	},
}

func init() {
	View.Validate = validateView
}

// E-DNS-2 for a view's own servers.
func validateView(c *schema.RowCheck) {
	if c.Get("use-tls").Bool() {
		for _, it := range c.Get("servers").Items() {
			if s, _ := ParseServer(it.Str()); s.TLSName == "" {
				c.Error("E-DNS-2", "servers", "tls-name", it.Str()+" has no #tls-name")
			}
		}
	}
}

// Views are the enabled views, by name.
func Views(c *schema.Config) []schema.Row {
	out := enabledRows(c.Rows(ViewPath))
	slices.SortFunc(out, func(a, b schema.Row) int {
		return compareStr(a.Get("name").Str(), b.Get("name").Str())
	})
	return out
}

func compareStr(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// ZoneInterfaces are a firewall zone's interfaces.
func ZoneInterfaces(c *schema.Config, zone string) []string {
	var out []string
	for _, z := range c.Rows("/firewall/zone") {
		if z.Get("name").Str() == zone {
			for _, it := range z.Get("interfaces").Items() {
				out = append(out, it.Str())
			}
		}
	}
	return out
}

// ViewInterfaces are the interfaces some enabled view answers on, each with its view's name: the
// main resolver leaves them.
func ViewInterfaces(c *schema.Config) map[string]string {
	out := map[string]string{}
	for _, v := range Views(c) {
		for _, i := range ZoneInterfaces(c, v.Get("zone").Str()) {
			out[i] = v.Get("name").Str()
		}
	}
	return out
}

// zoneIPv6 says whether a zone's interfaces get IPv6 beyond link-local: an IPv6 address, or one
// from a pool.
func zoneIPv6(c *schema.Config, zone string) (string, bool) {
	ifs := ZoneInterfaces(c, zone)
	for _, a := range enabledRows(ipfam.Addresses(c)) {
		i := a.Get("interface").Str()
		if !slices.Contains(ifs, i) {
			continue
		}
		if a.Get("from-pool").Str() != "" {
			return i, true
		}
		if p, err := netip.ParsePrefix(a.Get("address").Str()); err == nil && p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() {
			return i, true
		}
	}
	return "", false
}

// ifaceIPv6 says whether the config gives an interface an IPv6 address beyond link-local.
func ifaceIPv6(c *schema.Config, ifname string) bool {
	for _, a := range enabledRows(ipfam.Addresses(c)) {
		if a.Get("interface").Str() != ifname {
			continue
		}
		if p, err := netip.ParsePrefix(a.Get("address").Str()); err == nil && p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

// lintViews: E-DNS-22, a view naming no zone. E-DNS-23, two views of one zone. E-DNS-24, a view
// whose outgoing-interface is one of its own zone's. W-DNS-12, an access entry for a view's zone,
// which the main resolver no longer answers. W-DNS-13, A-332: a view's zone gets IPv6 and its
// outgoing interface has no IPv6 address in the config.
func lintViews(c *schema.LintCheck, zoneNames map[string]bool) {
	cfg := c.Config
	byZone := map[string]string{}
	for _, v := range Views(cfg) {
		name, zone, out := v.Get("name").Str(), v.Get("zone").Str(), v.Get("outgoing-interface").Str()
		if !zoneNames[zone] {
			lerr(c, "E-DNS-22", ViewPath, v.ID, "zone", "unknown", "there's no firewall zone called "+zone)
			continue
		}
		if other, dup := byZone[zone]; dup {
			lerr(c, "E-DNS-23", ViewPath, v.ID, "zone", "duplicate", "zone "+zone+" already has view "+other+", and a zone's clients can be answered by one resolver")
		}
		byZone[zone] = name
		if slices.Contains(ZoneInterfaces(cfg, zone), out) {
			lerr(c, "E-DNS-24", ViewPath, v.ID, "outgoing-interface", "own-zone", out+" is in zone "+zone+", whose clients this view answers: its queries must leave by another way, such as a tunnel")
		}
		if i, ok := zoneIPv6(cfg, zone); ok && !ifaceIPv6(cfg, out) {
			lwarn(c, "W-DNS-13", ViewPath, v.ID, "zone", "ipv6", fmt.Sprintf("zone %s gets IPv6 on %s, and %s has no IPv6 address in the config: unless what publishes its addresses gives it one, the zone's IPv6 has no way out but the blackhole, and hosts wait on it before falling back; the view stops answering on the zone's IPv6 addresses too, as unbound then does no IPv6 at all. Give the zone no IPv6 prefix, or the tunnel IPv6", zone, i, out))
		}
	}
	for _, r := range enabledRows(cfg.Rows(AccessPath)) {
		if Get(&Access, r, "src-type").Str() == "zone" {
			if v, ok := byZone[r.Get("zone").Str()]; ok {
				lwarn(c, "W-DNS-12", AccessPath, r.ID, "zone", "view", "zone "+r.Get("zone").Str()+" is answered by view "+v+", which allows the zone's own prefixes, so the main resolver refuses it whatever this entry says")
			}
		}
	}
}

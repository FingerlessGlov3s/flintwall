package nft

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// SetKind is nft's word for a set of this name: a port map's dnat map is a map, and everything else
// the compiler makes is a set. By name, so what deletes or reads one by its name alone says it right.
func SetKind(name string) string {
	if strings.HasPrefix(name, "pmap_") {
		return "map"
	}
	return "set"
}

// Kind is nft's word for this set.
func (s *Set) Kind() string { return SetKind(s.Name) }

// portMapRow finds an enabled port map by the id a ref holds.
func (c *compiler) portMapRow(id string) (schema.Row, bool) {
	r, ok := c.c.Row(fw.PortMapPath, id)
	return r, ok && !c.off(fw.PortMapPath, r)
}

// ensurePortMap makes a port map's three objects from its enabled entries (A-333): the dnat map of
// protocol and external port to an IPv4 address and port, the IPv4 targets a filter row allows once
// translated, and the IPv6 pinholes. Each is the compiler's own, so a changed entry is one flush and
// fill of that set alone, in one transaction, and no chain is touched.
func (c *compiler) ensurePortMap(pm schema.Row) {
	dnat, targets, pinholes := fw.PortMapSets(pm.Get("name").Str())
	if _, ok := c.sets[dnat]; ok {
		return
	}
	m := &Set{Name: dnat, Type: "inet_proto . inet_service : ipv4_addr . inet_service"}
	t := &Set{Name: targets, Type: "inet_proto . ipv4_addr . inet_service"}
	h := &Set{Name: pinholes, Type: "inet_proto . ipv6_addr . inet_service"}
	// Effective rows: an addon's mappings are published rows of the managed layer, beside any an
	// operator configured.
	for _, r := range c.e.Rows(fw.PortMapEntryPath) {
		if !r.Enabled() || r.Get("map").Str() != pm.ID {
			continue
		}
		a, err := netip.ParseAddr(r.Get("to-address").Str())
		if err != nil {
			continue
		}
		proto := r.Get("protocol").Str()
		ext := r.Get("external-port").Int()
		if a.Is6() {
			h.Elements = append(h.Elements, fmt.Sprintf("%s . %s . %d", proto, a, ext))
			continue
		}
		port := ext
		if tp := r.Get("to-port"); !tp.IsZero() {
			port = tp.Int()
		}
		m.Elements = append(m.Elements, fmt.Sprintf("%s . %d : %s . %d", proto, ext, a, port))
		t.Elements = append(t.Elements, fmt.Sprintf("%s . %s . %d", proto, a, port))
	}
	for _, s := range []*Set{m, t, h} {
		sort.Strings(s.Elements)
		s.Elements = compactStrings(s.Elements)
		c.addSet(s)
	}
}

func compactStrings(xs []string) []string {
	out := xs[:0]
	for i, x := range xs {
		if i == 0 || x != xs[i-1] {
			out = append(out, x)
		}
	}
	return out
}

// portMapMatch is a row's port-map. On a dest-nat row it's the statement's map, so the match only
// says the protocol has ports; on a filter row it's what the map translates to, on IPv4, and its
// pinholes, on IPv6. A map that's disabled or gone stops the row matching anything.
func (c *compiler) portMapMatch(b *builder, o *schema.Object, r schema.Row, fam int) string {
	id := r.Get("port-map").Str()
	if id == "" {
		return ""
	}
	pm, ok := c.portMapRow(id)
	if !ok {
		if pm.ID == "" {
			return "port map " + id + " is gone, so this rule stops matching"
		}
		return "port map " + pm.Get("name").Str() + " is disabled, so this rule stops matching"
	}
	c.ensurePortMap(pm)
	_, targets, pinholes := fw.PortMapSets(pm.Get("name").Str())
	switch {
	case o.Path == fw.NATPath && fam == 6:
		return "a port map translates IPv4 only"
	case o.Path == fw.NATPath:
		b.add("meta l4proto { tcp, udp }")
	case fam == 4:
		// Only what a port map's dnat translated: the same inside host reached any other way isn't
		// this row's.
		b.add("ct status dnat meta l4proto . ip daddr . th dport @" + targets)
	default:
		b.add("meta l4proto . ip6 daddr . th dport @" + pinholes)
	}
	return ""
}

// portMapStatement is a dest-nat row's statement with port-map: the map lookup is the target, and a
// packet whose protocol and port aren't in it isn't translated, and goes on to the next row.
func (c *compiler) portMapStatement(r schema.Row) string {
	pm, _ := c.portMapRow(r.Get("port-map").Str())
	dnat, _, _ := fw.PortMapSets(pm.Get("name").Str())
	return "dnat ip to meta l4proto . th dport map @" + dnat
}

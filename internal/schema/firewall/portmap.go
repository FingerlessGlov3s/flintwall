package firewall

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// Port maps are A-333: a client-driven opening, such as the port-mapping addon's or a VPN
// provider's forwarded port, reaches the firewall as data in a named map, and the operator's own
// dest-nat row and filter row say where it applies. The addon only writes entries.
const (
	PortMapPath      = "/firewall/port-map"
	PortMapEntryPath = "/firewall/port-map/entry"
)

// PortMap is a named map that rows refer to by port-map=<name>.
var PortMap = schema.Object{
	Path: PortMapPath, Title: "Port maps", Kind: schema.Collection, Key: "name",
	Help: "A named map of protocol and external port to an internal address and port, filled by its entries, such as an addon's mappings. A dest-nat row and a filter row use it by port-map=<name>, so the rules stay the operator's. An empty map matches nothing.",
	Fields: []schema.Field{
		disabledLive(),
		req("name", plainName, live, general, "The map's name, which dest-nat and filter rows use in port-map. It also names the map's nft sets: pmap_<name>, pmapt_<name> and pmaph_<name>."),
		f("comment", schema.String(1024), nil, live, general, "A note for operators. Has no effect."),
	},
	Status: []schema.StatusField{
		st("mappings", schema.Gauge("count"), "How many IPv4 entries the map holds: each translates an external port to an inside address."),
		st("pinholes", schema.Gauge("count"), "How many IPv6 entries the map holds: each opens an inside address and port to the outside, without translation."),
		st("referenced-by", list, "The firewall rules and NAT rows that use this map."),
	},
}

// PortMapEntry is one mapping or pinhole. Usually published by the addon the operator granted the
// map to, and an operator can write one too.
var PortMapEntry = schema.Object{
	Path: PortMapEntryPath, Title: "Port map entries", Kind: schema.Collection,
	Help: "One mapping: an IPv4 inside address is translated to from external-port, and an IPv6 one is a pinhole on its own port. Usually published by an addon granted the map.",
	Fields: []schema.Field{
		disabledLive(),
		req("map", schema.Ref(PortMapPath), live, general, "The /firewall/port-map this entry belongs to."),
		req("protocol", schema.Enum("tcp", "udp"), live, general, "The protocol, tcp or udp."),
		req("external-port", schema.Int(1, 65535), live, general, "The port that arriving traffic is for, 1 to 65535. On IPv6 nothing is translated, so it is the inside host's own port."),
		req("to-address", schema.IP, live, general, "The inside host's address. An IPv4 one is translated to. An IPv6 one is a pinhole, as nothing translates IPv6 here, and has to be a global address."),
		f("to-port", schema.Int(1, 65535), nil, live, general, "For IPv4: the inside port to translate to, external-port if unset. For IPv6 leave it unset or give the same port."),
		f("description", schema.String(256), nil, live, general, "What asked for the entry, such as a UPnP client's own description of it."),
	},
}

func init() {
	PortMapEntry.Validate = validatePortMapEntry
}

// PortMapSets names a map's nft objects: the dnat map, the IPv4 targets a filter row allows, and the
// IPv6 pinholes.
func PortMapSets(name string) (dnat, targets, pinholes string) {
	return "pmap_" + name, "pmapt_" + name, "pmaph_" + name
}

// PortMapEntryKey is what makes an entry one of its own: two entries with one key would be one
// element twice, which nft refuses.
func PortMapEntryKey(r schema.Row) string {
	a, err := netip.ParseAddr(r.Get("to-address").Str())
	if err == nil && a.Is6() {
		return fmt.Sprintf("%s|v6|%s|%s|%d", r.Get("map").Str(), r.Get("protocol").Str(), a, r.Get("external-port").Int())
	}
	return fmt.Sprintf("%s|v4|%s|%d", r.Get("map").Str(), r.Get("protocol").Str(), r.Get("external-port").Int())
}

func validatePortMapEntry(c *schema.RowCheck) {
	a, err := netip.ParseAddr(c.Row.Get("to-address").Str())
	if err != nil {
		return // the type check says so
	}
	if a.Is6() && !a.Is4In6() {
		if tp := c.Row.Get("to-port"); !tp.IsZero() && tp.Int() != c.Row.Get("external-port").Int() {
			c.Error("E-FW-55", "to-port", "ipv6-port", "an IPv6 entry is a pinhole on the inside host's own port, as nothing translates IPv6 here, so to-port must be unset or external-port")
		}
		if !a.IsGlobalUnicast() || a.IsPrivate() {
			c.Error("E-FW-55", "to-address", "ipv6-scope", fmt.Sprintf("%s isn't a global address, so nothing from outside could reach it through a pinhole", a))
		}
	} else if a.Is4In6() {
		c.Error("E-FW-55", "to-address", "mapped", "write an IPv4 address as itself, not IPv4-mapped")
	} else if !a.IsGlobalUnicast() {
		c.Error("E-FW-55", "to-address", "ipv4-scope", fmt.Sprintf("%s isn't a host's address", a))
	}
	if c.Row.Get("disabled").Bool() || c.Config == nil {
		return
	}
	if why := boxListens(c.Config, c.Registry, c.IDs, c.Row.Get("protocol").Str(), int(c.Row.Get("external-port").Int())); why != "" {
		mapName := c.Row.Get("map").Str()
		if pm, ok := c.Config.Row(PortMapPath, mapName); ok {
			mapName = pm.Get("name").Str()
		}
		c.Error("E-FW-56", "external-port", "own-port", fmt.Sprintf("%s %d, in port map %s, is a port this box listens on (%s), so a mapping of it would take the traffic from the box's own service", c.Row.Get("protocol").Str(), c.Row.Get("external-port").Int(), mapName, why))
		return
	}
	key := PortMapEntryKey(c.Row)
	for _, o := range c.Config.Rows(PortMapEntryPath) {
		if o.ID != c.Row.ID && !o.Get("disabled").Bool() && PortMapEntryKey(o) == key {
			name := c.Row.Get("map").Str()
			if pm, ok := c.Config.Row(PortMapPath, name); ok {
				name = pm.Get("name").Str()
			}
			c.Error("E-FW-56", "external-port", "taken", fmt.Sprintf("%s %d is already in port map %s, for %s", c.Row.Get("protocol").Str(), c.Row.Get("external-port").Int(), name, o.Get("to-address").Str()))
			return
		}
	}
}

// portMapField is how a rule or NAT row names a map.
func portMapField() schema.Field {
	return f("port-map", schema.Ref(PortMapPath), nil, live, match, "A /firewall/port-map. On dest-nat, its IPv4 entries are the targets; on a filter rule, it allows what they translate to and its IPv6 pinholes.")
}

// boxListens says what listens on a protocol and port of the box's own, or "" if nothing known does:
// the web and API services (with the web redirect), WireGuard tunnels, the local ports an enabled
// addon's manifest declares, and the published ports of containers. A mapping's destination NAT runs
// before the box's own input, so a mapping of such a port would send the service's traffic from
// outside to a device (A-2491). What no declaration or row names is still the port-mapping
// instance's reserved ports.
func boxListens(c *schema.Config, reg *schema.Registry, ids map[schema.PoolName]map[string]uint32, proto string, port int) string {
	switch proto {
	case "tcp":
		for _, name := range []string{"web", "api"} {
			if slices.Contains(WebPorts(c, name), port) {
				return "the " + name + " service"
			}
		}
	case "udp":
		for _, w := range c.Rows("/interface/wireguard") {
			if !w.Get("disabled").Bool() && int(w.Get("listen-port").Int()) == port {
				return "WireGuard " + w.Get("name").Str()
			}
		}
	}
	for _, l := range reg.Listeners() {
		name, ok := strings.CutPrefix(l.Owner, "addon:")
		if !ok || l.Proto != proto || l.Port != port {
			continue
		}
		// Only while the addon is on: a row of /system/addon that is off, or none, listens on nothing.
		for _, r := range c.Rows("/system/addon") {
			if d := r.Get("disabled"); r.Get("name").Str() == name && !d.IsZero() && !d.Bool() {
				return "the addon " + name
			}
		}
	}
	// Every other listener the settings say, and a tunnel's port as allocated.
	for _, u := range reg.BoxPorts(c, ids) {
		if u.Proto == proto && u.Port == port {
			return u.Service
		}
	}
	return containerPublishes(c, proto, port)
}

// BoxListens is boxListens for the commit engine: what listens on the protocol and port of the box's own
// under this configuration, or "". A port map entry on it would take the service's traffic.
func BoxListens(c *schema.Config, reg *schema.Registry, ids map[schema.PoolName]map[string]uint32, proto string, port int) string {
	return boxListens(c, reg, ids, proto, port)
}

// containerPublishes says which container a dest-nat row publishes protocol and port for, or "": an
// enabled dest-nat row whose target is the address of an enabled container, as the container's
// publish action writes it. A container's own address is the one a row names, so a port map entry on
// the same external port would be a second forward of the same traffic, and whichever the kernel
// meets first wins.
func containerPublishes(c *schema.Config, proto string, port int) string {
	owners := map[netip.Addr]string{}
	for _, ct := range c.Rows("/container") {
		if ct.Get("disabled").Bool() {
			continue
		}
		for _, f := range []string{"address", "address6"} {
			if a, err := netip.ParseAddr(ct.Get(f).Str()); err == nil {
				owners[a] = ct.Get("name").Str()
			}
		}
	}
	if len(owners) == 0 {
		return ""
	}
	for _, r := range c.Rows(NATPath) {
		if r.Get("disabled").Bool() || Get(&NAT, r, "action").Str() != "dest-nat" {
			continue
		}
		a, err := netip.ParseAddr(r.Get("to-addresses").Str())
		name, ok := owners[a]
		if err != nil || !ok || !slices.ContainsFunc(r.Get("protocol").Items(), func(v schema.Value) bool { return v.Str() == proto }) {
			continue
		}
		for _, p := range r.Get("dst-port").Items() {
			if lo, hi, ok := PortRange(p.Str()); ok && lo <= port && port <= hi {
				return "published for the container " + name
			}
		}
	}
	return ""
}

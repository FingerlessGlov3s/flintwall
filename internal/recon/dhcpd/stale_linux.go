//go:build linux

package dhcpd

import "net/netip"

// staleRoutes are the routes among have that no delegation wants: on an interface a server serves,
// through a link-local next hop (a router on the LAN), and not among the routes made. A route of
// another interface, or through a global next hop, is not this subsystem's.
func staleRoutes(have []route, made map[string]route, served map[string]bool, keep map[netip.Prefix]bool) []route {
	mine := map[route]bool{}
	for _, r := range made {
		mine[r] = true
	}
	var out []route
	for _, r := range have {
		if !served[r.iface] || !r.via.IsLinkLocalUnicast() || mine[r] || keep[r.dst] {
			continue
		}
		out = append(out, r)
	}
	return out
}

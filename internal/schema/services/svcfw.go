package services

import (
	"fmt"
	"net/netip"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// LintServiceFirewall is W-FW-11: a service listening on an interface whose zone's pair to the box
// doesn't let its packets in. Nothing opens implicitly for the resolver, so it starts and gets no client.
// It covers the resolver on an interface it is told to listen on by name or by an address of that
// interface. The DHCP servers are not here: the firewall opens their ports on their own interface by an
// implicit row of the zone's pair (04-firewall, implicit rows), so a server with no rule of its own is not
// blocked, as the OS-test lab read from a box whose DHCPv6 server answered with its zone's pair closed.
// An interface in no zone is another rule's.
func LintServiceFirewall(c *schema.LintCheck) {
	check := func(path, id, field, service, iface, proto string, port int) {
		zone, zoneID, ok := zoneOf(c.Config, iface)
		if !ok || allowsToSelf(c.Config, zoneID, service, proto, port) {
			return
		}
		c.Warn(schema.Problem{Code: "W-FW-11", Path: path, ID: id, Field: field, Rule: "service-blocked",
			Message: fmt.Sprintf("Service %s listens on %s in zone %s, but %s -> self does not allow it.", service, iface, zone, zone)})
	}
	if rows := c.Config.Rows("/ip/dns"); len(rows) > 0 && !rows[0].Get("disabled").Bool() {
		seen := map[string]bool{}
		for _, l := range strs(rows[0].Get("listen-address")) {
			iface := l
			if i, _, ok := strings.Cut(l, "@"); ok {
				iface = i
			}
			if a, err := netip.ParseAddr(l); err == nil {
				iface = interfaceOf(c.Config, a)
			}
			if iface == "" || seen[iface] {
				continue
			}
			seen[iface] = true
			check("/ip/dns", rows[0].ID, "listen-address", "dns", iface, "udp", 53)
		}
	}
}

// interfaceOf is the interface a configured address is on, or "".
func interfaceOf(c *schema.Config, a netip.Addr) string {
	for _, r := range ipfam.Addresses(c) {
		if r.Get("disabled").Bool() {
			continue
		}
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && p.Addr() == a {
			return r.Get("interface").Str()
		}
	}
	return ""
}

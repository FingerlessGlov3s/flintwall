package dhcp

import (
	"context"
	"net/netip"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/recon"
)

// Alerts implements recon.Alerter. The kind wan-overlap:<interface> is a WAN that offers a route to a
// network the box has: the offer is not taken, the lease stays, and this says so (A-1160). A DHCPv4 lease whose subnet route was left out (its address put on with noprefixroute, A-3339), and an
// on-link prefix the kernel learned from a router advertisement that lies over a prefix the box has on
// another interface.
func (s *Subsystem) Alerts(context.Context, recon.State) []recon.Alert {
	var out []recon.Alert
	out = append(out, s.Clients.overlapAlerts()...)
	out = append(out, s.Clients.advertisedOverlaps()...)
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

func (c *Clients) overlapAlerts() []recon.Alert {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []recon.Alert
	for key, list := range c.refused {
		cl := c.rec.Clients[key]
		if cl == nil {
			continue
		}
		for _, why := range list {
			if strings.Contains(why, OverlapWord) {
				out = append(out, recon.Alert{Kind: "wan-overlap:" + cl.Iface, Severity: "warning",
					Detail: cl.Iface + "'s DHCP lease " + why + ". The lease is kept"})
				break
			}
		}
	}
	return out
}

// advertisedOverlaps reads the kernel's prefixes for an on-link prefix learned from router
// advertisements that is equal to or inside one the box has configured on another interface.
func (c *Clients) advertisedOverlaps() []recon.Alert {
	c.mu.Lock()
	read, own := c.kernel, map[netip.Prefix]string{}
	for p, i := range c.cfgIface {
		own[p] = i
	}
	c.mu.Unlock()
	if read == nil || len(own) == 0 {
		return nil
	}
	held, err := read()
	if err != nil {
		// The kernel's prefixes could not be read: the overlaps that stand stay, marked as not read, and are not
		// cleared and raised again at the next good read.
		return []recon.Alert{recon.HoldOnly("wan-overlap:")}
	}
	seen := map[string]bool{}
	var out []recon.Alert
	for _, k := range held {
		if !strings.HasPrefix(k.Origin, "slaac") || k.Unreach || !k.Prefix.Addr().Is6() || k.Iface == "" {
			continue
		}
		for o, iface := range own {
			if !o.Addr().Is6() || iface == k.Iface || !o.Overlaps(k.Prefix.Masked()) || k.Prefix.Bits() < o.Bits() {
				continue
			}
			if seen[k.Iface] {
				continue
			}
			seen[k.Iface] = true
			out = append(out, recon.Alert{Kind: "wan-overlap:" + k.Iface, Severity: "warning",
				Detail: k.Iface + " learned " + k.Prefix.String() + " as on-link from a router advertisement, which " + OverlapWord + " " + o.String() + ", which the box has on " + iface +
					". Turn off accept-ra-pinfo for it, or stop that router advertising the prefix"})
		}
	}
	return out
}

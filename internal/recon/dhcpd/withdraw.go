package dhcpd

import (
	"fmt"
	"net/netip"
	"slices"
)

// withdrawn splits delegations by whether their server delegates from where they came. A prefix
// delegated from a pool the WAN has since replaced is outside the server's delegation now: the ISP
// no longer routes it to this box, so its route on the LAN goes, with no commit, and its state
// says why (T-DHCP6-3, A-227). Kea keeps the lease until it ends or the router renews, and is told
// nothing: the router hears lifetimes of 0 for it when it asks again. A server with no delegation
// now, as while the WAN is down, keeps its routes: nothing has replaced them yet.
func withdrawn(leases []Lease, delegates map[string]netip.Prefix) ([]Lease, map[string]string) {
	var keep []Lease
	why := map[string]string{}
	for _, l := range leases {
		if l.Family == 6 && l.Type == "prefix" {
			d, ok := delegates[l.Server]
			if p, err := netip.ParsePrefix(l.Address); err == nil && ok && d.IsValid() && !(d.Contains(p.Addr()) && p.Bits() >= d.Bits()) {
				why[l.Address] = "withdrawn: outside the delegation now, " + d.String()
				continue
			}
		}
		keep = append(keep, l)
	}
	return keep, why
}

// delegationOf is what a server delegates, for holding a delegated prefix's route to it.
type delegationOf struct {
	Delegates bool           // the server has a delegate-pool
	Length    int            // the length each delegation has
	Now       netip.Prefix   // the prefix it delegates from now, invalid while the WAN has none
	Past      []netip.Prefix // the prefixes it delegated from before
}

// heldToServer drops the prefix leases whose route no server of ours could have made: the server
// is not one the compiler made, delegates nothing, or the prefix is not of its delegate-length, or
// is outside both the pool it delegates from now and, while the WAN has none, the ones it had before.
// Kea chooses the prefix, so an honest Kea is held to this already; a Kea that has been taken over
// is not allowed to have the core route any prefix through a host on the LAN. A server
// whose pool is not known (the core has just started and the WAN has none yet) keeps its routes, as
// withdrawn does: nothing has replaced them.
func heldToServer(leases []Lease, servers map[string]delegationOf) ([]Lease, map[string]string) {
	var keep []Lease
	why := map[string]string{}
	for _, l := range leases {
		if l.Family != 6 || l.Type != "prefix" {
			keep = append(keep, l)
			continue
		}
		p, err := netip.ParsePrefix(l.Address)
		d, ok := servers[l.Server]
		switch {
		case err != nil || p.Bits() == 0:
			why[l.Address] = "refused: not a prefix a delegation can have"
		case !ok:
			why[l.Address] = "refused: its server is not one of the box's"
		case !d.Delegates:
			why[l.Address] = "refused: its server delegates nothing"
		case d.Length != 0 && p.Bits() != d.Length:
			why[l.Address] = fmt.Sprintf("refused: not a /%d, which its server delegates", d.Length)
		case !d.Now.IsValid() && len(d.Past) > 0 && !slices.ContainsFunc(d.Past, func(q netip.Prefix) bool { return q.Contains(p.Addr()) && p.Bits() >= q.Bits() }):
			why[l.Address] = "refused: outside every prefix its server has delegated from"
		default:
			keep = append(keep, l)
		}
	}
	return keep, why
}

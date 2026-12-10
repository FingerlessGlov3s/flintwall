package ha

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/schema/ipfam"
)

// checkOnActiveOnly is W-HA-2: a /routing/check bound, by source-interface, to a PPP or WireGuard
// interface that is active-only. On the standby that interface is held off, so the check has no path and
// reads not-applicable there: it can't tell the standby anything while it waits.
func (l linter) checkOnActiveOnly(active map[string]bool) {
	for _, r := range l.e.Rows("/routing/check") {
		si := r.Get("source-interface").Str()
		if !r.Enabled() || si == "" {
			continue
		}
		for _, p := range []string{"/interface/pppoe-client", "/interface/l2tp-client", "/interface/wireguard"} {
			if active[p+":"+si] {
				l.warn("W-HA-2", "/routing/check", r.ID, "source-interface", "active-only", fmt.Sprintf("the check %s is bound to %s, which is in /system/ha active-only: on the standby the interface is held off, so the check reads not-applicable there", r.Get("name").Str(), si))
				break
			}
		}
	}
}

// gatewayInterface is the interface a route leaves by, for the gateways of its list: the one a
// gateway names, or the one whose address range holds the gateway address. Empty when none is told.
func (l linter) gatewayInterface(gw string) string {
	addr, dev, hasDev := strings.Cut(gw, "%")
	if hasDev {
		return dev
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return gw // an interface name
	}
	var ifs []string
	for _, r := range ipfam.EffAddresses(l.e) {
		if r.Enabled() {
			ifs = append(ifs, r.Get("interface").Str())
		}
	}
	sort.Strings(ifs)
	for _, i := range ifs {
		for _, p := range l.ifAddrs(i) {
			if p.Masked().Contains(a) && !p.Addr().IsLinkLocalUnicast() {
				return i
			}
		}
	}
	return ""
}

// wireguardSource is W-HA-3. A tunnel's handshakes leave from the address the kernel picks for the
// route to the peer's endpoint, which on an Ethernet WAN with a shared address is the box's own, so
// after a failover the far end sees another source. The check: an enabled tunnel with a peer that has
// an endpoint address, whose route (the longest enabled route holding the endpoint, a default route for
// a host name) leaves by an interface that carries a VIP, and no enabled route holding the endpoint
// with a pref-src that is a VIP.
func (l linter) wireguardSource(vipIfs map[string][]netip.Prefix) {
	vips := map[netip.Addr]bool{}
	for _, ps := range vipIfs {
		for _, p := range ps {
			vips[p.Addr()] = true
		}
	}
	if len(vips) == 0 {
		return
	}
	routes := ipfam.EffRoutes(l.e)
	for _, wg := range l.e.Rows("/interface/wireguard") {
		if !wg.Enabled() {
			continue
		}
		for _, peer := range l.e.Rows("/interface/wireguard/peer") {
			ep := peer.Get("endpoint-address").Str()
			if !peer.Enabled() || peer.Get("interface").Str() != wg.ID || ep == "" {
				continue
			}
			target, perr := netip.ParseAddr(ep)
			holds := func(dst netip.Prefix) bool {
				if perr != nil {
					return dst.Bits() == 0 // a name: only a default route is sure to hold it
				}
				return dst.Contains(target.Unmap())
			}
			bestBits, via := -1, ""
			covered := false
			for _, r := range routes {
				dst, err := netip.ParsePrefix(r.Get("dst-address").Str())
				if err != nil || !r.Enabled() || !holds(dst) {
					continue
				}
				if ps, err := netip.ParseAddr(r.Get("pref-src").Str()); err == nil && vips[ps] {
					covered = true
				}
				if gws := strs(r.Get("gateway")); len(gws) > 0 && dst.Bits() > bestBits {
					bestBits, via = dst.Bits(), l.gatewayInterface(gws[0])
				}
			}
			if covered || via == "" || len(vipIfs[via]) == 0 {
				continue
			}
			l.warn("W-HA-3", "/interface/wireguard/peer", peer.ID, "endpoint-address", "pref-src", fmt.Sprintf("the tunnel %s reaches %s by %s, which has a shared address, and no route to it has pref-src set to one: its packets leave from this box's own address, so after a failover the far end sees another source. Add a route to the endpoint with pref-src set to the shared address", wg.Get("name").Str(), ep, via))
		}
	}
}

// dhcpNotVIP is W-HA-6: a DHCP server on a VIP interface that hands its clients, as gateway, a literal
// address on that segment that is neither a VIP nor an address of this box (an own address is E-HA-9's),
// or, as resolver, the peer's own address (a unicast-peer of a VRRP instance, or the sync link's peer).
// The first is another router, which nothing says moves with the pair; the second is the box that
// is not answering when this one is the active. A resolver elsewhere on the segment is a choice and
// is left alone.
func (l linter) dhcpNotVIP(vipIfs map[string][]netip.Prefix) {
	ifs := make([]string, 0, len(vipIfs))
	for iface := range vipIfs {
		ifs = append(ifs, iface)
	}
	sort.Strings(ifs)
	peers := map[netip.Addr]bool{}
	for _, r := range l.e.Rows(VRRPPath) {
		for _, s := range strs(r.Get("unicast-peer")) {
			if a, err := netip.ParseAddr(s); err == nil {
				peers[a] = true
			}
		}
	}
	for _, r := range l.e.Rows(SyncPath) {
		if a, ok := addr(r.Get("peer-address")); ok {
			peers[a] = true
		}
	}
	check := func(path, id, field string, items []string, only string, wantPeer bool) {
		for _, s := range items {
			a, err := netip.ParseAddr(s)
			if err != nil {
				continue
			}
			for _, iface := range ifs {
				if only != "" && iface != only {
					continue
				}
				if containsAddr(vipIfs[iface], a) || containsAddr(l.ifAddrs(iface), a) {
					continue
				}
				if wantPeer && !peers[a] {
					continue
				}
				for _, p := range l.ifAddrs(iface) {
					if p.Addr().Is4() != a.Is4() || p.Addr().IsLinkLocalUnicast() || !p.Masked().Contains(a) {
						continue
					}
					l.warn("W-HA-6", path, id, field, "not-vip", fmt.Sprintf("%s is on the segment of %s, which has a VIP, and is not a VIP: after a failover clients would still be sent to it. Use self, which means the VIP there", a, iface))
					break
				}
			}
		}
	}
	for _, r := range l.e.Rows("/ip/dhcp-server/network") {
		if r.Enabled() {
			check("/ip/dhcp-server/network", r.ID, "gateway", strs(r.Get("gateway")), "", false)
			check("/ip/dhcp-server/network", r.ID, "dns-server", strs(r.Get("dns-server")), "", true)
		}
	}
	for _, r := range l.e.Rows("/ipv6/dhcp-server") {
		if r.Enabled() {
			check("/ipv6/dhcp-server", r.ID, "dns-server", strs(r.Get("dns-server")), r.Get("interface").Str(), true)
		}
	}
}

package kea

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
)

// haVIPs are the virtual addresses of an interface on an HA pair, in instance and list order. On
// such an interface `self` means a VIP, so a client's gateway and servers move with the active
// box (M12-2, settings/ha.md).
func haVIPs(e *schema.Effective, iface string) []netip.Addr {
	if e.Registry == nil || e.Registry.Object(schemaha.Path) == nil {
		return nil
	}
	if g := e.Rows(schemaha.Path); len(g) == 0 || g[0].Get("disabled").Bool() {
		return nil
	}
	var out []netip.Addr
	for _, r := range e.Rows(schemaha.VRRPPath) {
		if !r.Enabled() || r.Get("interface").Str() != iface {
			continue
		}
		for _, f := range []string{"virtual-address", "virtual-address-extra"} {
			for _, it := range r.Get(f).Items() {
				if p, err := netip.ParsePrefix(it.Str()); err == nil {
					out = append(out, p.Addr())
				}
			}
		}
	}
	return out
}

// vipSelf4 is the VIP in a network, if the interface has one.
func vipSelf4(vips []netip.Addr, p netip.Prefix) (netip.Addr, bool) {
	for _, v := range vips {
		if v.Is4() && p.Contains(v) {
			return v, true
		}
	}
	return netip.Addr{}, false
}

// vipSelf6 are the interface's IPv6 VIPs clients can use as a server: not link-local, ULA first.
func vipSelf6(vips []netip.Addr) []string {
	var ulas, globals []string
	for _, v := range vips {
		switch {
		case !v.Is6() || v.IsLinkLocalUnicast():
		case ula.Contains(v):
			ulas = append(ulas, v.String())
		default:
			globals = append(globals, v.String())
		}
	}
	return append(ulas, globals...)
}

// docEnterprise is the enterprise number reserved for documentation (RFC 5612), the number of a server
// DUID an HA pair makes when the operator names none.
const docEnterprise = 32473

// haServerDUID is the server identity of a box in an HA pair: one DUID for the pair, the same on both
// boxes from what they share, as the virtual address is. A Renew carries the DUID of the server whose
// address the client holds, and Kea discards a Renew for another server (RFC 8415 16.6), so with a DUID
// made on each box a takeover left every client unable to renew until it rebound. An EN
// DUID with its enterprise number and identifier set by the operator is used as given; otherwise
// the type is EN, with the number from the settings or the documentation one, and an identifier from
// a hash of the virtual addresses, which both boxes share. It isn't persisted: it is worked out
// from the config on each start, so it is the same after a rebuild.
func haServerDUID(s schema.EffRow, vips []string) obj {
	sort.Strings(vips)
	en := s.Get("server-duid-enterprise-id").Int()
	id := strings.ReplaceAll(s.Get("server-duid-identifier").Str(), ":", "")
	if s.Get("server-duid-type").Str() != "EN" {
		en, id = 0, ""
	}
	if en == 0 {
		en = docEnterprise
	}
	if id == "" {
		sum := sha256.Sum256([]byte("flintwall-dhcp6-server\n" + strings.Join(vips, "\n")))
		id = hex.EncodeToString(sum[:8])
	}
	return obj{"type": "EN", "enterprise-id": en, "identifier": id, "persist": false}
}

// pairVIPs6 are the IPv6 virtual addresses of the interfaces of every DHCPv6 server row, enabled or not,
// from the config alone: whether a server's interface exists yet, has a subnet id, or the row is
// switched off, does not decide what the pair's server DUID is made from.
func pairVIPs6(e *schema.Effective) []string {
	var out []string
	seen := map[string]bool{}
	for _, srv := range e.Rows(dhcpsrv.Server6Path) {
		for _, v := range vipSelf6(haVIPs(e, srv.Get("interface").Str())) {
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}

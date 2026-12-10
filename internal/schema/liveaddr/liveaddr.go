// Package liveaddr reads /ip/address from the effective config as the box has it now. A row taken
// from a prefix pool holds only its host part (::1/64) in the config; the real address is in the
// dynamic layer once the pool has a piece, and until then the row is not an address at all.
// Everything that writes an address into another daemon's config reads it through here.
package liveaddr

import (
	"net/netip"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
)


// Waiting reports a row taken from a pool that has no piece for it now: its address is only the
// host part the row was given.
func Waiting(r schema.EffRow) bool {
	if r.Get("from-pool").Str() == "" {
		return false
	}
	_, prov := r.Lookup("address")
	return !strings.HasPrefix(string(prov), "dynamic:")
}

// Prefixes are the addresses an interface has in the effective config: enabled rows only, a pool's
// row once it has its piece, link-local addresses left out. Sorted by address, no repeats. Nil when
// there is no effective config to ask.
func Prefixes(e *schema.Effective, ifname string) []netip.Prefix {
	if e == nil || !ipfam.HasAddresses(e.Registry) {
		return nil
	}
	var out []netip.Prefix
	for _, r := range ipfam.EffAddresses(e) {
		if !r.Enabled() || r.Get("interface").Str() != ifname || Waiting(r) {
			continue
		}
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && !p.Addr().IsLinkLocalUnicast() && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
}

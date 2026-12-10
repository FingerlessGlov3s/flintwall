package services

import (
	"flintwall.org/flintwall/internal/schema"
	"net/netip"
	"strings"
)

// AliasSources reads what an mDNS rule's from-address alias lists, one item at a time: a prefix, a
// single address or a range gives prefixes, and anything else is a hostname the relay can't resolve.
// It never follows an item into another alias: an alias is read once, so an entry that names its own
// alias, or two aliases that name each other, cannot loop. The firewall reads a host
// alias's hostname the same way, as a name to look up.
func AliasSources(items []string) (prefixes []netip.Prefix, hostnames []string) {
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" {
			continue
		}
		if p, err := netip.ParsePrefix(it); err == nil {
			prefixes = append(prefixes, unmapPrefix(p.Masked()))
			continue
		}
		if a, err := netip.ParseAddr(it); err == nil {
			a = a.Unmap().WithZone("")
			prefixes = append(prefixes, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		if lo, hi, ok := strings.Cut(it, "-"); ok {
			a, e1 := netip.ParseAddr(lo)
			b, e2 := netip.ParseAddr(hi)
			if e1 == nil && e2 == nil && a.Is4() == b.Is4() && !b.Less(a) {
				prefixes = append(prefixes, rangePrefixes(a.WithZone(""), b.WithZone(""))...)
				continue
			}
		}
		hostnames = append(hostnames, it)
	}
	return prefixes, hostnames
}

func unmapPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p
}

// rangePrefixes is the fewest prefixes covering first to last, both in them.
func rangePrefixes(first, last netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for first.IsValid() && !last.Less(first) {
		bits := first.BitLen()
		for bits > 0 {
			p := netip.PrefixFrom(first, bits-1).Masked()
			if p.Addr() != first || lastOf(p).Compare(last) > 0 {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(first, bits)
		out = append(out, p)
		end := lastOf(p)
		if end == last {
			break
		}
		first = end.Next()
	}
	return out
}

func lastOf(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// aliasItems is what a config's alias lists: its entries field and its enabled /entry rows.
func aliasItems(c *schema.RowCheck, name string) []string {
	var items []string
	for _, r := range c.Config.Rows("/firewall/alias-list") {
		if r.Get("name").Str() == name {
			for _, it := range r.Get("entries").Items() {
				items = append(items, it.Str())
			}
		}
	}
	for _, r := range c.Config.Rows("/firewall/alias-list/entry") {
		if r.Get("alias").Str() == name && !r.Get("disabled").Bool() {
			items = append(items, r.Get("address").Str())
		}
	}
	return items
}

// checkAliasReadable refuses an alias whose hostnames lead back to it through other aliases, and
// warns for a hostname, which the relay can't resolve and so leaves out.
func checkAliasReadable(c *schema.RowCheck, name string) {
	_, hosts := AliasSources(aliasItems(c, name))
	if len(hosts) == 0 {
		return
	}
	// A hostname that is another alias's name is a chain: walk it once, each alias once.
	seen := map[string]bool{name: true}
	queue := hosts
	for len(queue) > 0 {
		h := queue[0]
		queue = queue[1:]
		if h == name {
			c.Error("E-MDNS-3", "from-address", "cycle", "alias "+name+" has an entry that names it again, directly or through other aliases: remove that entry")
			return
		}
		if seen[h] {
			continue
		}
		seen[h] = true
		_, more := AliasSources(aliasItems(c, h))
		queue = append(queue, more...)
	}
	c.Warn("W-MDNS-5", "from-address", "hostname", "alias "+name+" lists "+strings.Join(hosts, ", ")+", a hostname: the relay can't look names up, so it leaves it out. List its addresses instead")
}

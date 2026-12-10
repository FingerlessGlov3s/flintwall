package nft

import (
	"net/netip"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// serviceFrom is a management service's allowed-from (ssh, web or api) as source matches for its
// management row, so the row lets in what the service itself does (A-185, A-1530): one for each family its prefixes have, and one for
// each family of each alias, from the alias's own sets, which follow it with no commit. An empty
// allowed-from is one empty match, the whole zone. One whose every item is empty, or an alias with
// no data yet, is no match at all, so the row lets nobody in, as sshd refuses them too.
func (c *compiler) serviceFrom(name string) []string {
	r, ok := c.c.Row(fw.MgmtServicePath(name), schema.SingletonID)
	if !ok || len(r.Get("allowed-from").Items()) == 0 {
		return []string{""}
	}
	var lit [2][]Range
	var out []string
	for _, it := range r.Get("allowed-from").Items() {
		s := it.Str()
		if p, err := netip.ParsePrefix(s); err == nil {
			a, bits := p.Addr(), p.Bits()
			if a.Is4In6() && bits >= 96 {
				a, bits = a.Unmap(), bits-96
			}
			p = netip.PrefixFrom(a, bits).Masked()
			fam := 1
			if p.Addr().Is4() {
				fam = 0
			}
			lit[fam] = append(lit[fam], Range{First: p.Addr(), Last: lastAddr(p)})
			continue
		}
		if !c.aliasReady(s, "accept") {
			c.out.Notes = append(c.out.Notes, name+" management waits for alias "+s+", named by allowed-from")
			continue
		}
		c.ensureAlias(s)
		out = append(out, "ip saddr @l_"+s+"_v4", "ip6 saddr @l_"+s+"_v6")
		if c.targets[s] {
			c.ensureDyn(s)
			out = append(out, "ip saddr @ld_"+s+"_v4", "ip6 saddr @ld_"+s+"_v6")
		}
	}
	for fam, word := range []string{"ip", "ip6"} {
		if len(lit[fam]) == 0 {
			continue
		}
		var texts []string
		for _, rg := range Canonical(lit[fam]) {
			texts = append(texts, prefixText(rg))
		}
		out = append([]string{word + " saddr { " + strings.Join(texts, ", ") + " }"}, out...)
	}
	return out
}

// sameFamily says whether two source matches can hold together: an IPv4 one and an IPv6 one
// never can, so their pair is left out rather than written as a rule nothing matches.
func sameFamily(a, b string) bool {
	fa, fb := strings.HasPrefix(a, "ip6 "), strings.HasPrefix(b, "ip6 ")
	va, vb := strings.HasPrefix(a, "ip "), strings.HasPrefix(b, "ip ")
	return !(fa && vb || va && fb)
}

// prefixText is a range as a prefix where it is one, as an operator wrote it, and a range
// otherwise.
func prefixText(r Range) string {
	bits := r.CommonBits()
	if p := netip.PrefixFrom(r.First, bits).Masked(); p.Addr() == r.First && lastAddr(p) == r.Last {
		if bits == r.First.BitLen() {
			return r.First.String()
		}
		return p.String()
	}
	return r.Text()
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

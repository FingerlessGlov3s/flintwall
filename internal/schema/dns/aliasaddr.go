package dns

import (
	"net/netip"

	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/liveaddr"
)

// AliasRow is the /firewall/alias-list row of a name, when it is a dynamic-ipv6-host alias.
func AliasRow(c *schema.Config, name string) (schema.Row, bool) {
	if c == nil {
		return schema.Row{}, false
	}
	for _, r := range c.Rows(fwschema.AliasPath) {
		if r.Get("name").Str() == name {
			return r, r.Get("type").Str() == "dynamic-ipv6-host"
		}
	}
	return schema.Row{}, false
}

// AliasAddrs are the addresses a dynamic-ipv6-host alias holds now: each host part of the alias
// on each global prefix /ip/address gives its interface (a delegated prefix's row once the pool has
// its piece). It reads the effective config, so a prefix change moves the answer with no commit
// (A-107). Sorted, no repeats. Nil for an alias that is not there, not of that type, or has no
// prefix yet.
func AliasAddrs(e *schema.Effective, name string) []netip.Addr { return AliasAddrsLive(e, name, nil) }

// AliasAddrsLive is AliasAddrs with the kernel's addresses of the alias's interface as well, from
// kernel (nil reads none): an address a router advertisement gave an interface is answered as the
// firewall's alias answers it (A-3733). Both go through liveaddr.AliasAddresses.
func AliasAddrsLive(e *schema.Effective, name string, kernel func(iface string) []liveaddr.KernelAddr) []netip.Addr {
	if e == nil || e.Config == nil {
		return nil
	}
	r, ok := AliasRow(e.Config, name)
	if !ok || r.Get("disabled").Bool() {
		return nil
	}
	iface := r.Get("interface").Str()
	var addrs []liveaddr.KernelAddr
	for _, p := range liveaddr.Prefixes(e, iface) {
		addrs = append(addrs, liveaddr.FromPrefix(p))
	}
	if kernel != nil {
		addrs = append(addrs, kernel(iface)...)
	}
	return liveaddr.AliasAddresses(AliasHostParts(e.Config, r, name), addrs, fwschema.Get(&fwschema.Alias, r, "include-ula").Bool(), fwschema.Get(&fwschema.Alias, r, "include-deprecated").Bool())
}

// AliasHostParts are the host parts of a dynamic IPv6 host alias: its entries field and its enabled
// entry rows. The firewall's alias reads them through here too.
func AliasHostParts(c *schema.Config, alias schema.Row, name string) []netip.Addr {
	var hosts []netip.Addr
	for _, it := range alias.Get("entries").Items() {
		if x, err := netip.ParseAddr(it.Str()); err == nil {
			hosts = append(hosts, x)
		}
	}
	for _, en := range c.Rows(fwschema.EntryPath) {
		// raw-disabled: the config here is the held view on every compile and status path; this one lists configured entries to act on
		if en.Get("alias").Str() == name && !en.Get("disabled").Bool() {
			if x, err := netip.ParseAddr(en.Get("address").Str()); err == nil {
				hosts = append(hosts, x)
			}
		}
	}
	return hosts
}

// CombineHost puts a host part on a prefix. A host part with bits in the prefix doesn't fit.
func CombineHost(p netip.Prefix, h netip.Addr) (netip.Addr, bool) { return liveaddr.CombineHost(p, h) }

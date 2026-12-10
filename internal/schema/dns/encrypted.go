package dns

import (
	"net/netip"
	"net/url"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// DoHAddrs maps each name in doh-upstream-addresses to its addresses.
func DoHAddrs(items []schema.Value) map[string][]string {
	out := map[string][]string{}
	for _, it := range items {
		if n, a, ok := strings.Cut(it.Str(), "="); ok {
			out[n] = append(out[n], a)
		}
	}
	return out
}

// E-DNS-16: DoT or DoH served with a certificate that can't be served. E-DNS-17: a DoH upstream
// whose host the forwarder can't reach without asking unbound. E-DNS-18: two of unbound's ports the
// same. W-DNS-10: doh-upstream leaves servers and learned ones unused. W-DNS-11: DoT or DoH served
// on loopback alone.
func validateEncrypted(c *schema.RowCheck) {
	serving := c.Get("dot-server").Bool() || c.Get("doh-server").Bool()
	if serving {
		if ref := c.Get("service-certificate").Str(); ref != "management" {
			r, ok := c.Config.Row("/system/certificate", ref)
			switch {
			case !ok:
				c.Error("E-DNS-16", "service-certificate", "missing", "no /system/certificate row "+ref)
			case r.Get("disabled").Bool():
				c.Error("E-DNS-16", "service-certificate", "disabled", "certificate "+ref+" is disabled")
			case r.Get("trusted").Bool():
				c.Error("E-DNS-16", "service-certificate", "trusted", "certificate "+ref+" is a trusted CA, with no key to serve")
			case (r.Get("source").Str() == "imported" || r.Get("source").Str() == "csr") && r.Get("private-key").IsZero():
				c.Error("E-DNS-16", "service-certificate", "no-key", "certificate "+ref+" has no private key, so it can't be served")
			}
		}
		if len(c.Get("encrypted-listen-address").Items()) == 0 && len(c.Get("listen-address").Items()) == 0 {
			c.Warn("W-DNS-11", "encrypted-listen-address", "loopback", "DNS over TLS or HTTPS is served on loopback alone, as no listen address is named")
		}
	}
	ports := map[int64]string{c.Get("port").Int(): "port"}
	ups := c.Get("doh-upstream").Items()
	for _, p := range []struct{ field, on string }{{"dot-port", "dot-server"}, {"doh-port", "doh-server"}, {"doh-forwarder-port", ""}} {
		if p.on != "" && !c.Get(p.on).Bool() || p.on == "" && len(ups) == 0 {
			continue
		}
		n := c.Get(p.field).Int()
		if other, clash := ports[n]; clash {
			c.Error("E-DNS-18", p.field, "clash", p.field+" is the same as "+other)
		}
		ports[n] = p.field
	}
	if len(ups) == 0 {
		return
	}
	addrs := DoHAddrs(c.Get("doh-upstream-addresses").Items())
	for _, it := range ups {
		u, err := url.Parse(it.Str())
		if err != nil {
			continue
		}
		if _, err := netip.ParseAddr(u.Hostname()); err != nil && len(addrs[u.Hostname()]) == 0 {
			c.Error("E-DNS-17", "doh-upstream-addresses", "bootstrap", u.Hostname()+" has no address in doh-upstream-addresses, and the forwarder can't ask unbound, which is asking it")
		}
	}
	if len(c.Get("servers").Items()) > 0 {
		c.Warn("W-DNS-10", "servers", "doh-upstream", "with doh-upstream, the root is forwarded to the DoH forwarder alone, so servers and learned servers aren't used")
	}
}

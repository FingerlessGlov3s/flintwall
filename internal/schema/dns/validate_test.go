package dns_test

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	dnss "flintwall.org/flintwall/internal/schema/dns"
)

type m = map[string]any

type cfgRow struct {
	path   string
	fields m
}

func row(path string, f m) cfgRow { return cfgRow{path, f} }

func build(t *testing.T, rows []cfgRow) *schema.Config {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	for i, c := range rows {
		o := reg.Object(c.path)
		rw := schema.NewRow(fmt.Sprintf("01J00000000000000000000%03d", i), "")
		if o.Kind == schema.Singleton {
			rw = schema.NewRow(schema.SingletonID, "")
		}
		for name, v := range c.fields {
			f := o.Field(name)
			if f == nil {
				t.Fatalf("%s has no field %s", c.path, name)
			}
			if ss, ok := v.([]string); ok {
				as := make([]any, len(ss))
				for i, s := range ss {
					as[i] = s
				}
				v = as
			}
			val, err := f.Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s=%v: %v", c.path, name, v, err)
			}
			rw = rw.With(name, val)
		}
		b.Put(c.path, rw)
	}
	return b.Done()
}

func problems(t *testing.T, rows []cfgRow) []schema.Problem {
	t.Helper()
	reg, _ := all.Registry()
	cfg := build(t, rows)
	return append(schema.ValidateRows(reg, cfg), schema.ValidateConfig(reg, cfg, cfg, "")...)
}

func has(list []schema.Problem, code string) bool {
	return slices.ContainsFunc(list, func(p schema.Problem) bool { return p.Code == code })
}

const anchor = "example.org. IN DNSKEY 257 3 13 S0GxWUHCgrsiDSANSSjFUqZ3sJ0/gNeTBd9KnIBTrIja74NmD6ywRSApqGBKdjzUB8aFl2Jyrkf7ES1lLxxRMg=="

var zones = []cfgRow{row("/firewall/zone", m{"name": "LAN", "interfaces": []string{"lan0"}}), row("/ip/address", m{"address": "192.0.2.1/24", "interface": "lan0"})}

var aliasRow = row("/firewall/alias-list", m{"name": "hosts", "type": "dynamic-ipv6-host", "interface": "lan0", "entries": []string{"::10"}})

func with(rows ...cfgRow) []cfgRow { return append(slices.Clone(zones), rows...) }

// Each code fires on one config, and a near miss that differs in one thing doesn't fire it.
var cases = []struct {
	code          string
	fires, misses []cfgRow
}{
	{"E-DNS-2", with(row(dnss.Path, m{"servers": []string{"192.0.2.53"}, "use-tls": true})), with(row(dnss.Path, m{"servers": []string{"192.0.2.53#dns.example.net"}, "use-tls": true}))},
	{"E-DNS-2", with(row(dnss.ForwardPath, m{"zone": "corp.example", "servers": []string{"2001:db8::53"}, "use-tls": true})), with(row(dnss.ForwardPath, m{"zone": "corp.example", "servers": []string{"2001:db8::53@853#dns.example.net"}, "use-tls": true}))},
	{"E-DNS-3", with(row(dnss.Path, m{"cache-min-ttl": "2h", "cache-max-ttl": "1h"})), with(row(dnss.Path, m{"cache-min-ttl": "1h", "cache-max-ttl": "2h"}))},
	{"E-DNS-4", with(row(dnss.Path, m{"listen-address": []string{"lan0@pool"}})), with(row(dnss.Path, m{"listen-address": []string{"lan0"}}))},
	{"E-DNS-5", with(row(dnss.StaticPath, m{"name": "a.example.com", "type": "AAAA", "address": "192.0.2.5"})), with(row(dnss.StaticPath, m{"name": "a.example.com", "type": "AAAA", "address": "2001:db8::5"}))},
	{"E-DNS-5", with(row(dnss.StaticPath, m{"name": "a.example.com", "type": "CAA"})), with(row(dnss.StaticPath, m{"name": "a.example.com", "type": "CAA", "data": `0 issue "ca.example.net"`}))},
	// The alias a record names is in the config: the near misses have it, so only the one thing differs.
	{"E-DNS-34", with(aliasRow, row(dnss.StaticPath, m{"name": "h.example.com", "type": "A", "address-alias": "hosts"})), with(aliasRow, row(dnss.StaticPath, m{"name": "h.example.com", "type": "AAAA", "address-alias": "hosts"}))},
	{"E-DNS-34", with(aliasRow, row(dnss.StaticPath, m{"name": "h.example.com", "type": "AAAA", "address": "2001:db8::5", "address-alias": "hosts"})), with(aliasRow, row(dnss.StaticPath, m{"name": "h.example.com", "type": "AAAA", "address": "2001:db8::5"}))},
	{"E-DNS-35", with(row(dnss.StaticPath, m{"name": "h.example.com", "type": "AAAA", "address-alias": "hosts"})), with(aliasRow, row(dnss.StaticPath, m{"name": "h.example.com", "type": "AAAA", "address-alias": "hosts"}))},
	{"E-DNS-35", with(row("/firewall/alias-list", m{"name": "hosts", "type": "host", "entries": []string{"192.0.2.9"}}), row(dnss.StaticPath, m{"name": "h.example.com", "type": "AAAA", "address-alias": "hosts"})), with(aliasRow, row(dnss.StaticPath, m{"name": "h.example.com", "type": "AAAA", "address-alias": "hosts"}))},
	// E-DNS-9 again, for the third source: a network entry that names none, and one that names a prefix too.
	{"E-DNS-9", with(row(dnss.AccessPath, m{"src-type": "network", "action": "allow"})), with(row(dnss.AccessPath, m{"src-type": "prefix", "prefix": "192.0.2.0/24", "action": "allow"}))},
	{"E-DNS-6", with(row(dnss.StaticPath, m{"name": "a.example.com", "type": "CNAME", "cname": "b.example.com", "add-ptr": true})), with(row(dnss.StaticPath, m{"name": "a.example.com", "address": "192.0.2.5", "add-ptr": true}))},
	{"E-DNS-7", with(row(dnss.StaticPath, m{"name": "a.example.com", "type": "PTR", "ptrdname": "b.example.com"})), with(row(dnss.StaticPath, m{"name": "5.2.0.192.in-addr.arpa", "type": "PTR", "ptrdname": "b.example.com"}))},
	{"E-DNS-8", with(row(dnss.ForwardPath, m{"zone": "192.0.2.0/25", "servers": []string{"192.0.2.53"}})), with(row(dnss.ForwardPath, m{"zone": "192.0.2.0/24", "servers": []string{"192.0.2.53"}}))},
	{"E-DNS-8", with(row(dnss.ForwardPath, m{"zone": "2001:db8::/34", "servers": []string{"192.0.2.53"}})), with(row(dnss.ForwardPath, m{"zone": "2001:db8::/36", "servers": []string{"192.0.2.53"}}))},
	{"E-DNS-9", with(row(dnss.AccessPath, m{"src-type": "prefix", "zone": "LAN", "action": "allow"})), with(row(dnss.AccessPath, m{"src-type": "zone", "zone": "LAN", "action": "allow"}))},
	{"E-DNS-10", with(row(dnss.StaticPath, m{"name": "a.example.com", "type": "CNAME", "cname": "b.example.com"}), row(dnss.StaticPath, m{"name": "a.example.com", "type": "TXT", "text": "x"})),
		with(row(dnss.StaticPath, m{"name": "a.example.com", "type": "CNAME", "cname": "b.example.com"}), row(dnss.StaticPath, m{"name": "c.example.com", "type": "TXT", "text": "x"}))},
	{"E-DNS-11", with(row(dnss.ForwardPath, m{"zone": "2.0.192.in-addr.arpa", "servers": []string{"192.0.2.53"}}), row(dnss.ForwardPath, m{"zone": "192.0.2.0/24", "servers": []string{"192.0.2.54"}})),
		with(row(dnss.ForwardPath, m{"zone": "3.0.192.in-addr.arpa", "servers": []string{"192.0.2.53"}}), row(dnss.ForwardPath, m{"zone": "192.0.2.0/24", "servers": []string{"192.0.2.54"}}))},
	{"E-DNS-12", with(row(dnss.AccessPath, m{"src-type": "zone", "zone": "LAN", "action": "allow"}), row(dnss.AccessPath, m{"src-type": "prefix", "prefix": "192.0.2.0/24", "action": "refuse"})),
		with(row(dnss.AccessPath, m{"src-type": "zone", "zone": "LAN", "action": "allow"}), row(dnss.AccessPath, m{"src-type": "prefix", "prefix": "192.0.2.128/25", "action": "refuse"}))},
	{"E-DNS-13", with(row(dnss.AccessPath, m{"src-type": "zone", "zone": "DMZ", "action": "allow"})), with(row(dnss.AccessPath, m{"src-type": "zone", "zone": "LAN", "action": "allow"}))},
	{"E-DNS-14", with(row(dnss.StaticPath, m{"name": "ads.example.com", "type": "nxdomain"})), with(row(dnss.StaticPath, m{"name": "ads.example.com", "type": "nxdomain", "match-subdomain": true}))},
	{"E-DNS-15", with(row(dnss.StaticPath, m{"name": "a.example.com", "type": "TXT", "text": "it's"})), with(row(dnss.StaticPath, m{"name": "a.example.com", "type": "TXT", "text": "it is"}))},
	{"W-DNS-1", with(row(dnss.Path, m{"servers": []string{"192.0.2.53"}, "dnssec": false})), with(row(dnss.Path, m{"servers": []string{"192.0.2.53#dns.example.net"}, "dnssec": false, "use-tls": true}))},
	{"W-DNS-2", with(row(dnss.Path, m{"ip-ratelimit": 100})), with(row(dnss.Path, m{"ip-ratelimit": 0}))},
	{"W-DNS-3", with(row(dnss.Path, m{"listen-address": []string{"192.0.2.1"}})), with(row(dnss.Path, m{"listen-address": []string{"192.0.2.1"}}), row(dnss.AccessPath, m{"src-type": "zone", "zone": "LAN", "action": "allow"}))},
	{"W-DNS-4", with(row(dnss.StaticPath, m{"name": "a.corp.example", "address": "192.0.2.5"}), row(dnss.ForwardPath, m{"zone": "corp.example", "servers": []string{"192.0.2.53"}})),
		with(row(dnss.StaticPath, m{"name": "a.corp2.example", "address": "192.0.2.5"}), row(dnss.ForwardPath, m{"zone": "corp.example", "servers": []string{"192.0.2.53"}}))},
	{"W-DNS-5", with(row(dnss.AccessPath, m{"src-type": "prefix", "prefix": "::/0", "action": "allow"})), with(row(dnss.AccessPath, m{"src-type": "prefix", "prefix": "::/0", "action": "refuse"}))},
	{"W-DNS-6", with(row(dnss.AccessPath, m{"src-type": "zone", "zone": "LAN", "action": "allow"})), with(row(dnss.AccessPath, m{"src-type": "zone", "zone": "LAN", "action": "refuse"}))},
	{"W-DNS-7", with(row(dnss.AccessPath, m{"src-type": "zone", "zone": "LAN", "action": "refuse"}), row("/firewall/rule", m{"from": "01J00000000000000000000000", "to": "self", "dst-service": []string{"dns"}})),
		with(row(dnss.AccessPath, m{"src-type": "zone", "zone": "LAN", "action": "allow"}), row("/firewall/rule", m{"from": "01J00000000000000000000000", "to": "self", "dst-service": []string{"dns"}}))},
	{"W-DNS-9", with(row(dnss.Path, m{"servers": []string{"192.0.2.53#dns.example.net"}, "use-tls": true}), row("/ip/dhcp-client", m{"interface": "wan0", "use-peer-dns": true})),
		with(row(dnss.Path, m{"servers": []string{"192.0.2.53#dns.example.net"}, "use-tls": true}), row("/ip/dhcp-client", m{"interface": "wan0", "use-peer-dns": false}))},
	{"W-DNS-9", with(row(dnss.Path, m{"servers": []string{"192.0.2.53#dns.example.net"}, "use-tls": true}), row("/interface/pppoe-client", m{"name": "ppp0", "interface": "wan0", "user": "u", "use-peer-dns": "exclusively"})),
		with(row(dnss.Path, m{"servers": []string{"192.0.2.53#dns.example.net"}, "use-tls": true, "use-dynamic-servers": false}), row("/interface/pppoe-client", m{"name": "ppp0", "interface": "wan0", "user": "u", "use-peer-dns": "exclusively"}))},
	{"E-DNS-16", with(row(dnss.Path, m{"dot-server": true, "listen-address": []string{"192.0.2.1"}, "service-certificate": "01J00000000000000000000003"}),
		row("/system/certificate", m{"name": "ca", "source": "imported", "trusted": true, "certificate": testCertPEM})),
		with(row(dnss.Path, m{"dot-server": true, "listen-address": []string{"192.0.2.1"}}))},
	{"E-DNS-17", with(row(dnss.Path, m{"doh-upstream": []string{"https://dns.example.net/dns-query"}})),
		with(row(dnss.Path, m{"doh-upstream": []string{"https://dns.example.net/dns-query"}, "doh-upstream-addresses": []string{"dns.example.net=2001:db8::53"}}))},
	{"E-DNS-17", with(row(dnss.Path, m{"doh-upstream": []string{"https://dns.example.net/dns-query"}, "doh-upstream-addresses": []string{"other.example.net=192.0.2.53"}})),
		with(row(dnss.Path, m{"doh-upstream": []string{"https://192.0.2.53/dns-query"}}))},
	{"E-DNS-18", with(row(dnss.Path, m{"doh-server": true, "doh-port": 53, "listen-address": []string{"192.0.2.1"}})),
		with(row(dnss.Path, m{"doh-server": true, "doh-port": 8443, "listen-address": []string{"192.0.2.1"}}))},
	{"E-DNS-18", with(row(dnss.Path, m{"dot-server": true, "doh-server": true, "doh-port": 853, "listen-address": []string{"192.0.2.1"}})),
		with(row(dnss.Path, m{"dot-server": true, "doh-server": false, "doh-port": 853, "listen-address": []string{"192.0.2.1"}}))},
	{"W-DNS-10", with(row(dnss.Path, m{"servers": []string{"192.0.2.53"}, "doh-upstream": []string{"https://192.0.2.54/dns-query"}})),
		with(row(dnss.Path, m{"doh-upstream": []string{"https://192.0.2.54/dns-query"}}))},
	{"W-DNS-11", with(row(dnss.Path, m{"dot-server": true})), with(row(dnss.Path, m{"dot-server": true, "encrypted-listen-address": []string{"lan0"}}))},
	{"E-DNS-19", with(row(dnss.BlocklistPath, m{"name": "ads", "url": "http://feeds.example.net/h"})),
		with(row(dnss.BlocklistPath, m{"name": "ads", "url": "http://feeds.example.net/h", "allow-http": true}))},
	{"E-DNS-20", with(row(dnss.BlocklistPath, m{"name": "ads", "url": "https://feeds.example.net/h", "action": "as-feed"})),
		with(row(dnss.BlocklistPath, m{"name": "ads", "url": "https://feeds.example.net/h", "action": "as-feed", "format": "rpz"}))},
	{"E-DNS-21", with(row(dnss.BlocklistPath, m{"name": "a", "url": "https://feeds.example.net/h"}), row(dnss.BlocklistPath, m{"name": "b", "url": "https://feeds.example.net/h"})),
		with(row(dnss.BlocklistPath, m{"name": "a", "url": "https://feeds.example.net/h"}), row(dnss.BlocklistPath, m{"name": "b", "url": "https://feeds.example.net/h", "disabled": true}))},
	{"W-DNS-8", with(row(dnss.Path, m{"trust-anchors": []string{anchor}, "dnssec-insecure-domains": []string{"example.org"}})),
		with(row(dnss.Path, m{"trust-anchors": []string{anchor}, "dnssec-insecure-domains": []string{"www.example.org"}}))},
	{"E-DNS-22", with(row(dnss.ViewPath, m{"name": "vpn", "zone": "VPN", "outgoing-interface": "wg0"})), with(row(dnss.ViewPath, m{"name": "vpn", "zone": "LAN", "outgoing-interface": "wg0"}))},
	{"E-DNS-23", with(row(dnss.ViewPath, m{"name": "a", "zone": "LAN", "outgoing-interface": "wg0"}), row(dnss.ViewPath, m{"name": "b", "zone": "LAN", "outgoing-interface": "wg1"})),
		with(row(dnss.ViewPath, m{"name": "a", "zone": "LAN", "outgoing-interface": "wg0"}), row(dnss.ViewPath, m{"name": "b", "zone": "LAN", "outgoing-interface": "wg1", "disabled": true}))},
	{"E-DNS-24", with(row(dnss.ViewPath, m{"name": "vpn", "zone": "LAN", "outgoing-interface": "lan0"})), with(row(dnss.ViewPath, m{"name": "vpn", "zone": "LAN", "outgoing-interface": "wg0"}))},
	{"E-DNS-2", with(row(dnss.ViewPath, m{"name": "vpn", "zone": "LAN", "outgoing-interface": "wg0", "servers": []string{"198.51.100.53"}, "use-tls": true})),
		with(row(dnss.ViewPath, m{"name": "vpn", "zone": "LAN", "outgoing-interface": "wg0", "servers": []string{"198.51.100.53#dns.example.net"}, "use-tls": true}))},
	{"W-DNS-12", with(row(dnss.ViewPath, m{"name": "vpn", "zone": "LAN", "outgoing-interface": "wg0"}), row(dnss.AccessPath, m{"src-type": "zone", "zone": "LAN", "action": "allow"})),
		with(row(dnss.ViewPath, m{"name": "vpn", "zone": "LAN", "outgoing-interface": "wg0", "disabled": true}), row(dnss.AccessPath, m{"src-type": "zone", "zone": "LAN", "action": "allow"}))},
	// A-332, on both families: the zone's IPv6 with no IPv6 on the tunnel, and with it.
	{"E-DNS-25", with(row(dnss.Path, m{"do-ip4": false, "do-ip6": false})), with(row(dnss.Path, m{"do-ip4": false, "do-ip6": true}))},
	{"E-DNS-26", with(row(dnss.Path, m{"do-tcp": false, "dot-server": true, "listen-address": []string{"192.0.2.1"}})), with(row(dnss.Path, m{"do-tcp": false, "listen-address": []string{"192.0.2.1"}}))},
	{"E-DNS-26", with(row(dnss.Path, m{"do-tcp": false, "doh-server": true, "listen-address": []string{"192.0.2.1"}})), with(row(dnss.Path, m{"do-tcp": true, "doh-server": true, "listen-address": []string{"192.0.2.1"}}))},
	{"E-DNS-27", with(row(dnss.Path, m{"do-udp": false, "do-tcp": false})), with(row(dnss.Path, m{"do-udp": false, "do-tcp": true}))},
	{"W-DNS-16", with(row(dnss.Path, m{"num-threads": 4})), with(row(dnss.Path, m{"num-threads": 1}))},
	{"W-DNS-17", with(row(dnss.Path, m{"serve-expired-ttl": "6h"})), with(row(dnss.Path, m{"serve-expired-ttl": "6h", "serve-expired": true}))},
	// A-3953, both families: a literal listen address no enabled /ip/address row holds (192.0.2.1 is the
	// fixture's), one a row holds, an encrypted listen address, and a row that is disabled.
	{"W-DNS-19", with(row(dnss.Path, m{"listen-address": []string{"192.0.2.77"}})), with(row(dnss.Path, m{"listen-address": []string{"192.0.2.1"}}))},
	{"W-DNS-19", with(row(dnss.Path, m{"listen-address": []string{"2001:db8::1"}})), with(row(dnss.Path, m{"listen-address": []string{"2001:db8::1"}}), row("/ipv6/address", m{"address": "2001:db8::1/64", "interface": "lan0"}))},
	{"W-DNS-19", with(row(dnss.Path, m{"dot-server": true, "encrypted-listen-address": []string{"2001:db8::2"}, "listen-address": []string{"192.0.2.1"}, "service-certificate": "01J00000000000000000000003"})),
		with(row(dnss.Path, m{"dot-server": true, "encrypted-listen-address": []string{"2001:db8::2"}, "listen-address": []string{"192.0.2.1"}, "service-certificate": "01J00000000000000000000003"}), row("/ipv6/address", m{"address": "2001:db8::2/64", "interface": "lan0"}))},
	{"W-DNS-19", with(row(dnss.Path, m{"listen-address": []string{"192.0.2.78"}}), row("/ip/address", m{"address": "192.0.2.78/24", "interface": "lan0", "disabled": true})), with(row(dnss.Path, m{"listen-address": []string{"lan0"}}))},
	{"W-DNS-18", with(row(dnss.Path, m{"custom-server": "do-ip6: no"})), with(row(dnss.Path, m{"verbosity": 2}))},
	{"W-DNS-18", with(row(dnss.Path, m{"custom-toplevel": "stub-zone:\n\tname: example.org"})), with(row(dnss.Path, m{"verbosity": 2}))},
	// A-2060: the directives that reach outside the resolver, and a clause header in custom-server.
	{"E-DNS-28", with(row(dnss.Path, m{"custom-server": "include: /etc/passwd"})), with(row(dnss.Path, m{"custom-server": "includes-nothing: yes\nharden-glue: no"}))},
	{"E-DNS-28", with(row(dnss.Path, m{"custom-toplevel": "stub-zone:\n\tname: example.org\n\tstub-addr: 192.0.2.9\nremote-control:\n\tcontrol-interface: 192.0.2.1"})),
		with(row(dnss.Path, m{"custom-toplevel": "stub-zone:\n\tname: example.org\n\tstub-addr: 2001:db8::9"}))},
	{"E-DNS-29", with(row(dnss.Path, m{"custom-server": "verbosity: 1\nforward-zone:\n\tname: example.org"})), with(row(dnss.Path, m{"custom-toplevel": "forward-zone:\n\tname: example.org\n\tforward-addr: 2001:db8::53"}))},
	{"W-DNS-13", with(row(dnss.ViewPath, m{"name": "vpn", "zone": "LAN", "outgoing-interface": "wg0"}), row("/ipv6/address", m{"address": "2001:db8:1::1/64", "interface": "lan0"}), row("/ip/address", m{"address": "198.51.100.2/32", "interface": "wg0"})),
		with(row(dnss.ViewPath, m{"name": "vpn", "zone": "LAN", "outgoing-interface": "wg0"}), row("/ipv6/address", m{"address": "2001:db8:1::1/64", "interface": "lan0"}), row("/ipv6/address", m{"address": "2001:db8:9::2/128", "interface": "wg0"}))},
	// Exceptions or extra prefixes with the protection off do nothing.
	{"W-DNS-14", with(row(dnss.Path, m{"rebind-protection": false, "rebind-allow-domains": []string{"intranet.example.org"}})),
		with(row(dnss.Path, m{"rebind-protection": true, "rebind-allow-domains": []string{"intranet.example.org"}}))},
	{"W-DNS-14", with(row(dnss.Path, m{"rebind-protection": false, "rebind-extra-prefixes": []string{"203.0.113.0/24"}})),
		with(row(dnss.Path, m{"rebind-protection": false}))},
	// A-1356: an exempt domain beside a public-range own network warns; no exemption and the setting off
	// are the near misses are the near misses. IPv6 too.
	{"W-DNS-15", with(row("/ip/address", m{"address": "203.0.113.1/24", "interface": "lan0"}), row(dnss.Path, m{"rebind-allow-domains": []string{"intranet.example.org"}})),
		with(row("/ip/address", m{"address": "203.0.113.1/24", "interface": "lan0"}), row(dnss.Path, m{"rebind-allow-domains": []string{}}))},
	{"W-DNS-15", with(row("/ipv6/address", m{"address": "2001:db8:5::1/64", "interface": "lan0"}), row(dnss.ForwardPath, m{"zone": "corp.example.org", "servers": []string{"198.51.100.53"}})),
		with(row("/ipv6/address", m{"address": "2001:db8:5::1/64", "interface": "lan0"}), row(dnss.Path, m{"rebind-protect-own-networks": false, "rebind-allow-domains": []string{"intranet.example.org"}}))},
	{"W-DNS-13", with(row(dnss.ViewPath, m{"name": "vpn", "zone": "LAN", "outgoing-interface": "wg0"}), row("/ipv6/address", m{"from-pool": "isp", "interface": "lan0"})),
		with(row(dnss.ViewPath, m{"name": "vpn", "zone": "LAN", "outgoing-interface": "wg0"}), row("/ipv6/address", m{"address": "fe80::1/64", "interface": "lan0"}))},
}

func TestEachDNSCodeFiresAndHasANearMiss(t *testing.T) {
	for _, c := range cases {
		t.Run(c.code, func(t *testing.T) {
			if p := problems(t, c.fires); !has(p, c.code) {
				t.Errorf("didn't fire: %v", p)
			}
			if p := problems(t, c.misses); has(p, c.code) {
				t.Errorf("the near miss fired it: %v", p)
			}
		})
	}
}

// TestEveryDNSCodeIsInTheCatalogue: each code here is in services.md, and each there has a case.
func TestEveryDNSCodeIsInTheCatalogue(t *testing.T) {
	data, err := os.ReadFile("../../../docs/spec/settings/services.md")
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, code := range regexp.MustCompile(`[EW]-DNS-\d+`).FindAllString(string(data), -1) {
		listed[code] = true
	}
	tested := map[string]bool{}
	for _, c := range cases {
		tested[c.code] = true
	}
	var missing []string
	// The handlers' refusals are not checks of a configuration; internal/recon/dns tests them (errsweep_test.go).
	handlers := map[string]bool{"E-DNS-30": true, "E-DNS-31": true, "E-DNS-32": true, "E-DNS-33": true}
	for code := range listed {
		if !tested[code] && !handlers[code] {
			missing = append(missing, code+" (no case)")
		}
	}
	for code := range tested {
		if !listed[code] {
			missing = append(missing, code+" (not in services.md)")
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("%v", missing)
	}
}

func TestReverseZones(t *testing.T) {
	for in, want := range map[string]string{"192.0.2.0/24": "2.0.192.in-addr.arpa", "10.0.0.0/8": "10.in-addr.arpa", "2001:db8::/32": "8.b.d.0.1.0.0.2.ip6.arpa", "2001:db8:1::/52": "0.1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"} {
		got, err := dnss.EffectiveZone(in)
		if err != nil || got != want {
			t.Errorf("%s: %s %v, want %s", in, got, err, want)
		}
	}
	for _, s := range []string{"2001:DB8::53@853#DNS.Example.NET", "192.0.2.53"} {
		if _, err := dnss.ParseServer(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	if s, _ := dnss.ParseServer("2001:DB8::53@853#DNS.Example.NET"); s.String() != "2001:db8::53@853#dns.example.net" {
		t.Errorf("spelling: %s", s)
	}
}

// The rebind settings. Protection is on with no row at all, the exception list takes names and
// not wildcards or the root (which would exempt everything), and the extra prefixes take only
// prefixes of either family on their boundary. Each refusal sits beside a value that is accepted.
func TestRebindSettings(t *testing.T) {
	reg, _ := all.Registry()
	o := reg.Object(dnss.Path)
	if !dnss.Get(&dnss.Resolver, schema.NewRow(schema.SingletonID, ""), "rebind-protection").Bool() {
		t.Error("rebind-protection is not on by default")
	}
	for _, c := range []struct {
		field string
		ok    []any
		bad   []any
	}{
		{"rebind-allow-domains", []any{[]any{"intranet.example.org"}, []any{"Corp.Example.Org.", "10.in-addr.arpa"}}, []any{[]any{"."}, []any{"*.example.org"}, []any{"has space.example.org"}, []any{"a.example.org;x"}}},
		{"rebind-extra-prefixes", []any{[]any{"203.0.113.0/24"}, []any{"2001:db8:77::/48", "198.51.100.0/24"}}, []any{[]any{"203.0.113.5/24"}, []any{"2001:db8::1/32"}, []any{"192.0.2.1"}, []any{"nonsense"}, []any{"0.0.0.0/33"}}},
	} {
		f := o.Field(c.field)
		if f == nil {
			t.Fatalf("no field %s", c.field)
		}
		for _, v := range c.ok {
			if _, err := f.Type.Normalize(v); err != nil {
				t.Errorf("%s %v: %v", c.field, v, err)
			}
		}
		for _, v := range c.bad {
			if _, err := f.Type.Normalize(v); err == nil {
				t.Errorf("%s %v was accepted", c.field, v)
			}
		}
	}
}

// The resolver option types: a zone with a limit, and the /96 under which an answer is synthesised.
// Each refusal sits beside a value that is accepted.
func TestResolverOptionTypes(t *testing.T) {
	reg, _ := all.Registry()
	o := reg.Object(dnss.Path)
	for _, c := range []struct {
		field string
		ok    []any
		bad   []any
	}{
		{"ratelimit-for-domain", []any{[]any{"Example.COM 100"}, []any{"example.org 0"}}, []any{[]any{"."}, []any{"example.com"}, []any{"example.com x"}, []any{"example.com -1"}}},
		{"dns64-prefix", []any{"64:ff9b::/96", "2001:db8:64::/96"}, []any{"64:ff9b::/64", "192.0.2.0/24", "2001:db8::1/96", "::ffff:0:0/96"}},
		{"verbosity", []any{0, 2}, []any{3, -1}},
		{"num-threads", []any{1, 64}, []any{0, 65}},
	} {
		f := o.Field(c.field)
		for _, v := range c.ok {
			if _, err := f.Type.Normalize(v); err != nil {
				t.Errorf("%s %v: %v", c.field, v, err)
			}
		}
		for _, v := range c.bad {
			if _, err := f.Type.Normalize(v); err == nil {
				t.Errorf("%s %v was accepted", c.field, v)
			}
		}
	}
	if v, _ := o.Field("ratelimit-for-domain").Type.Normalize([]any{"Example.COM 100"}); v.Items()[0].Str() != "example.com 100" {
		t.Errorf("spelling: %v", v.Items())
	}
}

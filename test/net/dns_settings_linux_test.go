//go:build linux

package nettest

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// dnsSettingCase is one /ip/dns setting, a value other than its default, and what unbound itself
// says the option is, read with get_option from the running daemon.
type dnsSettingCase struct {
	field  string
	value  any
	option string
	want   string
	// back is what to set it back to, where the default isn't what the lab runs with: DNSSEC is off, as
	// no root is reachable from the namespaces.
	back any
}

var dnsSettingCases = []dnsSettingCase{
	{"cache-size", "8M", "msg-cache-size", "8388608", nil},
	{"rrset-cache-size", "16M", "rrset-cache-size", "16777216", nil},
	{"cache-min-ttl", "30s", "cache-min-ttl", "30", nil},
	{"cache-max-ttl", "2h", "cache-max-ttl", "7200", nil},
	{"cache-max-negative-ttl", "5m", "cache-max-negative-ttl", "300", nil},
	{"prefetch", true, "prefetch", "yes", nil},
	{"serve-expired", true, "serve-expired", "yes", nil},
	{"serve-expired-client-timeout", "900ms", "serve-expired-client-timeout", "900", nil},
	{"minimal-responses", false, "minimal-responses", "no", nil},
	{"qname-minimisation", false, "qname-minimisation", "no", nil},
	// The hardening options: each away from unbound's default, read with get_option, and back.
	{"harden-glue", false, "harden-glue", "no", nil},
	{"harden-dnssec-stripped", false, "harden-dnssec-stripped", "no", nil},
	{"harden-below-nxdomain", false, "harden-below-nxdomain", "no", nil},
	{"harden-referral-path", true, "harden-referral-path", "yes", nil},
	{"harden-algo-downgrade", true, "harden-algo-downgrade", "yes", nil},
	{"use-caps-for-id", true, "use-caps-for-id", "yes", nil},
	{"aggressive-nsec", false, "aggressive-nsec", "no", nil},
	{"deny-any", true, "deny-any", "yes", nil},
	{"unwanted-reply-threshold", 10000, "unwanted-reply-threshold", "10000", nil},
	{"ratelimit", 500, "ratelimit", "500", nil},
	{"ip-ratelimit", 50, "ip-ratelimit", "50", nil},
	{"edns-buffer-size", 1400, "edns-buffer-size", "1400", nil},
	{"max-udp-packet-size", 1400, "max-udp-size", "1400", nil},
	{"hide-identity", false, "hide-identity", "no", nil},
	{"hide-version", false, "hide-version", "no", nil},
	{"log-queries", true, "log-queries", "yes", nil},
	{"log-servfail", true, "log-servfail", "yes", nil},
	{"extended-statistics", false, "extended-statistics", "no", nil},
	{"ede", false, "ede", "no", nil},
	{"tcp-upstream", true, "tcp-upstream", "yes", nil},
	{"dnssec", true, "module-config", "validator iterator", false},
	{"port", 5353, "port", "5353", nil},
	{"outgoing-address", []string{"10.2.0.1"}, "outgoing-interface", "10.2.0.1", nil},
	{"mode", "recursive", "", "", nil},
	// The service-options round: each read from the running daemon, away from its default and back.
	{"key-cache-size", "8M", "key-cache-size", "8388608", nil},
	{"neg-cache-size", "2M", "neg-cache-size", "2097152", nil},
	{"prefetch-key", true, "prefetch-key", "yes", nil},
	{"serve-expired-ttl", "6h", "serve-expired-ttl", "21600", nil},
	{"qname-minimisation-strict", true, "qname-minimisation-strict", "yes", nil},
	{"ratelimit-size", "1M", "ratelimit-size", "1048576", nil},
	{"ip-ratelimit-size", "2M", "ip-ratelimit-size", "2097152", nil},
	{"ip-ratelimit-factor", 4, "ip-ratelimit-factor", "4", nil},
	{"ratelimit-for-domain", []string{"example.com 100"}, "ratelimit-for-domain", "example.com. 100", nil},
	{"ratelimit-below-domain", []string{"example.net 7"}, "ratelimit-below-domain", "example.net. 7", nil},
	{"do-ip4", false, "do-ip4", "no", nil},
	{"do-ip6", false, "do-ip6", "no", nil},
	{"do-udp", false, "do-udp", "no", nil},
	{"do-tcp", false, "do-tcp", "no", nil},
	{"num-threads", 2, "num-threads", "2", nil},
	{"max-concurrent-queries", 512, "num-queries-per-thread", "512", nil},
	{"outgoing-range", 256, "outgoing-range", "256", nil},
	{"log-replies", true, "log-replies", "yes", nil},
	{"log-local-actions", true, "log-local-actions", "yes", nil},
	{"verbosity", 2, "verbosity", "2", nil},
	{"dns64-prefix", "2001:db8:64::/96", "module-config", "dns64 iterator", nil},
	// The escape hatch: a line that undoes a hardening default (harden-glue is on without it), and one
	// for an option with no setting of its own.
	{"custom-server", "harden-glue: no", "harden-glue", "no", nil},
	{"custom-server", "ignore-cd-flag: yes", "ignore-cd-flag", "yes", nil},
}

// dnsSettingsElsewhere are the settings read some other way, each with where.
var dnsSettingsElsewhere = map[string]string{
	"servers":                     "TestDNSForwardsOnBothFamilies, from dump_infra",
	"use-tls":                     "TestDNSOverTLSUpstream, from a capture at the upstream",
	"tls-cert-bundle":             "TestDNSOverTLSUpstream: a test CA's bundle authenticates the upstream, and a wrong name doesn't",
	"trusted-certs":               "TestDNSOverTLSWithATrustedRow: an upstream signed by a private CA answers once the CA is a trusted row, and not before",
	"dnssec-insecure-domains":     "TestDNSSECValidates, from list_insecure and answers",
	"trust-anchors":               "TestDNSSECValidates: the AD flag on the zone each anchors",
	"listen-address":              "every DNS test asks on the LAN addresses, which only listen-address opens",
	"dot-server":                  "TestDNSServesTLSAndHTTPS: kdig over TLS on both families, against nothing before it",
	"doh-server":                  "TestDNSServesTLSAndHTTPS: kdig and curl over HTTPS on both families, against nothing before it",
	"dot-port":                    "TestDNSServesTLSAndHTTPS, unbound's get_option tls-port and kdig on it",
	"doh-port":                    "TestDNSServesTLSAndHTTPS, unbound's get_option https-port and kdig on it",
	"doh-endpoint":                "TestDNSServesTLSAndHTTPS, unbound's get_option http-endpoint and kdig at it",
	"doh-max-streams":             "TestDNSServesTLSAndHTTPS, unbound's get_option http-max-streams",
	"doh-query-buffer-size":       "TestDNSServesTLSAndHTTPS, unbound's get_option http-query-buffer-size",
	"doh-response-buffer-size":    "TestDNSServesTLSAndHTTPS, unbound's get_option http-response-buffer-size",
	"encrypted-listen-address":    "TestDNSServesTLSAndHTTPS: DoT on the IPv4 address named, and not on IPv6",
	"service-certificate":         "TestDNSServesTLSAndHTTPS: the row's certificate, its fingerprint by OpenSSL, and a new one served after a restart",
	"doh-upstream":                "TestDNSOverHTTPSUpstream: the root forwarded to the forwarder, and the upstream's own HTTPS count",
	"doh-upstream-addresses":      "TestDNSOverHTTPSUpstream: the upstream reached at each family's address",
	"doh-upstream-method":         "TestDNSOverHTTPSUpstream: POST and GET each counted at the upstream",
	"doh-upstream-timeout":        "read by the forwarder from its config; unit-tested in internal/doh, as a lab test of a timeout would only wait",
	"doh-upstream-max-queries":    "read by the forwarder from its config; unit-tested in internal/doh (TestConcurrencyCap), as a lab test would only flood loopback",
	"doh-upstream-backoff":        "read by the forwarder from its config; unit-tested in internal/doh (TestDeadUpstreamRemembered), as a lab test would only wait",
	"doh-forwarder-port":          "TestDNSOverHTTPSUpstream: unbound's list_forwards names the loopback forwarder, which answers on 5300",
	"blocklist-allow":             "TestDNSBlocklists: an allowed name answers while its neighbour stays blocked, read with dig on both families",
	"neighbour-aaaa":              "TestDNSLeaseNamesFromNeighbours: off names none of the addresses the table shows, against the same addresses named before",
	"neighbour-aaaa-hold":         "TestDNSLeaseNamesFromNeighbours: an address in the table is named only after the hold, read with dig",
	"neighbour-aaaa-max":          "TestDNSLeaseNamesFromNeighbours: two named of three past their hold, three once the cap is raised",
	"rebind-protection":           "TestDNSRebindProtection: private answers stripped on both families by default, answered with it off, unbound's pid unchanged",
	"rebind-extra-prefixes":       "TestDNSRebindProtection: a documentation-range answer is stripped once its prefix is listed, and answers again when removed",
	"rebind-protect-own-networks": "TestDNSRebindOwnNetworks: the LAN's public and documentation networks are stripped by default on both families, answered with it off, unbound's pid unchanged",
	"rebind-allow-domains":        "TestDNSRebindProtection: the name and what is under it answer with private addresses, and the neighbour that shares a suffix of its label does not",
	"custom-toplevel":             "TestDNSCustomConfig: a stub-zone clause written as it is, listed by list_stubs, and the commit asking for an acknowledgement of W-DNS-18",
	"use-dynamic-servers":         "TestDNSDynamicServersFromDHCP: off, unbound lists no root forward and nothing answers; on, it forwards to what the lease learned",
}

// TestEveryDNSSetting is T-APPLY-4 for /ip/dns: each setting set away from its default and read back
// from the running unbound with get_option, never from the product's config, then set back and read
// again. A field with neither a case nor a written reason fails it. A setting marked live leaves
// unbound's pid alone, and one marked restart doesn't.
func TestEveryDNSSetting(t *testing.T) {
	l := newDNSLab(t, false)
	l.startUpstream(t, "", "")
	x := l.b.Begin()
	x.Set("/ip/dns", "", l.base(l.up.addr4, nil))
	l.allowLAN(x)
	x.apply()
	reg, _ := all.Registry()
	o := reg.Object("/ip/dns")
	seen := map[string]bool{}
	read := func(opt string) string { return strings.Join(strings.Fields(l.control(t, "get_option", opt)), " ") }
	for _, c := range dnsSettingCases {
		seen[c.field] = true
		f := o.Field(c.field)
		before := pidRE2.FindString(l.control(t, "status"))
		x := l.b.Begin()
		x.Set("/ip/dns", "", obj{c.field: c.value})
		r := x.apply()
		// The preview says what happens: a restart, or a fast_reload, as unbound would otherwise be
		// restarted by a refused fast_reload with the preview having said it wouldn't be.
		if kind := map[bool]string{true: "restart", false: "reload"}[f.Impact == schema.Restart]; !strings.Contains(r.String(), `"kind": "`+kind+`"`) {
			t.Errorf("%s is %s, and the plan has no %s:\n%s", c.field, f.Impact, kind, r)
		}
		if restarted := before != pidRE2.FindString(l.control(t, "status")); restarted != (f.Impact == schema.Restart) {
			t.Errorf("%s is %s, and unbound restarted=%v", c.field, f.Impact, restarted)
		}
		if c.option == "" {
			if got := l.control(t, "list_forwards"); strings.Contains(got, ". IN forward") {
				t.Errorf("mode=recursive still forwards the root: %s", got)
			}
		} else if got := read(c.option); got != c.want {
			t.Errorf("%s=%v: unbound's %s is %q, want %q", c.field, c.value, c.option, got, c.want)
		}
		x = l.b.Begin()
		x.Set("/ip/dns", "", obj{c.field: c.back})
		x.apply()
		if c.option != "" {
			if got := read(c.option); got == c.want {
				t.Errorf("%s set back: unbound's %s is still %q", c.field, c.option, got)
			}
		} else if !strings.Contains(l.control(t, "list_forwards"), ". IN forward") {
			t.Error("mode=forward again doesn't forward the root")
		}
	}
	// disabled: stopped, and back.
	seen["disabled"] = true
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"disabled": true})
	x.apply()
	if _, err := l.b.NS.Try("unbound-control", "-c", l.dir+"/unbound.conf", "status"); err == nil {
		t.Error("disabled=yes left unbound running")
	}
	if got := dig(t, l.lan.ns, l.lan.gw4, "www.example.com", "A"); got.status != "" {
		t.Errorf("stopped, and something answered: %s", got.status)
	}
	x = l.b.Begin()
	x.Set("/ip/dns", "", obj{"disabled": nil})
	x.apply()
	if got := dig(t, l.lan.ns, l.lan.gw4, "www.example.com", "A"); !got.has("192.0.2.80") {
		t.Errorf("enabled again, no answer: %v", got.records)
	}
	for _, f := range o.Fields {
		if !seen[f.Name] && dnsSettingsElsewhere[f.Name] == "" {
			t.Errorf("/ip/dns %s has no case and no written reason", f.Name)
		}
	}
}

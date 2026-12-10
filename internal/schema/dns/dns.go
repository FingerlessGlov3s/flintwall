// Package dns declares /ip/dns, the resolver: unbound, with its static records, forwards and access
// (docs/spec/settings/services.md). What talks to unbound is internal/recon/dns.
package dns

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// Paths.
const (
	Path        = "/ip/dns"
	StaticPath  = "/ip/dns/static"
	ForwardPath = "/ip/dns/forward"
	AccessPath  = "/ip/dns/access"
	// DynamicServerPath is the servers WAN clients learned, as dynamic rows naming each (A-480).
	DynamicServerPath = "/ip/dns/dynamic-server"
)

const (
	live    = schema.Live
	restart = schema.Restart
	general = "General"
)

func f(name string, t schema.Type, def any, imp schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Default: def, Impact: imp, Group: group, Help: help}
}

func req(name string, t schema.Type, imp schema.Impact, group, help string) schema.Field {
	return schema.Field{Name: name, Type: t, Required: true, Impact: imp, Group: group, Help: help}
}

func st(name string, t schema.Type, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: t, Help: help}
}

var (
	anyStr  = schema.String(256)
	counter = schema.Int(0, 1<<62)
	list    = schema.List(anyStr, 65536)
)

var labelRE = regexp.MustCompile(`^(\*|[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)$`)

// CanonName is a DNS name as stored: lower case, with no trailing dot, and "." for the root.
func CanonName(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "." {
		return ".", nil
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return "", errors.New("must be a DNS name, such as host.example.com")
	}
	for i, l := range strings.Split(s, ".") {
		if !labelRE.MatchString(l) || l == "*" && i > 0 {
			return "", errors.New("must be a DNS name, such as host.example.com: labels of letters, digits, - and _, up to 63 long, and * only as the first")
		}
	}
	return s, nil
}

// Name is a DNS name.
var Name = withSample(schema.Canonical(253, CanonName), "host.example.com")

// RebindDomain is a domain exempt from rebinding protection: a name, and everything under it. Not the
// root, which would exempt every name, and not a wildcard, which unbound's private-domain doesn't take.
var RebindDomain = withSample(schema.Canonical(253, func(s string) (string, error) {
	n, err := CanonName(s)
	if err != nil {
		return "", err
	}
	if n == "." || strings.HasPrefix(n, "*") {
		return "", errors.New("must be a domain such as intranet.example.org, which is exempt with everything under it: not the root, which would exempt every name, and no wildcard")
	}
	return n, nil
}), "intranet.example.org")

// RebindPrivate is what the resolver strips from an upstream's answer, for a name that isn't an
// exception: the addresses of private networks, loopback, link-local and unspecified, and IPv4 mapped
// into IPv6, which a kernel reaches as IPv4. Unbound's private-address matches an AAAA against the
// IPv6 ranges alone, so the mapped form needs its own entry. The documentation ranges are left out on
// purpose: nothing can be on them, so they are no rebinding target, and the lab answers with them.
// rebind-extra-prefixes adds a network that uses one.
var RebindPrivate = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
	"::/128", "::1/128", "::ffff:0:0/96", "fc00::/7", "fe80::/10",
}

func withSample(t schema.StringType, s string) schema.StringType {
	t.Sample = s
	return t
}

// Server is one upstream as unbound's forward-addr takes it: address[@port][#tls-name].
type Server struct {
	Addr    netip.Addr
	Port    int
	TLSName string
}

func (s Server) String() string {
	out := s.Addr.String()
	if s.Port != 0 {
		out += "@" + strconv.Itoa(s.Port)
	}
	if s.TLSName != "" {
		out += "#" + s.TLSName
	}
	return out
}

// ParseServer reads address[@port][#tls-name].
func ParseServer(in string) (Server, error) {
	var s Server
	rest, name, hasName := strings.Cut(strings.TrimSpace(in), "#")
	addr, port, hasPort := strings.Cut(rest, "@")
	a, err := netip.ParseAddr(addr)
	if err != nil || a.Zone() != "" {
		return s, errors.New("must be address[@port][#tls-name], such as 192.0.2.53, 2001:db8::53@853#dns.example.net")
	}
	s.Addr = a.Unmap()
	if a.Is4In6() {
		s.Addr = a
	}
	if hasPort {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return s, errors.New("the port after @ must be 1 to 65535")
		}
		s.Port = p
	}
	if hasName {
		n, err := CanonName(name)
		if err != nil || n == "." {
			return s, errors.New("the name after # must be the server's TLS name, such as dns.example.net")
		}
		s.TLSName = n
	}
	return s, nil
}

// ServerType is a list item of servers.
var ServerType = withSample(schema.Canonical(300, func(in string) (string, error) {
	s, err := ParseServer(in)
	if err != nil {
		return "", err
	}
	return s.String(), nil
}), "192.0.2.53")

// Insecure is one negative trust anchor: a domain, and when it stops, if it does.
type Insecure struct {
	Domain string
	Until  time.Time // zero for never
}

// ParseInsecure reads domain or domain,until, until being a date or a time in UTC.
func ParseInsecure(in string) (Insecure, error) {
	name, until, has := strings.Cut(strings.TrimSpace(in), ",")
	d, err := CanonName(name)
	if err != nil || d == "." {
		return Insecure{}, errors.New("must be a domain, or domain,expiry, such as broken.example.com,2026-12-01")
	}
	out := Insecure{Domain: d}
	if has {
		for _, layout := range []string{"2006-01-02", time.RFC3339, "2006-01-02T15:04"} {
			if t, err := time.Parse(layout, strings.TrimSpace(until)); err == nil {
				out.Until = t.UTC()
				return out, nil
			}
		}
		return Insecure{}, errors.New("the expiry after the comma must be a date or a time in UTC, such as 2026-12-01 or 2026-12-01T18:00:00Z")
	}
	return out, nil
}

func (i Insecure) String() string {
	if i.Until.IsZero() {
		return i.Domain
	}
	return i.Domain + "," + i.Until.Format(time.RFC3339)
}

// InsecureType is a dnssec-insecure-domains item.
var InsecureType = withSample(schema.Canonical(300, func(in string) (string, error) {
	i, err := ParseInsecure(in)
	if err != nil {
		return "", err
	}
	return i.String(), nil
}), "broken.example.com,2026-12-01T00:00:00Z")

// AnchorType is a trust anchor as unbound's trust-anchor takes it: a DS or DNSKEY record in zone
// file form, checked by unbound-checkconf at commit.
var AnchorType = withSample(schema.Matching(4096, `^[A-Za-z0-9.*_-]+\.? +([0-9]+ +)?(IN +)?(DS|DNSKEY) +[0-9 A-Za-z+/=]+$`, "must be a DS or DNSKEY record, such as \"example.com. DS 12345 13 2 <digest>\""), "example.com. DS 12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")

// ListenType is an address, or an interface's name, whose addresses unbound takes when it starts.
// <interface>@<pool> waits for /ipv6/pool, and is refused until then rather than accepted and ignored.
var ListenType = withSample(schema.Canonical(64, func(s string) (string, error) {
	if v, err := system.AddressOrInterface.Normalize(s); err == nil {
		return v.Str(), nil
	}
	ifname, pool, ok := strings.Cut(s, "@")
	if _, err := schema.IfName.Normalize(ifname); ok && err == nil && pool != "" && !strings.ContainsAny(s, ":") {
		return s, nil
	}
	return "", errors.New("must be an IP address, an interface's name, or <interface>@<pool>")
}), "192.0.2.1")

// DoHPath is the path DNS over HTTPS answers on.
var DoHPath = withSample(schema.Matching(255, `^/[A-Za-z0-9._~!$&'()*+,;=:@/-]*$`, "must be a path starting with /, such as /dns-query"), "/dns-query")

// DoHURL is a DoH upstream: https://host[:port]/path, the host a name or an address.
var DoHURL = withSample(schema.Canonical(512, func(s string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Path == "" {
		return "", errors.New("must be an https:// URL with a path, such as https://dns.example.net/dns-query")
	}
	host := u.Hostname()
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return "", errors.New("the host can't have a zone")
		}
	} else if _, err := CanonName(host); err != nil {
		return "", errors.New("the host must be a DNS name or an address")
	}
	u.Host = strings.ToLower(u.Host)
	return u.String(), nil
}), "https://dns.example.net/dns-query")

// DoHHostAddr is name=address, where a DoH upstream's host is reached.
var DoHHostAddr = withSample(schema.Canonical(300, func(s string) (string, error) {
	name, addr, ok := strings.Cut(strings.TrimSpace(s), "=")
	n, err := CanonName(name)
	a, aerr := netip.ParseAddr(strings.TrimSpace(addr))
	if !ok || err != nil || n == "." || aerr != nil || a.Zone() != "" {
		return "", errors.New("must be name=address, such as dns.example.net=192.0.2.53")
	}
	return n + "=" + a.String(), nil
}), "dns.example.net=192.0.2.53")

// DomainRate is a zone and a limit, as ratelimit-for-domain takes it: the name, a space, queries a second.
var DomainRate = withSample(schema.Canonical(300, func(in string) (string, error) {
	name, qps, ok := strings.Cut(strings.TrimSpace(in), " ")
	n, err := CanonName(name)
	q, qerr := strconv.Atoi(strings.TrimSpace(qps))
	if !ok || err != nil || n == "." || qerr != nil || q < 0 || q > 1<<31-1 {
		return "", errors.New("must be a name and queries a second, such as \"example.com 100\"")
	}
	return n + " " + strconv.Itoa(q), nil
}), "example.com 100")

// Dns64Prefix is the /96 dns64-prefix takes, the only length RFC 6052 lets a resolver synthesise under here.
var Dns64Prefix = withSample(schema.Canonical(64, func(s string) (string, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != 96 || p.Masked() != p {
		return "", errors.New("must be an IPv6 prefix of length 96, such as 64:ff9b::/96 or 2001:db8:64::/96")
	}
	return p.String(), nil
}), "64:ff9b::/96")

// Resolver is /ip/dns.
var Resolver = schema.Object{
	Path: Path, Title: "DNS resolver", Kind: schema.Singleton,
	Help: "The resolver: unbound, forwarding or recursing, with DNSSEC, a cache, and the answers in /ip/dns/static. Clients reach it only on listen-address, and only from what /ip/dns/access allows.",
	Fields: []schema.Field{
		f("disabled", schema.Bool, false, restart, general, "Keep the configuration, but don't run it. yes stops unbound, and the box's own lookups go to the servers directly."),
		f("mode", schema.Enum("forward", "recursive"), "forward", live, general, "forward sends every query unbound can't answer to servers. recursive asks the root and on down itself."),
		f("servers", schema.List(ServerType, 32), nil, live, general, "The upstreams for mode=forward, as address[@port][#tls-name]."),
		f("use-dynamic-servers", schema.Bool, true, live, general, "Also forward to the servers WAN clients with use-peer-dns learned, after servers, while their leases and sessions last. They show in /ip/dns/dynamic-server."),
		f("use-tls", schema.Bool, false, live, general, "DNS over TLS to servers, port 853 unless one says otherwise. Each server needs its #tls-name."),
		f("tcp-upstream", schema.Bool, false, live, general, "Ask upstream servers over TCP only."),
		f("tls-cert-bundle", schema.String(256), "system", restart, general, "The CAs that authenticate a #tls-name: system, or a file's path."),
		f("trusted-certs", schema.Set(schema.Ref("/system/certificate"), 16), nil, restart, general, "Trusted /system/certificate rows that authenticate a #tls-name too, beside tls-cert-bundle: for an upstream with a private CA."),
		f("dnssec", schema.Bool, true, restart, "DNSSEC", "Validate, from the root's key, which unbound keeps current (RFC 5011)."),
		f("dnssec-insecure-domains", schema.List(InsecureType, 256), nil, live, "DNSSEC", "Domains not to validate, each until an optional date or time in UTC: a signed zone that's broken upstream answers rather than failing. An expired one is dropped with no commit."),
		f("trust-anchors", schema.List(AnchorType, 64), nil, live, "DNSSEC", "Extra trust anchors, as DS or DNSKEY records, for a privately signed zone."),
		f("ede", schema.Bool, true, live, "DNSSEC", "RFC 8914 extended errors: a SERVFAIL says why, such as DNSSEC bogus."),
		f("cache-size", schema.Size(65536, 1<<34), 4<<20, live, "Cache", "Bytes for the message cache (unbound's msg-cache-size). A change empties the cache."),
		f("rrset-cache-size", schema.Size(65536, 1<<34), 8<<20, live, "Cache", "Bytes for the record cache (unbound's rrset-cache-size), about twice the message cache. A change empties the cache."),
		f("key-cache-size", schema.Size(65536, 1<<34), 4<<20, live, "Cache", "Bytes for the DNSSEC keys unbound has fetched (unbound's key-cache-size). A change empties the cache."),
		f("neg-cache-size", schema.Size(65536, 1<<34), 1<<20, live, "Cache", "Bytes for the proofs that a name or type doesn't exist, which aggressive-nsec answers from. A change empties the cache."),
		f("cache-min-ttl", schema.Duration(0, 24*time.Hour), "0s", live, "Cache", "Records are kept at least this long, whatever their owners say. Above 0 this breaks low-TTL records."),
		f("cache-max-ttl", schema.Duration(time.Second, 365*24*time.Hour), "1d", live, "Cache", "The longest a record is cached, whatever its TTL says."),
		f("cache-max-negative-ttl", schema.Duration(time.Second, 365*24*time.Hour), "1h", live, "Cache", "The longest an NXDOMAIN or no-data answer is cached."),
		f("prefetch", schema.Bool, false, live, "Cache", "Refresh popular names before they expire."),
		f("prefetch-key", schema.Bool, false, live, "Cache", "Fetch a zone's DNSSEC keys again before they expire. Costs a few more upstream queries, and the first answer after a key expires is not slower."),
		f("serve-expired", schema.Bool, false, live, "Cache", "Answer from an expired record when the upstream doesn't answer in time, RFC 8767, as during a WAN failover."),
		f("serve-expired-client-timeout", schema.Duration(0, time.Minute), "1800ms", live, "Cache", "With serve-expired, how long a client waits for a fresh answer before an expired one."),
		f("serve-expired-ttl", schema.Duration(0, 365*24*time.Hour), "1d", live, "Cache", "With serve-expired, how long past its expiry a record may still be answered from. 0s has no limit."),
		f("minimal-responses", schema.Bool, true, live, general, "Leave out the authority and additional sections where they aren't needed: smaller answers."),
		f("qname-minimisation", schema.Bool, true, live, general, "Send upstream only as much of a name as each server needs."),
		f("qname-minimisation-strict", schema.Bool, false, live, general, "With qname-minimisation, don't fall back to the full name when a server answers a short one with an error, as some broken servers do. Safer for privacy, and some names stop resolving."),
		f("harden-glue", schema.Bool, true, live, "Hardening", "Trust only glue records inside the zone they are for."),
		f("harden-dnssec-stripped", schema.Bool, true, live, "Hardening", "Treat an unsigned answer for a name that should be signed as bogus."),
		f("harden-below-nxdomain", schema.Bool, true, live, "Hardening", "Treat a name below an NXDOMAIN as not existing (RFC 8020)."),
		f("harden-referral-path", schema.Bool, false, live, "Hardening", "Validate the whole delegation path of a referral. More queries."),
		f("harden-algo-downgrade", schema.Bool, false, live, "Hardening", "Refuse a validation that rests on a weaker algorithm when a stronger one is offered."),
		f("use-caps-for-id", schema.Bool, false, live, "Hardening", "Randomise the case of the name in each query (0x20), and refuse a reply that changes it. Some upstreams break."),
		f("aggressive-nsec", schema.Bool, true, live, "Hardening", "Use validated negative records to answer for names they prove absent (RFC 8198)."),
		f("deny-any", schema.Bool, false, live, "Hardening", "Answer an ANY query with a short answer, which shrinks its use in amplification."),
		f("unwanted-reply-threshold", schema.Int(0, 1<<31-1), 0, live, "Hardening", "Unsolicited replies after which the cache is flushed, as a sign of a poisoning attempt. 0 is off."),
		f("ratelimit", schema.Int(0, 1<<31-1), 0, live, "Limits", "Queries a second sent upstream for one zone, 0 for none. An experimental unbound feature."),
		f("ip-ratelimit", schema.Int(0, 1<<31-1), 0, live, "Limits", "Queries a second from one client, 0 for none. The rest are dropped. Experimental upstream."),
		f("ratelimit-size", schema.Size(65536, 1<<34), 4<<20, live, "Limits", "Memory for the per-zone rate limit's counters."),
		f("ratelimit-for-domain", schema.List(DomainRate, 256), nil, live, "Limits", "A limit of its own for one zone, as \"name queries-a-second\", over ratelimit. 0 is no limit for that zone. Experimental upstream."),
		f("ratelimit-below-domain", schema.List(DomainRate, 256), nil, live, "Limits", "A limit for each name below a zone, as \"name queries-a-second\", over ratelimit-for-domain. Experimental upstream."),
		f("ip-ratelimit-size", schema.Size(65536, 1<<34), 4<<20, live, "Limits", "Memory for the per-client rate limit's counters."),
		f("ip-ratelimit-factor", schema.Int(0, 1<<31-1), 10, live, "Limits", "How many times ip-ratelimit a client may send while the request list is more than half full before it is limited: a client is limited at ip-ratelimit over the factor. 0 limits at ip-ratelimit always."),
		f("edns-buffer-size", schema.Int(512, 65535).In("bytes"), 1232, live, general, "The UDP size in bytes unbound offers upstream. 1232 avoids fragments, as DNS Flag Day 2020 advised."),
		f("max-udp-packet-size", schema.Int(512, 65535).In("bytes"), 1232, live, general, "The largest UDP answer unbound sends to clients, in bytes (unbound's max-udp-size)."),
		f("listen-address", schema.List(ListenType, 64), nil, restart, general, "Addresses, or interfaces' names, to answer clients on, beside the box's own loopback. Empty is loopback only."),
		f("port", schema.Int(1, 65535), 53, restart, general, "The port clients ask on. Changing it restarts unbound."),
		f("do-ip4", schema.Bool, true, restart, "Transport", "Answer clients over IPv4 and ask upstream over IPv4. Off with do-ip6 on makes an IPv6-only resolver."),
		f("do-ip6", schema.Bool, true, restart, "Transport", "Answer clients over IPv6 and ask upstream over IPv6."),
		f("do-udp", schema.Bool, true, restart, "Transport", "Use UDP, for clients and upstream."),
		f("do-tcp", schema.Bool, true, restart, "Transport", "Use TCP, for clients and upstream. DNS over TLS and HTTPS to clients need it, and so does an answer too big for UDP."),
		f("num-threads", schema.Int(1, 64), 1, restart, "Transport", "Threads unbound runs. One is enough for a home or small office. Each thread has its own request list and sockets, so memory and open files grow with it: use at most the box's cores."),
		f("max-concurrent-queries", schema.Int(1, 1<<20), 2048, restart, "Transport", "Queries one thread (unbound's num-queries-per-thread) works on at once, with the request list. A query past it waits, or is dropped when the list is full. Memory grows with it, for every thread."),
		f("outgoing-range", schema.Int(16, 1<<16), 4096, restart, "Transport", "Ports each thread has open to ask upstream at once, which sets how many upstream queries run together. Each is an open file, for every thread."),
		f("outgoing-address", schema.List(ListenType, 64), nil, restart, general, "Source addresses for queries upstream, or interfaces whose configured addresses to use. Empty lets the route choose."),
		f("dot-server", schema.Bool, false, restart, "Encrypted", "Serve DNS over TLS to clients on encrypted-listen-address, with service-certificate. /ip/dns/access applies as to plain DNS."),
		f("dot-port", schema.Int(1, 65535), 853, restart, "Encrypted", "tls-port: the port DNS over TLS is served on."),
		f("doh-server", schema.Bool, false, restart, "Encrypted", "Serve DNS over HTTPS (RFC 8484) to clients on encrypted-listen-address, with service-certificate."),
		f("doh-port", schema.Int(1, 65535), 443, restart, "Encrypted", "https-port: the port DNS over HTTPS is served on."),
		f("doh-endpoint", DoHPath, "/dns-query", restart, "Encrypted", "http-endpoint: the path DNS over HTTPS answers on."),
		f("doh-max-streams", schema.Int(1, 1<<16), 100, restart, "Encrypted", "http-max-streams: HTTP/2 streams at once on one connection."),
		f("doh-query-buffer-size", schema.Size(4096, 1<<30), 4<<20, restart, "Encrypted", "http-query-buffer-size: memory for queries waiting on HTTP/2 streams, over every connection."),
		f("doh-response-buffer-size", schema.Size(4096, 1<<30), 4<<20, restart, "Encrypted", "http-response-buffer-size: memory for answers waiting on HTTP/2 streams, over every connection."),
		f("encrypted-listen-address", schema.List(ListenType, 64), nil, restart, "Encrypted", "Addresses, or interfaces' names, DNS over TLS and HTTPS are served on. Empty is listen-address."),
		f("service-certificate", schema.Or(schema.Ref("/system/certificate"), "management"), "management", restart, "Encrypted", "The certificate DNS over TLS and HTTPS serve: management, the box CA's for the box's names, or a /system/certificate row with its key. A renewal restarts unbound."),
		f("doh-upstream", schema.List(DoHURL, 16), nil, live, "Encrypted", "DNS over HTTPS servers to forward to instead of servers, as https:// URLs, asked in order through a forwarder on loopback. Each host is an address, or has one in doh-upstream-addresses, as the forwarder can't ask unbound."),
		f("doh-upstream-addresses", schema.List(DoHHostAddr, 64), nil, live, "Encrypted", "Where a doh-upstream URL's host name is reached, as name=address, one entry per address."),
		f("doh-upstream-method", schema.Enum("post", "get"), "post", live, "Encrypted", "RFC 8484's POST, or GET with the query in the URL, which HTTP caches can keep."),
		f("doh-upstream-timeout", schema.Duration(100*time.Millisecond, time.Minute), "5s", live, "Encrypted", "How long one DoH server has to answer before the next is asked."),
		f("doh-upstream-max-queries", schema.Int(1, 1<<16), 256, live, "Encrypted", "The most queries the DoH forwarder answers at once. Past it a query gets SERVFAIL at once, instead of a goroutine and an HTTPS request waiting out doh-upstream-timeout."),
		f("doh-upstream-backoff", schema.Duration(time.Second, time.Hour), "30s", live, "Encrypted", "How long a DoH server that failed three queries in a row is left alone before one query is tried on it again. Other servers are asked meanwhile; when every one is down, all are still tried."),
		f("doh-forwarder-port", schema.Int(1, 65535), 5300, restart, "Encrypted", "The loopback port the DoH forwarder answers unbound on. A change restarts the forwarder alone."),
		f("blocklist-allow", schema.List(Name, 4096), nil, live, "Blocklists", "Names /ip/dns/blocklist never blocks, each with everything under it: an RPZ passthru zone ahead of the feeds."),
		f("neighbour-aaaa", schema.Bool, true, live, "Lease names", "For a host with a static IPv4 lease, register the global IPv6 addresses the neighbour table shows for its MAC under its name."),
		f("neighbour-aaaa-hold", schema.Duration(time.Second, 30*24*time.Hour), "1h", live, "Lease names", "How long an address must have been in the neighbour table before it's registered, so a short-lived privacy address never is."),
		f("neighbour-aaaa-max", schema.Int(1, 64), 4, live, "Lease names", "The most addresses registered for one host from the neighbour table, the longest-held first."),
		f("hide-identity", schema.Bool, true, live, general, "Don't answer id.server and hostname.bind."),
		f("hide-version", schema.Bool, true, live, general, "Don't answer version.server and version.bind."),
		f("rebind-protection", schema.Bool, true, live, "Rebinding", "DNS rebinding protection: strip private, loopback, link-local, unique-local and mapped-IPv4 addresses (private-address) from an upstream's answer, and, with dns64-prefix set or a NAT64 prefix advertised with /ipv6/nd pref64, the same IPv4 ranges as they are written under that prefix (in the main resolver and in every view) (an address there is a way to that IPv4 host through the NAT64 gateway), so a public name can't point a client's browser at the box or the LAN. Names under rebind-allow-domains and the forwards with allow-private are exempt. Records the box serves itself (/ip/dns/static, leases) are never stripped."),
		f("rebind-extra-prefixes", schema.List(schema.Prefix, 256), nil, live, "Rebinding", "More prefixes to strip beside the built-in private ranges, such as a public block the site uses inside. The built-in list is 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, ::/128, ::1/128, ::ffff:0:0/96, fc00::/7 and fe80::/10."),
		f("rebind-protect-own-networks", schema.Bool, true, live, "Rebinding", "Also strip the box's own networks: every enabled /ip/address prefix, including one from a DHCP or PPP client once bound, joins the built-in list, so a site numbered from a public or documentation block is protected without listing it in rebind-extra-prefixes. A change of address reloads unbound live. Names under rebind-allow-domains and forwards with allow-private are still exempt. Does nothing with rebind-protection off."),
		f("rebind-allow-domains", schema.List(RebindDomain, 256), nil, live, "Rebinding", "private-domain: names, each with everything under it, that may answer with private addresses, such as an internal domain an upstream resolves. A signed zone whose answer holds a private address is otherwise SERVFAIL with dnssec on."),
		f("dns64-prefix", Dns64Prefix, nil, restart, general, "Synthesise an AAAA answer, under this /96 prefix, for a name that has only an A record, so a client with IPv6 and no IPv4 can reach it through a NAT64 gateway. Empty is off; 64:ff9b::/96 is the well-known one. Clients that check DNSSEC themselves fail on a synthesised answer."),
		f("log-queries", schema.Bool, false, live, "Logging", "Log every query to syslog. Noisy, and records what clients look up."),
		f("log-servfail", schema.Bool, false, live, "Logging", "Log why each SERVFAIL happened, to syslog."),
		f("log-replies", schema.Bool, false, live, "Logging", "Every answer, to syslog, with the client, the name and the time it took."),
		f("log-local-actions", schema.Bool, false, live, "Logging", "Every answer the box gave from its own records, blocklists and local zones, to syslog."),
		f("verbosity", schema.Int(0, 2), 1, live, "Logging", "How much unbound says about itself in the log, 0 to 2. Higher levels log every query and flood it, so they aren't offered."),
		f("extended-statistics", schema.Bool, true, live, "Logging", "Collect the extra counters that rcode-counts and the counts by transport need."),
		f("custom-server", schema.Text(16384), nil, live, "Custom", "Unsupported. Lines written as they are into unbound's server: clause, for an option Flintwall has no setting for. Flintwall doesn't check what they mean beyond unbound's own config check, and they can undo any setting above, hardening included. Flintwall's support does not cover what they cause. Setting it needs the dns-raw permission, as it can make the resolver do anything the resolver's account can. A clause header, and the directives include, include-toplevel, username, chroot, directory, pidfile, logfile, python-script, dynlib-file, control-interface and module-config, are refused."),
		f("custom-toplevel", schema.Text(16384), nil, live, "Custom", "Unsupported. Whole clauses, such as a stub-zone: or a view:, written as they are after the rest of unbound's config. They can undo any setting above. Flintwall's support does not cover what they cause. Setting it needs the dns-raw permission. The directives include, include-toplevel, username, chroot, directory, pidfile, logfile, python-script, dynlib-file, control-interface and module-config are refused."),
	},
	Status: []schema.StatusField{
		st("state", schema.StateWords("running=ok,stopped=off,disabled=off,waiting=warning,not run=info").Detailed(), "running, stopped or disabled, from unbound-control status; not run, with why, when the core runs no unbound."),
		st("pid", schema.ID, "unbound's process id. Left out when it could not be read."),
		st("version", anyStr, "unbound's version."),
		st("uptime", schema.Timespan("s"), "How long unbound has run. Left out while it is not running."),
		st("last-reload", anyStr, "How the running config was last applied: start, fast_reload, or restart, and when."),
		st("dynamic-servers", list, "The servers WAN clients learned, each with its client and whether it's used now."),
		st("missing-listen-addresses", schema.List(schema.LinkIP, 64), "Literal addresses in listen-address or encrypted-listen-address that the box does not hold now (no interface has them, or duplicate address detection has not finished or failed): unbound starts anyway and nothing answers there."),
		st("encrypted-listeners", list, "What unbound has open for DNS over TLS and HTTPS, from the sockets the kernel lists for it. Left out when it could not be read."),
		st("service-certificate-fingerprint", anyStr, "SHA-256 of the certificate DNS over TLS and HTTPS serve, as written for unbound."),
		st("blocked", list, "Answers /ip/dns/blocklist and blocklist-allow decided, by RPZ action, from num.rpz.action.*: unbound counts them by action, not by feed."),
		st("doh-forwarder", anyStr, "The DoH forwarder: running with its pid, stopped, or why it isn't running, and its last error."),
		st("queries-total", schema.Counter("count"), "Queries unbound has answered since it started. Left out when it could not be read."),
		st("queries-per-second", schema.Gauge("count"), "Query rate between this read and the last. Left out when it could not be read."),
		st("cache-hits", schema.Counter("count"), "Queries answered from the cache. Left out when it could not be read."),
		st("cache-misses", schema.Counter("count"), "Queries that had to go upstream. Left out when it could not be read."),
		st("cache-hit-ratio", schema.Gauge("percent"), "Percent of queries answered from the cache. Left out when it could not be read."),
		st("prefetches", schema.Counter("count"), "Cache entries refreshed before they expired, with prefetch. Left out when it could not be read."),
		st("expired", schema.Counter("count"), "Answers given from expired records, with serve-expired. Left out when it could not be read."),
		st("cache-used", schema.Gauge("bytes"), "Bytes the message and record caches use. Left out when it could not be read."),
		st("cache-entries", schema.Gauge("count"), "Entries in the message and record caches. Left out when it could not be read."),
		st("recursion-time", anyStr, "The median time a recursive lookup takes, in seconds."),
		st("requests-current", schema.Gauge("count"), "Queries being worked on now. Left out when it could not be read."),
		st("requests-exceeded", schema.Counter("count"), "Queries dropped because the request list was full. Left out when it could not be read."),
		st("requests-overwritten", schema.Counter("count"), "Queries pushed out of a full request list by newer ones. Left out when it could not be read."),
		st("rcode-counts", list, "Answers counted by response code, with extended-statistics."),
		st("query-type-counts", list, "Queries counted by record type, with extended-statistics."),
		st("queries-tcp", schema.Counter("count"), "Queries received over TCP. Left out when it could not be read."),
		st("queries-tls", schema.Counter("count"), "Queries received over DNS over TLS. Left out when it could not be read."),
		st("queries-https", schema.Counter("count"), "Queries received over DNS over HTTPS. Left out when it could not be read."),
		st("queries-ipv6", schema.Counter("count"), "Queries received from clients over IPv6. Left out when it could not be read."),
		st("queries-tcp-out", schema.Counter("count"), "Queries sent upstream over TCP. Left out when it could not be read."),
		st("queries-udp-out", schema.Counter("count"), "Queries sent upstream over UDP. Left out when it could not be read."),
		st("queries-edns", schema.Counter("count"), "Queries that carried an EDNS option. Left out when it could not be read."),
		st("queries-edns-do", schema.Counter("count"), "Queries that set the DNSSEC OK bit. Left out when it could not be read."),
		st("dnssec-secure", schema.Counter("count"), "Answers that passed DNSSEC validation. Left out when it could not be read."),
		st("dnssec-bogus", schema.Counter("count"), "Answers that failed DNSSEC validation. Left out when it could not be read."),
		st("ratelimited", schema.Counter("count"), "Queries dropped by ratelimit or ip-ratelimit. Left out when it could not be read."),
		st("upstreams", list, "Each server unbound has asked, from dump_infra: round-trip time, timeout, timeouts, EDNS and lameness."),
		st("insecure-domains", list, "What unbound doesn't validate now, from list_insecure, with each one's expiry."),
	},
	Actions: []schema.Action{
		{Name: "flush-cache", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Empty the cache: flush_zone of the root."},
		{Name: "flush-name", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Forget one name.", Args: []schema.Field{{Name: "name", Type: Name, Required: true, Help: "The name."}}},
		{Name: "flush-zone", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Forget a name and everything below it.", Args: []schema.Field{{Name: "zone", Type: Name, Required: true, Help: "The zone."}}},
		{Name: "flush-bogus", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Forget what failed DNSSEC, after the problem is fixed."},
		{Name: "flush-negative", Impact: schema.ImpactDisrupts, Scope: schema.ScopeObject, Help: "Forget NXDOMAIN and no-data answers."},
	},
}

// DynamicServer is /ip/dns/dynamic-server: what WAN clients with use-peer-dns learned. Its rows are
// published by the clients, never written, and go when the lease or session does (A-480).
var DynamicServer = schema.Object{
	Path: DynamicServerPath, Title: "Dynamic DNS servers", Kind: schema.Collection, View: true,
	Help: "DNS servers a WAN's DHCP lease or PPP session offered, used as forwarders after /ip/dns servers while /ip/dns has use-dynamic-servers=yes. Each row names its client, and goes when the lease or session ends.",
	Fields: []schema.Field{
		req("address", ServerType, live, general, "The server's address, as the client learned it."),
		req("interface", schema.IfName, live, general, "The WAN interface it was learned on."),
		f("exclusive", schema.Bool, false, live, general, "From a PPP client with use-peer-dns=exclusively: while it's up, /ip/dns servers aren't used."),
	},
	Status: []schema.StatusField{
		st("owner", anyStr, "The client that learned it, such as /ip/dhcp-client wan0 or pppoe-client:ppp0."),
		st("in-use", schema.Bool, "unbound forwards to it now."),
		st("reason", anyStr, "Why it isn't used, when it isn't."),
	},
}

// RecordTypes are the static record types, and the local-zone types that answer for a name instead.
var RecordTypes = []string{"A", "AAAA", "CNAME", "PTR", "TXT", "MX", "SRV", "NS", "HTTPS", "SVCB", "CAA", "SSHFP", "TLSA", "NAPTR", "nxdomain", "nodata", "null", "refuse"}

// BlockTypes map a block type to unbound's local-zone type.
var BlockTypes = map[string]string{"nxdomain": "always_nxdomain", "nodata": "always_nodata", "null": "always_null", "refuse": "always_refuse"}

// aliasName is a firewall alias's name, as /firewall/alias-list keys them.
var aliasName = schema.Matching(32, `^[A-Za-z0-9_-]{1,32}$`, "must be an alias's name").Suggesting("/firewall/alias-list", "name")

// Static is /ip/dns/static.
var Static = schema.Object{
	Path: StaticPath, Title: "DNS records", Kind: schema.Collection,
	Help: "Local records unbound answers itself, and names it answers for with NXDOMAIN, no data, a null address or REFUSED.",
	Fields: []schema.Field{
		req("name", Name, live, general, "The record's owner name."),
		f("type", schema.Enum(RecordTypes...), "A", live, general, "A record type, or nxdomain, nodata, null or refuse, which answer that way for the name, or with match-subdomain for everything under it."),
		f("address", schema.IP, nil, live, general, "For A and AAAA."),
		f("address-alias", aliasName, nil, live, general, "For AAAA, in place of address: a dynamic-ipv6-host alias, answered with one record for each address it holds, read from the interface's addresses as the kernel has them, as the firewall's alias reads them: an address a router advertisement gave the interface counts, an IPv4 or link-local one does not. It follows a prefix change with no commit."),
		f("cname", Name, nil, live, general, "For CNAME."),
		f("ptrdname", Name, nil, live, general, "For PTR."),
		f("text", schema.String(4000), nil, live, general, "For TXT. Split into 255-byte strings."),
		f("mx-preference", schema.Int(0, 65535), 0, live, general, "For MX: lower is tried first."),
		f("mx-exchange", Name, nil, live, general, "For MX."),
		f("srv-priority", schema.Int(0, 65535), 0, live, general, "For SRV: lower is tried first."),
		f("srv-weight", schema.Int(0, 65535), 0, live, general, "For SRV: shares among one priority."),
		f("srv-port", schema.Int(0, 65535), 0, live, general, "For SRV: the service's port."),
		f("srv-target", Name, nil, live, general, "For SRV."),
		f("ns", Name, nil, live, general, "For NS."),
		f("data", schema.String(4000), nil, live, general, "For HTTPS, SVCB, CAA, SSHFP, TLSA and NAPTR: the record's data in zone file form. unbound-checkconf reads it at commit."),
		f("add-ptr", schema.Bool, false, live, general, "Also answer the reverse name, for A and AAAA."),
		f("ttl", schema.Duration(0, 365*24*time.Hour), "1d", live, general, "How long clients may cache it."),
		f("match-subdomain", schema.Bool, false, live, general, "Answer for every name under this one too."),
		f("comment", schema.String(1024), nil, live, general, "A note for operators. Has no effect."),
		f("disabled", schema.Bool, false, live, general, "Keep the row, but leave it out of unbound's config."),
	},
	Status: []schema.StatusField{
		st("effective", schema.Bool, "unbound answers it now, from list_local_data or list_local_zones."),
		st("covering-zone", anyStr, "The local zone that holds it, and its type."),
		st("lines", list, "What it becomes in unbound's config."),
		st("reason", anyStr, "Why a record that should answer does not: an address-alias record whose alias is missing, disabled or holds no address, so the name is asked upstream. Empty while it answers."),
		st("shadows-leases", list, "Lease names this record hides or refuses, as name and address."),
	},
	Actions: []schema.Action{
		{Name: "export", Result: schema.ResultFile, Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Every record as CSV, a header of field names and a row each."},
		{Name: "import", Scope: schema.ScopeObject, Help: "Records from CSV, as export writes it, into a candidate.", Args: []schema.Field{
			{Name: "csv", Type: schema.Text(1 << 20), Required: true, Help: "A header of field names, and a row each."},
			{Name: "candidate", Type: schema.String(64), Required: true, Help: "The candidate to add them to."},
		}},
	},
}

// Forward is /ip/dns/forward.
var Forward = schema.Object{
	Path: ForwardPath, Title: "DNS forwards", Kind: schema.Collection, Key: "zone",
	Help: "Conditional forwarding: a zone's queries go to its own servers, such as an internal domain or a reverse zone.",
	Fields: []schema.Field{
		req("zone", schema.Canonical(253, CanonZone), live, general, "A DNS name, or an IP prefix on an octet or nibble boundary, which becomes its reverse zone."),
		req("servers", schema.List(ServerType, 32), live, general, "The zone's own servers, each as address[@port][#tls-name]."),
		f("dnssec", schema.Bool, false, live, general, "yes validates this zone. no, the default, marks it domain-insecure, as internal zones are usually unsigned."),
		f("use-tls", schema.Bool, false, live, general, "DNS over TLS to these servers."),
		f("use-tcp", schema.Bool, false, live, general, "Over TCP only, for a server that won't answer UDP."),
		f("forward-first", schema.Bool, false, live, general, "If a server answers SERVFAIL, resolve the name the ordinary way instead."),
		f("no-cache", schema.Bool, false, live, general, "Don't cache this zone's answers."),
		f("allow-private", schema.Bool, true, live, general, "private-domain: the zone may answer with private addresses, which rebind-protection would otherwise strip."),
		f("comment", schema.String(1024), nil, live, general, "A note for operators. Has no effect."),
		f("disabled", schema.Bool, false, live, general, "Keep the row, but leave it out of unbound's config."),
	},
	Status: []schema.StatusField{
		st("active", schema.Bool, "unbound has it, from list_forwards."),
		st("effective-zone", anyStr, "The zone, a prefix turned into its reverse zone."),
		st("nodefault-emitted", schema.Bool, "It overrides one of unbound's built-in local zones, such as a private reverse zone."),
	},
	Actions: []schema.Action{
		{Name: "test", Shows: schema.ShowsLines, ShowsKey: "results", Scope: schema.ScopeRow, Help: "Asks each server for the zone's SOA, and says what each answered."},
		{Name: "flush", Impact: schema.ImpactDisrupts, Scope: schema.ScopeEither, Help: "Forget the zone's cached answers."},
	},
}

// Access is /ip/dns/access.
var Access = schema.Object{
	Path: AccessPath, Title: "DNS access", Kind: schema.Collection,
	Help: "Who may query the resolver. Nothing is allowed but the box itself until an entry names a zone or a prefix. The most specific prefix wins.",
	Fields: []schema.Field{
		req("src-type", schema.Enum("zone", "network", "prefix"), live, general, "What the entry names: a firewall zone, a DHCP network or a prefix."),
		f("zone", schema.String(16).Suggesting("/firewall/zone", "name"), nil, live, general, "A firewall zone: the prefixes of its interfaces' addresses."),
		f("network", schema.Ref("/ip/dhcp-server/network"), nil, live, general, "A /ip/dhcp-server/network: its prefix."),
		f("prefix", schema.Prefix, nil, live, general, "An IPv4 or IPv6 prefix."),
		req("action", schema.Enum("allow", "refuse", "deny", "allow-snoop"), live, general, "refuse answers REFUSED, deny drops silently, allow-snoop also answers queries with recursion off, which shows the cache."),
		f("comment", schema.String(1024), nil, live, general, "A note for operators. Has no effect."),
		f("disabled", schema.Bool, false, live, general, "Keep the row, but leave it out of unbound's config."),
	},
	Status: []schema.StatusField{
		st("expanded-prefixes", schema.List(schema.InterfaceAddress, 4096), "Exactly what's written to unbound."),
		st("firewall-state", schema.StateWords("consistent=ok,firewall-blocks=error,access-refuses=error"), "consistent, firewall-blocks or access-refuses, against the firewall's rules to self on port 53."),
	},
	Actions: []schema.Action{
		{Name: "check", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Which entry an address meets, and what the firewall does with its queries.", Args: []schema.Field{{Name: "address", Type: schema.IP, Required: true, Help: "A client's address."}}},
	},
}

// CanonZone is a forward's zone: a DNS name, or a prefix turned into its reverse zone.
func CanonZone(s string) (string, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return "", errors.New("must be a DNS name, or an IP prefix such as 192.0.2.0/24")
		}
		if p.Masked() != p {
			return "", errors.New("the prefix has host bits set")
		}
		return p.String(), nil
	}
	return CanonName(s)
}

// ReverseZone is a prefix's reverse zone, which needs an octet or a nibble boundary.
func ReverseZone(p netip.Prefix) (string, error) {
	b := p.Addr().AsSlice()
	var labels []string
	if p.Addr().Is4() {
		if p.Bits()%8 != 0 {
			return "", fmt.Errorf("%s isn't on an octet boundary, so it has no one reverse zone", p)
		}
		for i := p.Bits()/8 - 1; i >= 0; i-- {
			labels = append(labels, strconv.Itoa(int(b[i])))
		}
		return strings.Join(append(labels, "in-addr", "arpa"), "."), nil
	}
	if p.Bits()%4 != 0 {
		return "", fmt.Errorf("%s isn't on a nibble boundary, so it has no one reverse zone", p)
	}
	for i := p.Bits()/4 - 1; i >= 0; i-- {
		n := b[i/2]
		if i%2 == 0 {
			n >>= 4
		}
		labels = append(labels, strconv.FormatUint(uint64(n&0xf), 16))
	}
	return strings.Join(append(labels, "ip6", "arpa"), "."), nil
}

// EffectiveZone is a forward's zone as unbound has it.
func EffectiveZone(zone string) (string, error) {
	if p, err := netip.ParsePrefix(zone); err == nil {
		return ReverseZone(p)
	}
	return zone, nil
}

// Objects returns the DNS objects.
func Objects() []*schema.Object {
	return []*schema.Object{&Resolver, &Static, &Forward, &Access, &DynamicServer, &Blocklist, &View, &ViewServer}
}

func init() {
	Resolver.Validate = validateResolver
	Static.Validate = validateStatic
	Forward.Validate = validateForward
	Access.Validate = validateAccess
	Blocklist.Validate = validateBlocklist
}

// OwnPrefix is the network an /ip/address value is on, masked, as rebind-protect-own-networks lists
// it. A value that isn't a prefix gives none.
func OwnPrefix(address string) (string, bool) {
	p, err := netip.ParsePrefix(address)
	if err != nil {
		return "", false
	}
	return p.Masked().String(), true
}

// ownOutsideBuiltin says which of prefixes the built-in rebind list doesn't already cover: a public or
// documentation block the site numbers itself from, which is what rebind-protect-own-networks adds.
func ownOutsideBuiltin(prefixes []string) []string {
	var out []string
	for _, s := range prefixes {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			continue
		}
		covered := false
		for _, b := range RebindPrivate {
			if bp, err := netip.ParsePrefix(b); err == nil && bp.Contains(p.Addr()) && bp.Bits() <= p.Bits() {
				covered = true
			}
		}
		if !covered {
			out = append(out, s)
		}
	}
	return out
}

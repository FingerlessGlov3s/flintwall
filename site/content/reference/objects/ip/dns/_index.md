---
title: "DNS resolver"
description: "The resolver: unbound, forwarding or recursing, with DNSSEC, a cache, and the answers in /ip/dns/static."
object: "/ip/dns"
generated: true
---

Path: `/ip/dns`

The resolver: unbound, forwarding or recursing, with DNSSEC, a cache, and the answers in /ip/dns/static. Clients reach it only on listen-address, and only from what /ip/dns/access allows.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | restart | Keep the configuration, but don't run it. yes stops unbound, and the box's own lookups go to the servers directly. |
| `mode` | one of forward, recursive | `forward` | live | forward sends every query unbound can't answer to servers. recursive asks the root and on down itself. |
| `servers` | list of text, up to 300 characters, at most 32 |  | live | The upstreams for mode=forward, as address[@port][#tls-name]. |
| `use-dynamic-servers` | yes or no | `true` | live | Also forward to the servers WAN clients with use-peer-dns learned, after servers, while their leases and sessions last. They show in /ip/dns/dynamic-server. |
| `use-tls` | yes or no | `false` | live | DNS over TLS to servers, port 853 unless one says otherwise. Each server needs its #tls-name. |
| `tcp-upstream` | yes or no | `false` | live | Ask upstream servers over TCP only. |
| `tls-cert-bundle` | text, up to 256 characters | `system` | restart | The CAs that authenticate a #tls-name: system, or a file's path. |
| `trusted-certs` | list of reference to `/system/certificate`, no repeats, at most 16 |  | restart | Trusted /system/certificate rows that authenticate a #tls-name too, beside tls-cert-bundle: for an upstream with a private CA. |
| `minimal-responses` | yes or no | `true` | live | Leave out the authority and additional sections where they aren't needed: smaller answers. |
| `qname-minimisation` | yes or no | `true` | live | Send upstream only as much of a name as each server needs. |
| `qname-minimisation-strict` | yes or no | `false` | live | With qname-minimisation, don't fall back to the full name when a server answers a short one with an error, as some broken servers do. Safer for privacy, and some names stop resolving. |
| `edns-buffer-size` | int, 512 to 65535 bytes | `1232` | live | The UDP size in bytes unbound offers upstream. 1232 avoids fragments, as DNS Flag Day 2020 advised. |
| `max-udp-packet-size` | int, 512 to 65535 bytes | `1232` | live | The largest UDP answer unbound sends to clients, in bytes (unbound's max-udp-size). |
| `listen-address` | list of text, up to 64 characters, at most 64 |  | restart | Addresses, or interfaces' names, to answer clients on, beside the box's own loopback. Empty is loopback only. |
| `port` | int, 1 to 65535 | `53` | restart | The port clients ask on. Changing it restarts unbound. |
| `outgoing-address` | list of text, up to 64 characters, at most 64 |  | restart | Source addresses for queries upstream, or interfaces whose configured addresses to use. Empty lets the route choose. |
| `hide-identity` | yes or no | `true` | live | Don't answer id.server and hostname.bind. |
| `hide-version` | yes or no | `true` | live | Don't answer version.server and version.bind. |
| `dns64-prefix` | text, up to 64 characters |  | restart | Synthesise an AAAA answer, under this /96 prefix, for a name that has only an A record, so a client with IPv6 and no IPv4 can reach it through a NAT64 gateway. Empty is off; 64:ff9b::/96 is the well-known one. Clients that check DNSSEC themselves fail on a synthesised answer. |

### Transport {#group-transport}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `do-ip4` | yes or no | `true` | restart | Answer clients over IPv4 and ask upstream over IPv4. Off with do-ip6 on makes an IPv6-only resolver. |
| `do-ip6` | yes or no | `true` | restart | Answer clients over IPv6 and ask upstream over IPv6. |
| `do-udp` | yes or no | `true` | restart | Use UDP, for clients and upstream. |
| `do-tcp` | yes or no | `true` | restart | Use TCP, for clients and upstream. DNS over TLS and HTTPS to clients need it, and so does an answer too big for UDP. |
| `num-threads` | int, 1 to 64 | `1` | restart | Threads unbound runs. One is enough for a home or small office. Each thread has its own request list and sockets, so memory and open files grow with it: use at most the box's cores. |
| `max-concurrent-queries` | int, 1 to 1048576 | `2048` | restart | Queries one thread (unbound's num-queries-per-thread) works on at once, with the request list. A query past it waits, or is dropped when the list is full. Memory grows with it, for every thread. |
| `outgoing-range` | int, 16 to 65536 | `4096` | restart | Ports each thread has open to ask upstream at once, which sets how many upstream queries run together. Each is an open file, for every thread. |

### Encrypted {#group-encrypted}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `dot-server` | yes or no | `false` | restart | Serve DNS over TLS to clients on encrypted-listen-address, with service-certificate. /ip/dns/access applies as to plain DNS. |
| `dot-port` | int, 1 to 65535 | `853` | restart | tls-port: the port DNS over TLS is served on. |
| `doh-server` | yes or no | `false` | restart | Serve DNS over HTTPS (RFC 8484) to clients on encrypted-listen-address, with service-certificate. |
| `doh-port` | int, 1 to 65535 | `443` | restart | https-port: the port DNS over HTTPS is served on. |
| `doh-endpoint` | text, up to 255 characters | `/dns-query` | restart | http-endpoint: the path DNS over HTTPS answers on. |
| `doh-max-streams` | int, 1 to 65536 | `100` | restart | http-max-streams: HTTP/2 streams at once on one connection. |
| `doh-query-buffer-size` | size, 4096 to 1073741824 bytes | `4194304` | restart | http-query-buffer-size: memory for queries waiting on HTTP/2 streams, over every connection. |
| `doh-response-buffer-size` | size, 4096 to 1073741824 bytes | `4194304` | restart | http-response-buffer-size: memory for answers waiting on HTTP/2 streams, over every connection. |
| `encrypted-listen-address` | list of text, up to 64 characters, at most 64 |  | restart | Addresses, or interfaces' names, DNS over TLS and HTTPS are served on. Empty is listen-address. |
| `service-certificate` | reference to `/system/certificate`, or one of management | `management` | restart | The certificate DNS over TLS and HTTPS serve: management, the box CA's for the box's names, or a /system/certificate row with its key. A renewal restarts unbound. |
| `doh-upstream` | list of text, up to 512 characters, at most 16 |  | live | DNS over HTTPS servers to forward to instead of servers, as https:// URLs, asked in order through a forwarder on loopback. Each host is an address, or has one in doh-upstream-addresses, as the forwarder can't ask unbound. |
| `doh-upstream-addresses` | list of text, up to 300 characters, at most 64 |  | live | Where a doh-upstream URL's host name is reached, as name=address, one entry per address. |
| `doh-upstream-method` | one of post, get | `post` | live | RFC 8484's POST, or GET with the query in the URL, which HTTP caches can keep. |
| `doh-upstream-timeout` | duration, 100ms to 1m | `5s` | live | How long one DoH server has to answer before the next is asked. |
| `doh-upstream-max-queries` | int, 1 to 65536 | `256` | live | The most queries the DoH forwarder answers at once. Past it a query gets SERVFAIL at once, instead of a goroutine and an HTTPS request waiting out doh-upstream-timeout. |
| `doh-upstream-backoff` | duration, 1s to 1h | `30s` | live | How long a DoH server that failed three queries in a row is left alone before one query is tried on it again. Other servers are asked meanwhile; when every one is down, all are still tried. |
| `doh-forwarder-port` | int, 1 to 65535 | `5300` | restart | The loopback port the DoH forwarder answers unbound on. A change restarts the forwarder alone. |

### Cache {#group-cache}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `cache-size` | size, 65536 to 17179869184 bytes | `4194304` | live | Bytes for the message cache (unbound's msg-cache-size). A change empties the cache. |
| `rrset-cache-size` | size, 65536 to 17179869184 bytes | `8388608` | live | Bytes for the record cache (unbound's rrset-cache-size), about twice the message cache. A change empties the cache. |
| `key-cache-size` | size, 65536 to 17179869184 bytes | `4194304` | live | Bytes for the DNSSEC keys unbound has fetched (unbound's key-cache-size). A change empties the cache. |
| `neg-cache-size` | size, 65536 to 17179869184 bytes | `1048576` | live | Bytes for the proofs that a name or type doesn't exist, which aggressive-nsec answers from. A change empties the cache. |
| `cache-min-ttl` | duration, 0s to 1d | `0s` | live | Records are kept at least this long, whatever their owners say. Above 0 this breaks low-TTL records. |
| `cache-max-ttl` | duration, 1s to 365d | `1d` | live | The longest a record is cached, whatever its TTL says. |
| `cache-max-negative-ttl` | duration, 1s to 365d | `1h` | live | The longest an NXDOMAIN or no-data answer is cached. |
| `prefetch` | yes or no | `false` | live | Refresh popular names before they expire. |
| `prefetch-key` | yes or no | `false` | live | Fetch a zone's DNSSEC keys again before they expire. Costs a few more upstream queries, and the first answer after a key expires is not slower. |
| `serve-expired` | yes or no | `false` | live | Answer from an expired record when the upstream doesn't answer in time, RFC 8767, as during a WAN failover. |
| `serve-expired-client-timeout` | duration, 0s to 1m | `1s800ms` | live | With serve-expired, how long a client waits for a fresh answer before an expired one. |
| `serve-expired-ttl` | duration, 0s to 365d | `1d` | live | With serve-expired, how long past its expiry a record may still be answered from. 0s has no limit. |

### DNSSEC {#group-dnssec}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `dnssec` | yes or no | `true` | restart | Validate, from the root's key, which unbound keeps current (RFC 5011). |
| `dnssec-insecure-domains` | list of text, up to 300 characters, at most 256 |  | live | Domains not to validate, each until an optional date or time in UTC: a signed zone that's broken upstream answers rather than failing. An expired one is dropped with no commit. |
| `trust-anchors` | list of text, up to 4096 characters, at most 64 |  | live | Extra trust anchors, as DS or DNSKEY records, for a privately signed zone. |
| `ede` | yes or no | `true` | live | RFC 8914 extended errors: a SERVFAIL says why, such as DNSSEC bogus. |

### Hardening {#group-hardening}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `harden-glue` | yes or no | `true` | live | Trust only glue records inside the zone they are for. |
| `harden-dnssec-stripped` | yes or no | `true` | live | Treat an unsigned answer for a name that should be signed as bogus. |
| `harden-below-nxdomain` | yes or no | `true` | live | Treat a name below an NXDOMAIN as not existing (RFC 8020). |
| `harden-referral-path` | yes or no | `false` | live | Validate the whole delegation path of a referral. More queries. |
| `harden-algo-downgrade` | yes or no | `false` | live | Refuse a validation that rests on a weaker algorithm when a stronger one is offered. |
| `use-caps-for-id` | yes or no | `false` | live | Randomise the case of the name in each query (0x20), and refuse a reply that changes it. Some upstreams break. |
| `aggressive-nsec` | yes or no | `true` | live | Use validated negative records to answer for names they prove absent (RFC 8198). |
| `deny-any` | yes or no | `false` | live | Answer an ANY query with a short answer, which shrinks its use in amplification. |
| `unwanted-reply-threshold` | int, 0 to 2147483647 | `0` | live | Unsolicited replies after which the cache is flushed, as a sign of a poisoning attempt. 0 is off. |
| `blocklist-allow` | list of text, up to 253 characters, at most 4096 |  | live | Names /ip/dns/blocklist never blocks, each with everything under it: an RPZ passthru zone ahead of the feeds. |

### Rebinding {#group-rebinding}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `rebind-protection` | yes or no | `true` | live | DNS rebinding protection: strip private, loopback, link-local, unique-local and mapped-IPv4 addresses (private-address) from an upstream's answer, and, with dns64-prefix set or a NAT64 prefix advertised with /ipv6/nd pref64, the same IPv4 ranges as they are written under that prefix (in the main resolver and in every view) (an address there is a way to that IPv4 host through the NAT64 gateway), so a public name can't point a client's browser at the box or the LAN. Names under rebind-allow-domains and the forwards with allow-private are exempt. Records the box serves itself (/ip/dns/static, leases) are never stripped. |
| `rebind-extra-prefixes` | list of prefix, at most 256 |  | live | More prefixes to strip beside the built-in private ranges, such as a public block the site uses inside. The built-in list is 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, ::/128, ::1/128, ::ffff:0:0/96, fc00::/7 and fe80::/10. |
| `rebind-protect-own-networks` | yes or no | `true` | live | Also strip the box's own networks: every enabled /ip/address prefix, including one from a DHCP or PPP client once bound, joins the built-in list, so a site numbered from a public or documentation block is protected without listing it in rebind-extra-prefixes. A change of address reloads unbound live. Names under rebind-allow-domains and forwards with allow-private are still exempt. Does nothing with rebind-protection off. |
| `rebind-allow-domains` | list of text, up to 253 characters, at most 256 |  | live | private-domain: names, each with everything under it, that may answer with private addresses, such as an internal domain an upstream resolves. A signed zone whose answer holds a private address is otherwise SERVFAIL with dnssec on. |

### Lease names {#group-lease-names}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `neighbour-aaaa` | yes or no | `true` | live | For a host with a static IPv4 lease, register the global IPv6 addresses the neighbour table shows for its MAC under its name. |
| `neighbour-aaaa-hold` | duration, 1s to 30d | `1h` | live | How long an address must have been in the neighbour table before it's registered, so a short-lived privacy address never is. |
| `neighbour-aaaa-max` | int, 1 to 64 | `4` | live | The most addresses registered for one host from the neighbour table, the longest-held first. |

### Limits {#group-limits}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `ratelimit` | int, 0 to 2147483647 | `0` | live | Queries a second sent upstream for one zone, 0 for none. An experimental unbound feature. |
| `ip-ratelimit` | int, 0 to 2147483647 | `0` | live | Queries a second from one client, 0 for none. The rest are dropped. Experimental upstream. |
| `ratelimit-size` | size, 65536 to 17179869184 bytes | `4194304` | live | Memory for the per-zone rate limit's counters. |
| `ratelimit-for-domain` | list of text, up to 300 characters, at most 256 |  | live | A limit of its own for one zone, as "name queries-a-second", over ratelimit. 0 is no limit for that zone. Experimental upstream. |
| `ratelimit-below-domain` | list of text, up to 300 characters, at most 256 |  | live | A limit for each name below a zone, as "name queries-a-second", over ratelimit-for-domain. Experimental upstream. |
| `ip-ratelimit-size` | size, 65536 to 17179869184 bytes | `4194304` | live | Memory for the per-client rate limit's counters. |
| `ip-ratelimit-factor` | int, 0 to 2147483647 | `10` | live | How many times ip-ratelimit a client may send while the request list is more than half full before it is limited: a client is limited at ip-ratelimit over the factor. 0 limits at ip-ratelimit always. |

### Logging {#group-logging}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `log-queries` | yes or no | `false` | live | Log every query to syslog. Noisy, and records what clients look up. |
| `log-servfail` | yes or no | `false` | live | Log why each SERVFAIL happened, to syslog. |
| `log-replies` | yes or no | `false` | live | Every answer, to syslog, with the client, the name and the time it took. |
| `log-local-actions` | yes or no | `false` | live | Every answer the box gave from its own records, blocklists and local zones, to syslog. |
| `verbosity` | int, 0 to 2 | `1` | live | How much unbound says about itself in the log, 0 to 2. Higher levels log every query and flood it, so they aren't offered. |
| `extended-statistics` | yes or no | `true` | live | Collect the extra counters that rcode-counts and the counts by transport need. |

### Custom {#group-custom}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `custom-server` | text, up to 16384 characters |  | live | Unsupported. Lines written as they are into unbound's server: clause, for an option Flintwall has no setting for. Flintwall doesn't check what they mean beyond unbound's own config check, and they can undo any setting above, hardening included. Flintwall's support does not cover what they cause. Setting it needs the dns-raw permission, as it can make the resolver do anything the resolver's account can. A clause header, and the directives include, include-toplevel, username, chroot, directory, pidfile, logfile, python-script, dynlib-file, control-interface and module-config, are refused. |
| `custom-toplevel` | text, up to 16384 characters |  | live | Unsupported. Whole clauses, such as a stub-zone: or a view:, written as they are after the rest of unbound's config. They can undo any setting above. Flintwall's support does not cover what they cause. Setting it needs the dns-raw permission. The directives include, include-toplevel, username, chroot, directory, pidfile, logfile, python-script, dynlib-file, control-interface and module-config are refused. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | running, stopped or disabled, from unbound-control status; not run, with why, when the core runs no unbound. |
| `pid` | id | unbound's process id. Left out when it could not be read. |
| `version` | text, up to 256 characters | unbound's version. |
| `uptime` | timespan | How long unbound has run. Left out while it is not running. |
| `last-reload` | text, up to 256 characters | How the running config was last applied: start, fast_reload, or restart, and when. |
| `dynamic-servers` | list of text, up to 256 characters, at most 65536 | The servers WAN clients learned, each with its client and whether it's used now. |
| `missing-listen-addresses` | list of address, at most 64 | Literal addresses in listen-address or encrypted-listen-address that the box does not hold now (no interface has them, or duplicate address detection has not finished or failed): unbound starts anyway and nothing answers there. |
| `encrypted-listeners` | list of text, up to 256 characters, at most 65536 | What unbound has open for DNS over TLS and HTTPS, from the sockets the kernel lists for it. Left out when it could not be read. |
| `service-certificate-fingerprint` | text, up to 256 characters | SHA-256 of the certificate DNS over TLS and HTTPS serve, as written for unbound. |
| `blocked` | list of text, up to 256 characters, at most 65536 | Answers /ip/dns/blocklist and blocklist-allow decided, by RPZ action, from num.rpz.action.*: unbound counts them by action, not by feed. |
| `doh-forwarder` | text, up to 256 characters | The DoH forwarder: running with its pid, stopped, or why it isn't running, and its last error. |
| `queries-total` | counter | Queries unbound has answered since it started. Left out when it could not be read. |
| `queries-per-second` | gauge | Query rate between this read and the last. Left out when it could not be read. |
| `cache-hits` | counter | Queries answered from the cache. Left out when it could not be read. |
| `cache-misses` | counter | Queries that had to go upstream. Left out when it could not be read. |
| `cache-hit-ratio` | gauge | Percent of queries answered from the cache. Left out when it could not be read. |
| `prefetches` | counter | Cache entries refreshed before they expired, with prefetch. Left out when it could not be read. |
| `expired` | counter | Answers given from expired records, with serve-expired. Left out when it could not be read. |
| `cache-used` | gauge | Bytes the message and record caches use. Left out when it could not be read. |
| `cache-entries` | gauge | Entries in the message and record caches. Left out when it could not be read. |
| `recursion-time` | text, up to 256 characters | The median time a recursive lookup takes, in seconds. |
| `requests-current` | gauge | Queries being worked on now. Left out when it could not be read. |
| `requests-exceeded` | counter | Queries dropped because the request list was full. Left out when it could not be read. |
| `requests-overwritten` | counter | Queries pushed out of a full request list by newer ones. Left out when it could not be read. |
| `rcode-counts` | list of text, up to 256 characters, at most 65536 | Answers counted by response code, with extended-statistics. |
| `query-type-counts` | list of text, up to 256 characters, at most 65536 | Queries counted by record type, with extended-statistics. |
| `queries-tcp` | counter | Queries received over TCP. Left out when it could not be read. |
| `queries-tls` | counter | Queries received over DNS over TLS. Left out when it could not be read. |
| `queries-https` | counter | Queries received over DNS over HTTPS. Left out when it could not be read. |
| `queries-ipv6` | counter | Queries received from clients over IPv6. Left out when it could not be read. |
| `queries-tcp-out` | counter | Queries sent upstream over TCP. Left out when it could not be read. |
| `queries-udp-out` | counter | Queries sent upstream over UDP. Left out when it could not be read. |
| `queries-edns` | counter | Queries that carried an EDNS option. Left out when it could not be read. |
| `queries-edns-do` | counter | Queries that set the DNSSEC OK bit. Left out when it could not be read. |
| `dnssec-secure` | counter | Answers that passed DNSSEC validation. Left out when it could not be read. |
| `dnssec-bogus` | counter | Answers that failed DNSSEC validation. Left out when it could not be read. |
| `ratelimited` | counter | Queries dropped by ratelimit or ip-ratelimit. Left out when it could not be read. |
| `upstreams` | list of text, up to 256 characters, at most 65536 | Each server unbound has asked, from dump_infra: round-trip time, timeout, timeouts, EDNS and lameness. |
| `insecure-domains` | list of text, up to 256 characters, at most 65536 | What unbound doesn't validate now, from list_insecure, with each one's expiry. |

## Actions

### `flush-cache` {#action-flush-cache}

Empty the cache: flush_zone of the root.

### `flush-name` {#action-flush-name}

Forget one name.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `name` | text, up to 253 characters |  | live | **required** The name. |

### `flush-zone` {#action-flush-zone}

Forget a name and everything below it.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `zone` | text, up to 253 characters |  | live | **required** The zone. |

### `flush-bogus` {#action-flush-bogus}

Forget what failed DNSSEC, after the problem is fixed.

### `flush-negative` {#action-flush-negative}

Forget NXDOMAIN and no-data answers.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-DNS-2` | `use-tls=yes` with a server that has no `#tls-name`. |
| `E-DNS-3` | `cache-min-ttl` above `cache-max-ttl`. |
| `E-DNS-4` | An `\<interface>@\<pool>` listen or source address, which waits for `/ipv6/pool`. |
| `W-DNS-1` | `use-tls=no` while `dnssec=no`, as answers are neither private nor authenticated. |
| `W-DNS-2` | `ratelimit` or `ip-ratelimit` is set. Upstream marks both experimental. |
| `W-DNS-3` | `listen-address` is set and `/ip/dns/access` has no allow entries, so clients are refused. |
| `W-DNS-8` | A `dnssec-insecure-domains` entry for a domain with a trust anchor of its own, which wins. |
| `E-DNS-16` | `dot-server` or `doh-server` with a `service-certificate` that's missing, disabled, a trusted CA, or has no key. |
| `E-DNS-17` | A `doh-upstream` URL whose host is a name with no address in `doh-upstream-addresses`. |
| `E-DNS-18` | Two of `port`, `dot-port`, `doh-port` and, with `doh-upstream`, `doh-forwarder-port` are the same. |
| `W-DNS-10` | `doh-upstream` with `servers`, which then aren't used. |
| `W-DNS-11` | `dot-server` or `doh-server` with no listen address, so only loopback has them. |
| `W-DNS-19` | {address} is not an address of any /ip/address row here: the resolver starts anyway and answers on it only once the box holds it (an address from DHCP, a router advertisement or a pool counts when it arrives). Check it for a typing error |
| `W-DNS-14` | `rebind-allow-domains` or `rebind-extra-prefixes` is set and `rebind-protection` is off, so it does nothing. |
| `E-DNS-25` | do-ip4 and do-ip6 are both off, so unbound would neither answer nor ask over any address: leave one on |
| `E-DNS-26` | {field} is on, and DNS over TLS and HTTPS run over TCP: turn do-tcp on, or {field} off |
| `E-DNS-27` | do-udp and do-tcp are both off, so unbound would neither answer nor ask: leave one on |
| `W-DNS-16` | num-threads is {n}: each thread has its own request list of max-concurrent-queries and its own outgoing-range sockets, so memory and open files are about {n} times a single thread's. One thread serves a home or small office |
| `W-DNS-17` | serve-expired-ttl is set and serve-expired is off, so it does nothing |
| `E-DNS-28` | {field} line {n}: {word} reaches outside the resolver (files, the account it runs as, where it is confined, or code to load), and Flintwall sets those itself: remove it |
| `E-DNS-29` | {field} line {n}: {word} starts a clause, and this text is inside the server clause: put whole clauses in custom-toplevel |
| `W-DNS-18` | custom-server and custom-toplevel are written into unbound's config as they are, unsupported: they can undo the hardening defaults and any other setting here, and only unbound's own config check looks at them |
| `W-DNS-15` | `rebind-protect-own-networks` is on, the box has an enabled address outside the built-in list (a public or documentation block), and a name is exempt from rebinding protection by `rebind-allow-domains` or a forward with `allow-private`: names under it can answer with an address on that network, which every other name is stripped of. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dns` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/ip/dns` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/dns` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/ip/dns/status` | Read the live status. |
| `POST` | `/rest/ip/dns/action/flush-cache` | Run `flush-cache`. |
| `POST` | `/rest/ip/dns/action/flush-name` | Run `flush-name`. |
| `POST` | `/rest/ip/dns/action/flush-zone` | Run `flush-zone`. |
| `POST` | `/rest/ip/dns/action/flush-bogus` | Run `flush-bogus`. |
| `POST` | `/rest/ip/dns/action/flush-negative` | Run `flush-negative`. |

### Changing a row

`PATCH /rest/ip/dns` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "tls-cert-bundle": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `flush-cache` {#rest-action-flush-cache}

Takes no arguments: send no body, or `{}`.

#### `flush-name` {#rest-action-flush-name}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "name": "host.example.com"
}
```

#### `flush-zone` {#rest-action-flush-zone}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "zone": "host.example.com"
}
```

#### `flush-bogus` {#rest-action-flush-bogus}

Takes no arguments: send no body, or `{}`.

#### `flush-negative` {#rest-action-flush-negative}

Takes no arguments: send no body, or `{}`.


---
title: "NAT"
description: "Ordered, first match terminates."
object: "/firewall/nat"
generated: true
---

Path: `/firewall/nat`

Ordered, first match terminates. Source-side actions run in postrouting, destination-side in prerouting. Only a connection's first packet is seen.

Any number of rows, in an order that matters.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the row, but don't compile it. |
| `name` | text, up to 32 characters |  | live | In the nft comment and records. |
| `family` | one of both, ipv4, ipv6 | `ipv4` | live | Which family the row translates. ipv4 by default, as IPv6 NAT is the exception. both works only for masquerade and no-nat. |
| `action` | one of source-nat, masquerade, dest-nat, redirect, netmap, nptv6, no-nat |  | live | **required** What the row does. source-nat and masquerade change the source (masquerade uses the outgoing interface's own address). dest-nat and redirect change the destination (redirect to the box itself). netmap maps a whole prefix to another. no-nat exempts a match from a broader row below it. nptv6 maps an IPv6 prefix to another on out-interface, both ways, keeping each host's part. |
| `to-addresses` | NAT target address |  | live | An address, a range or a prefix, on either family. Required for source-nat, dest-nat and netmap. Replies to each address have to reach the box. Applies when `action` is `source-nat` or `dest-nat` or `netmap`. |
| `to-ports` | text, up to 11 characters, or one of same | `same` | live | The port or range to translate to, such as 8080 or 5000-5100. same keeps the packet's own port. Applies when `action` is not `no-nat` or `nptv6`. |
| `persistent` | yes or no | `true` | live | With more than one address in to-addresses, each client always gets the same one, whatever it connects to. |
| `static-port` | yes or no | `true` | live | source-nat and masquerade: keep the client's port, unless another connection has it, which ports-changed counts. no picks a random port every time. |
| `hairpin` | one of no, auto | `no` | live | auto also applies this dest-nat row to traffic from the zone its target is in, and rewrites that traffic's source to the box's own address, so hosts in that zone reach the forward through the public address and the reply comes back through the box. The server then sees the box, not the client, and that zone's pair with itself must allow the traffic. Hosts in other zones get no hairpin. no adds neither: with in-interface or in-zone set, traffic from the inside isn't forwarded; a row with neither still translates it, and a server on the client's own subnet then answers the client directly, so the connection fails. Applies when `action` is `dest-nat`. |
| `companion-accept` | yes or no | `false` | live | Adds a visible accept rule for this row's translated traffic, in exactly one zone pair, so the forward needs no separate rule. See companion-from and companion-to. Applies when `action` is `dest-nat` or `redirect`. |
| `companion-from` | text, up to 32 characters |  | live | The from zone of the pair the companion accept goes in. Give it only if the firewall can't work it out from in-interface and the routes. Applies when `action` is not `nptv6`. |
| `companion-to` | text, up to 32 characters |  | live | The to zone of the pair the companion accept goes in. Give it only if the firewall can't work it out from to-addresses and the routes. Applies when `action` is not `nptv6`. |
| `counters` | yes or no | `true` | live | Keep packet and byte counters for this row, shown in packets and bytes. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### NPTv6 {#group-nptv6}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `inside-prefix` | prefix |  | live | nptv6: the prefix hosts use, usually a ULA. IPv6 only, and the length of outside-prefix. Applies when `action` is `nptv6`. |
| `outside-prefix` | prefix |  | live | nptv6: the prefix the world sees, routed to the box or on out-interface's own link. Applies when `action` is `nptv6`. |
| `inside-pool` | text, up to 80 characters |  | live | nptv6, in place of inside-prefix: the prefix an /ipv6/pool holds, or with \<interface>@\<pool> the piece it gives that interface, followed with no commit. Applies when `action` is `nptv6`. |
| `outside-pool` | text, up to 80 characters |  | live | nptv6, in place of outside-prefix, as inside-pool: usually the delegated pool's piece on the LAN, as lan0@isp. Applies when `action` is `nptv6`. |
| `proxy-ndp` | yes or no | `false` | live | nptv6: answer neighbour discovery on out-interface for each outside address a connection uses, for an outside prefix on that link. Needs proxy-ndp on the interface in /ipv6/settings/interface. Applies when `action` is `nptv6`. |
| `proxy-ndp-hold` | duration, 30s to 365d, or one of unlimited | `5m` | live | nptv6 with proxy-ndp: how long the box keeps answering for an outside address after the last connection that used it has ended. unlimited keeps answering until the row changes or the box restarts. Applies when `action` is `nptv6`. Applies when `proxy-ndp` is `true`. |
| `proxy-ndp-max` | int, 16 to 1048576 | `8192` | live | nptv6 with proxy-ndp: the most outside addresses this row answers neighbour discovery for at once, both those a connection uses and those held for the hold time. Every address of an on-link prefix is one a host on the link can choose, so the table is capped; a new address past the cap is refused, counted and raised as an alarm, and the ones already held keep answering. Raise it for a large on-link prefix of hosts that all talk out. Applies when `action` is `nptv6`. Applies when `proxy-ndp` is `true`. |
| `proxy-ndp-addresses` | list of IPv6 address, no repeats, at most 256 |  | live | nptv6 with proxy-ndp: hosts the box always answers for, with or without a connection, so a server inside can be reached before it has talked out. Each is a host's inside address or its outside one. Applies when `action` is `nptv6`. Applies when `proxy-ndp` is `true`. |

### Logging {#group-logging}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `log` | yes or no | `false` | live | Log the first packet of each connection this row translates. |
| `log-prefix` | text, up to 64 characters |  | live | The text that starts each log line from this row. |

### Match {#group-match}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `port-map` | reference to `/firewall/port-map` |  | live | A /firewall/port-map. On dest-nat, its IPv4 entries are the targets; on a filter rule, it allows what they translate to and its IPv6 pinholes. Applies when `action` is `dest-nat`. Applies when `family` is `ipv4`. |
| `src-address` | list of address match, at most 1024 |  | live | Source addresses, prefixes or ranges, of either family, such as 192.0.2.0/24 or 2001:db8::/32. A literal of one family narrows the row to that family. Applies when `action` is not `nptv6`. |
| `dst-address` | list of address match, at most 1024 |  | live | Destination addresses, prefixes or ranges, as src-address. Where the packet is forwarded, this is the address after destination NAT. Applies when `action` is not `nptv6`. |
| `src-alias` | text, up to 33 characters |  | live | The name of an alias the source must be in, or !name for not in it. The row compiles once per family the alias holds. Applies when `action` is not `nptv6`. |
| `dst-alias` | text, up to 33 characters |  | live | The name of an alias the destination must be in, or !name for not in it. Applies when `action` is not `nptv6`. |
| `orig-dst-address` | list of address match, at most 1024 |  | live | The destination the connection's first packet had, before any destination NAT. Stateful only. Applies when `action` is not `nptv6`. |
| `dst-address-type` | one of unicast, local, broadcast, multicast |  | live | What the routing table says the destination is: unicast, local (an address of this box), broadcast or multicast. local is how a port forward follows an address that changes. Applies when `action` is not `nptv6`. |
| `dst-interface` | text, up to 15 characters |  | live | The destination is an address this interface holds, whatever that address is right now, so the row follows a changing address. Applies when `action` is not `nptv6`. |
| `protocol` | list of text, up to 16 characters, at most 32 |  | live | Protocols, by name or number, such as tcp, udp or 47. A leading ! negates one. icmp means ICMP on an IPv4 rule, ICMPv6 on an IPv6 rule and both on a rule for both families; ipv6-icmp is ICMPv6 alone. ipv6 is IPv6 carried inside another IP packet, not the IP family: choose the family with family. Applies when `action` is not `nptv6`. |
| `src-port` | list of text, up to 13 characters, at most 256 |  | live | Source ports and ranges, such as 1024-65535. A leading ! negates one. Needs a protocol with ports. Applies when `action` is not `nptv6`. |
| `dst-port` | list of text, up to 13 characters, at most 256 |  | live | Destination ports and ranges, such as 443 or 8000-8100. A leading ! negates one. Needs a protocol with ports. Applies when `action` is not `nptv6`. |
| `dst-service` | list of text, up to 32 characters, at most 64 |  | live | Names from /firewall/service-list: traffic to their ports and protocols. Not with dst-port. Applies when `action` is not `nptv6`. |
| `src-service` | list of text, up to 32 characters, at most 64 |  | live | Names from /firewall/service-list: traffic from their ports, such as DNS replies. Not with src-port. Applies when `action` is not `nptv6`. |
| `src-mac-address` | text, up to 18 characters |  | live | The sender's MAC address, such as 00:00:5e:00:53:01. A leading ! negates it. It works only where the packet has a link-layer header, so not on PPP or WireGuard, and not for the box's own traffic. Applies when `action` is not `nptv6`. |
| `dscp` | int, 0 to 63 |  | live | The packet's DSCP value, 0 to 63. Applies when `action` is not `nptv6`. |
| `tcp-flags` | list of text, up to 5 characters, at most 8 |  | live | TCP flags that must be set, such as syn, and with ! in front, flags that must not be set. Applies when `action` is not `nptv6`. |
| `tcp-mss` | text, up to 12 characters |  | live | The MSS option value on a SYN or SYN-ACK: a number or a range, such as 536-1400. Applies when `action` is not `nptv6`. |
| `icmp-type` | list of text, up to 40 characters, at most 32 |  | live | ICMP types, by name such as echo-request, or as type:code. A NAT row sees only the packet that starts a connection, so only types that start one can match: echo, timestamp, information and address mask requests, and on IPv6 echo request and node information query (139). A type:code needs the row's family set to ipv4 or ipv6. Applies when `action` is not `nptv6`. |
| `limit` | text, up to 40 characters |  | live | Match only up to this rate, such as 10/second or 1 mbytes/second, with an optional burst as 10/second:20. Packets over it don't match. Without a burst nft allows 5 packets. Applies when `action` is not `nptv6`. |
| `packet-mark` | text, up to 64 characters |  | live | A named packet mark the packet carries, or no-mark for none. A leading ! negates it. Applies when `action` is not `nptv6`. |
| `routing-mark` | text, up to 64 characters |  | live | A named routing mark the packet carries, or no-mark for none. A leading ! negates it. Applies when `action` is not `nptv6`. |
| `connection-mark` | text, up to 64 characters |  | live | A named connection mark the connection carries, or no-mark for none. A leading ! negates it. Stateful only. Applies when `action` is not `nptv6`. |
| `connection-state` | list of one of new, related, at most 2 |  | live | Connection states to match: new, or related, the first packet of a connection a helper expected. A NAT row sees only a connection's first packet, so established, invalid and untracked never reach it. Applies when `action` is not `nptv6`. |
| `connection-nat-state` | list of one of dstnat, at most 1 |  | live | dstnat: match connections destination NAT translated. For a source-side row only: it runs after destination NAT, in postrouting, and nothing has been source-translated before it. Applies when `action` is not `nptv6`. Applies when `action` is not `dest-nat` or `redirect`. |
| `orig-src-address` | list of address match, at most 1024 |  | live | The source as the connection's first packet had it, before any source NAT. Stateful only. Applies when `action` is not `nptv6`. |
| `src-address-type` | one of unicast, local, broadcast, multicast, blackhole, prohibit, unreachable |  | live | What the routing table says the source address is: unicast, local, broadcast, multicast, blackhole, prohibit or unreachable. Applies when `action` is not `nptv6`. |
| `ttl` | text, up to 12 characters |  | live | The IPv4 time to live: a number or a range, or gt:, lt: or ne: and a number, such as lt:5. Narrows the row to IPv4. Applies when `family` is not `ipv6`. Applies when `action` is not `nptv6`. |
| `hop-limit` | text, up to 12 characters |  | live | The IPv6 hop limit, written as ttl is. Narrows the row to IPv6. Applies when `family` is not `ipv4`. Applies when `action` is not `nptv6`. |
| `packet-size` | text, up to 12 characters |  | live | The whole packet's length in bytes, IP header included: a size or a range. Applies when `action` is not `nptv6`. |
| `nth` | text, up to 11 characters |  | live | every:index. Counts the packets that reach this row, and matches one in every, starting at index, so 3:0 is every third packet. With a dst-limit or connection-limit it counts only the packets that limit matches, so 2:0 beside a connection-limit is every second packet over the count. Applies when `action` is not `nptv6`. |
| `random` | int, 1 to 99 percent |  | live | Match this percentage of packets, 1 to 99, chosen at random. With a dst-limit or connection-limit it chooses among the packets that limit matches. Applies when `action` is not `nptv6`. |
| `hash-split` | text, up to 80 characters |  | live | keys:denominator:remainder, such as src-address+dst-port:4:1. Hashes the keys into denominator buckets and matches one bucket, so all of one key's packets land together. Use it to split traffic evenly. Applies when `action` is not `nptv6`. |
| `symmetric-hash` | text, up to 11 characters |  | live | denominator:remainder, such as 2:0. Hashes the connection's addresses and ports into denominator buckets and matches one, giving both directions of a flow the same bucket. Applies when `action` is not `nptv6`. |
| `ip-header` | list of text, up to 6 characters, at most 4 |  | live | IPv6 extension headers (hop, dst, route, mh) the packet must have, or with ! in front must not have. Narrows the row to IPv6. Applies when `family` is not `ipv4`. Applies when `action` is not `nptv6`. |
| `ipv4-options` | list of text, up to 5 characters, at most 4 |  | live | IPv4 header options (lsrr, ssrr, rr, ra) the packet must have, or with ! in front must not have. Narrows the row to IPv4. Applies when `family` is not `ipv6`. Applies when `action` is not `nptv6`. |
| `priority` | int, 0 to 4294967295 |  | live | The packet's priority number, as a mangle set-priority row or the sending socket set it. Applies when `action` is not `nptv6`. |
| `connection-bytes` | text, up to 41 characters |  | live | Match by the bytes the connection has carried, both ways: a number or a range, such as 1000000-4294967295, with ! to negate. Stateful only, and needs acct on in /firewall/conntrack. Applies when `action` is not `nptv6`. |
| `connection-type` | list of one of ftp, tftp, sip, h323, irc, pptp, sane, snmp, snmp-trap, amanda, netbios-ns, at most 11 |  | live | Connections that a connection-tracking helper of one of these types let in, such as FTP's data connection. Matches the helper of the connection this one was expected by. Stateful only. Applies when `action` is not `nptv6`. |
| `realm` | int, 1 to 65535 |  | live | The routing realm number the packet's route belongs to. Narrows the row to IPv4. Applies when `family` is not `ipv6`. Applies when `action` is not `nptv6`. |
| `flow-label` | int, 0 to 1048575 |  | live | The IPv6 flow label, 0 to 1048575. Narrows the row to IPv6. Applies when `family` is not `ipv4`. Applies when `action` is not `nptv6`. |
| `packet-type` | one of host, broadcast, multicast, other |  | live | How the link layer addressed the frame: host (to this box), broadcast, multicast or other. Not for the box's own traffic, which is all host. Applies when `action` is not `nptv6`. |
| `owner-user` | text, up to 40 characters |  | live | The user of the local socket that sent the packet, by name or number, or addon:\<name> for an addon's own user. For a source-side row only: a packet that arrives has no local socket. Applies when `action` is not `nptv6`. Applies when `action` is not `dest-nat` or `redirect`. |
| `time` | text, up to 64 characters |  | live | Days, a time of day, or both, in the box's time zone: mon,fri 08:00-17:30. A range past midnight runs into the next day. Reloaded with no commit when the zone's offset changes. Applies when `action` is not `nptv6`. |
| `dst-limit` | text, up to 100 characters |  | live | rate[:burst],key[,expire[,ipv4-prefix[,ipv6-prefix]]]. Each key has its own limit: src-address, dst-address, src-and-dst-address, dst-address-and-port or addresses-and-dst-port. A key unseen for expire, 1m by default, is forgotten. A source address in the key is grouped by the prefixes: each IPv4 address by default, and each IPv6 /64, as a host's addresses are many in one /64. A changed setting starts a new, empty set. If the set is full, a key with no room is not limited, and the row does not match it: it carries on to the rows below, unlimited, and is counted in limit-untracked. Applies when `action` is not `nptv6`. |
| `connection-limit` | text, up to 18 characters |  | live | count[,ipv4-prefix[,ipv6-prefix]]. Matches a source, or a source's prefix, with more connections than count, this one among them. IPv4 sources are each address by default, and IPv6 sources each /64, as a host's addresses are many in one /64. Stateful only. If the set is full, a source with no room is not limited, and the row does not match it: it carries on to the rows below, unlimited, and is counted in limit-untracked. Applies when `action` is not `nptv6`. |
| `sctp-chunk` | list of one of data, init, init-ack, sack, heartbeat, heartbeat-ack, abort, shutdown, shutdown-ack, error, cookie-echo, cookie-ack, ecne, cwr, shutdown-complete, asconf-ack, forward-tsn, asconf, at most 18 |  | live | SCTP chunk types, such as init or abort. A packet matches if it carries any of them. Applies when `action` is not `nptv6`. |
| `in-interface` | text, up to 16 characters |  | live | The interface the packet arrives on, by name, so the row survives a PPP reconnect. A leading ! negates it. Applies when `action` is not `nptv6`. |
| `out-interface` | text, up to 16 characters |  | live | The interface the packet leaves by, the real egress, by name. A leading ! negates it. Applies when `action` is not `dest-nat` or `redirect`. |
| `in-zone` | list of text, up to 17 characters, at most 64 |  | live | Match packets that arrive from one of these zones, by name, with ! to negate one. Firewall rules use from instead. Applies when `action` is not `nptv6`. |
| `out-zone` | list of text, up to 17 characters, at most 64 |  | live | Match packets that leave to one of these zones, by name, with ! to negate one. Firewall rules use to instead. Applies when `action` is not `dest-nat` or `redirect`. Applies when `action` is not `nptv6`. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `packets` | counter | Packets this row matched. Only a connection's first packet reaches NAT, so this counts connections, and offloaded connections aren't seen at all. |
| `bytes` | counter | From this row's own nft counter. |
| `last-hit` | time | When this row's counter was last seen to move: the read that saw it, an RFC 3339 time. Hits are seen when the counters are read for a status, so it is within last-hit-within seconds before this. Left out until it has moved while watched. |
| `last-hit-within` | timespan | How long before last-hit the hit could have been: the time between the two reads that saw the counter move. |
| `last-hit-since` | time | From when the counter has been watched: the core's first read of it, or the read after it was last reset (reset-counters, or the table loaded anew as at a start). A commit keeps a row's counter. |
| `last-hit-before` | yes or no | True when the counter already had packets when the watch began, so it was hit at some time before last-hit-since. |
| `limit-untracked` | counter | Packets of the row that dst-limit or connection-limit had no room for, a full set. The row does not match them and they carry on to the rows below, unlimited. |
| `unreadable` | list of text, up to 256 characters, at most 4096 | Counts above that could not be read from the kernel, and why. They are left out, not shown as 0. |
| `companion-row` | text, up to 256 characters | The zone pair the companion accept rule is in, as from>to. |
| `ports-changed` | counter | Connections the kernel gave a different source port, because the client's was already in use on that address. Counted from the connection log, so it needs connection-log=on. |
| `no-address` | list of text, up to 256 characters, at most 4096 | masquerade: each interface it leaves by that is up and holds no usable global address of a family the row translates, such as ppp0 ipv6. Empty when none. Raises the masquerade-no-address alarm. |
| `resolved-to-zone` | text, up to 256 characters | The zone that to-addresses routes to now, from the routing table. |
| `proxy-entries` | list of text, up to 256 characters, at most 4096 | With nptv6 and proxy-ndp: the outside addresses the box answers neighbour discovery for now, on out-interface. |

## Actions

### `compile` {#action-compile}

Show the exact nft this row compiles to, with its hairpin and companion rows, without applying it.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | A candidate's id. Without one, this compiles what's running. |

### `reset-counters` {#action-reset-counters}

Zero this row's packet and byte counters, or every NAT row's with no row given.

### `purge-connections` {#action-purge-connections}

Delete the connection-tracking entries this row's translation made, so a change to the row applies to those connections at once. It cuts them off: clients reconnect. Its hairpin's connections go too. Refused while another NAT rule has the same name, as connections are told apart by rule name.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-FW-17` | `out-interface` or `out-zone` on a destination-side action is an error, because the route is not known yet. |
| `E-FW-96` | icmp-type \<type> can never be true on a NAT row: ... |
| `E-FW-97` | icmp-type !\<type> is always true on a NAT row ...: leave it out |
| `E-FW-18` | `dst-port` or `to-ports` without a port-bearing `protocol` or `dst-service` is an error. |
| `E-FW-19` | `to-addresses` of the wrong family for the rule is an error. A rule of `family=both` cannot take `to-addresses`. Each action's own fields (the NPTv6 group, `to-addresses`, `hairpin`, `port-map`, `companion-accept`, `to-ports`, the out side on a destination action) say which actions they belong to the same way, so a form shows only those. |
| `E-FW-20` | NAT rule "{nat}" has companion-accept on, but {side} is ambiguous. Set companion-{side}. |
| `E-FW-21` | Two rules with an identical full match and a different target are an error. Rules differing in any match field, including only `dst-address`, are **not** a conflict. |
| `W-FW-13` | `hairpin=auto` on a rule whose inside zone's `A -> A` pair does not allow the translated traffic is a warning. |
| `W-FW-14` | NAT rule "{nat}" has no destination or interface match, so it applies to all routed traffic on this port. |
| `W-FW-15` | `companion-accept` whose derived pair has a default of accept is a warning that the row is redundant. |
| `W-FW-63` | `NAT rule "{a}" has no companion, and translates ports of NAT rule "{b}" to the same target ahead of it: "{b}"'s companion accepts only what "{b}" translates, so these connections need a rule, or companion-accept here.` A negated item counts as overlapping. Once a row, at the first such later row. |
| `E-FW-43` | `dst-service` with `dst-port`, or `src-service` with `src-port`, on one rule or NAT row is an error, as it isn't clear whether both must match. Use a service of your own. |
| `E-FW-42` | A CIDR in `to-addresses` with host bits set, such as `203.0.113.127/29`, is an error that names the prefix it's in, `203.0.113.120/29`, and the range form for the addresses meant. A range whose end is below its start is an error too. |
| `W-FW-48` | An address of `to-addresses` inside a connected subnet of `out-interface` that isn't an address of the box is a warning: replies won't arrive, as nothing answers ARP or neighbour discovery for it. |
| `W-FW-49` | A CIDR in `to-addresses` on IPv4 shorter than /31 includes its network and broadcast addresses. That's fine for a range routed to the box, and a warning when it's on a connected subnet. |
| `W-FW-50` | `static-port` on `dest-nat`, `redirect` or `netmap` is a warning that it does nothing there. |
| `E-FW-49` | An `nptv6` row that isn't `family=ipv6`, an IPv4 prefix, prefixes of different lengths, or prefixes that overlap. |
| `E-FW-50` | `proxy-ndp` on an `nptv6` row whose `out-interface` doesn't have `proxy-ndp=yes` in `/ipv6/settings/interface`. |
| `W-FW-55` | An `nptv6` outside prefix on a subnet of `out-interface`, with `proxy-ndp` off, so replies won't arrive. |
| `E-FW-57` | `port-map` with `to-addresses`, `to-ports`, `hairpin`, `companion-accept`, `protocol`, `dst-port` or `dst-service`, as the map's entries are the targets and say the ports. `port-map` on anything but `dest-nat` is E-WHEN, and on another family E-FW-19. |
| `W-FW-61` | Set in-interface to the tunnel |
| `W-FW-73` | Masquerade row "{row}" translates IPv4 only (family ipv4 is the default), and traffic leaves by {if}, which has IPv6 addresses, so its IPv6 connections are not translated. Add a second row with family ipv6 for IPv6, or set family both on a masquerade row. If IPv6 is meant to pass untranslated, acknowledge this warning. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/nat` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/firewall/nat` | Stage a new row. `before` or `after`, a row's selector, in the query puts it in that place; without either it goes last. |
| `GET` | `/rest/firewall/nat/{selector}` | Read one row. |
| `PATCH` | `/rest/firewall/nat/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/firewall/nat/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/firewall/nat/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/firewall/nat/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/firewall/nat/{selector}/move` | Stage a new position: `before` or `after` in the body, a row's selector. |
| `POST` | `/rest/firewall/nat/{selector}/action/compile` | Run `compile`. |
| `POST` | `/rest/firewall/nat/{selector}/action/reset-counters` | Run `reset-counters`. |
| `POST` | `/rest/firewall/nat/{selector}/action/purge-connections` | Run `purge-connections`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/firewall/nat/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/firewall/nat` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "action": "source-nat",
  "to-addresses": "203.0.113.1"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/firewall/nat/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `compile` {#rest-action-compile}

Every argument is optional; one is shown.

```json
{
  "candidate": "example"
}
```

#### `reset-counters` {#rest-action-reset-counters}

Takes no arguments: send no body, or `{}`.

#### `purge-connections` {#rest-action-purge-connections}

Takes no arguments: send no body, or `{}`.


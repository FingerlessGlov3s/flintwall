---
title: "Firewall rules"
description: "One globally ordered list, evaluated first match terminates."
object: "/firewall/rule"
generated: true
---

Path: `/firewall/rule`

One globally ordered list, evaluated first match terminates. Each pair sees its rules in this order, after its implicit rows. Move a row with ?before= or /move.

Any number of rows, in an order that matters.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the row, but don't compile it. |
| `name` | text, up to 32 characters |  | live | The rule's name, used in log prefixes and in warnings. Unset, the row's id is used. |
| `action` | one of accept, drop, reject | `accept` | live | What the rule does with a matching packet: accept, drop or reject. It ends evaluation, so no later rule sees the packet. |
| `reject-with` | one of icmp-admin-prohibited, icmp-no-route, icmp-address-unreachable, icmp-port-unreachable, tcp-reset | `icmp-admin-prohibited` | live | The answer a rejected packet gets, with action=reject: an ICMP error, or a TCP reset. tcp-reset needs protocol=tcp. |
| `family` | one of both, ipv4, ipv6 | `both` | live | Which IP family the rule is for. both, the default, applies it to IPv4 and IPv6 packets alike. Choose ipv4 for a rule that matches IPv4 only, or ipv6 for IPv6 only. An address of one family in a match narrows it further. Set it first, as the protocols a rule takes depend on it: ipv6-icmp is for ipv6 or both. |
| `protocol` | list of text, up to 16 characters, at most 32 |  | live | Protocols, by name or number, such as tcp, udp or 47. A leading ! negates one. icmp means ICMP on an IPv4 rule, ICMPv6 on an IPv6 rule and both on a rule for both families; ipv6-icmp is ICMPv6 alone. ipv6 is IPv6 carried inside another IP packet, not the IP family: choose the family with family. |
| `counters` | yes or no | `true` | live | Keep packet and byte counters for this row, shown in packets and bytes. |
| `add-src-to-alias` | text, up to 32 characters |  | live | A host alias to add the packet's source address to, before the verdict. For things like a list of scanners. The address stays for alias-timeout. |
| `add-dst-to-alias` | text, up to 32 characters |  | live | A host alias to add the packet's destination address to, before the verdict. The address stays for alias-timeout. |
| `offload` | one of default, no | `default` | live | no keeps this rule's connections out of the flowtable, in a pair with offload=yes, so the rules keep seeing their packets. default follows the pair. |
| `stage` | one of forward, raw | `forward` | live | forward is the normal place, after connection tracking. raw drops before connection tracking, which saves its work under a flood. raw is for action=drop only, and only for matches that need no connection. |
| `alias-timeout` | duration, 0s to 365d | `1h` | live | How long an address added by add-src-to-alias or add-dst-to-alias stays. 0 is no timeout, so the alias only grows, which a warning flags. |
| `track` | one of default, no, yes | `default` | flap | An exception to the pair's tracking for what this rule matches: yes tracks it in a stateless pair, no leaves it untracked in a stateful one. default follows the pair. Existing connections stop matching when it changes. |
| `both-directions` | yes or no | `false` | live | Also compiles a mirror of this rule in the reverse pair, with source and destination swapped, so one row covers both directions. |
| `quota` | size, 1 to 1125899906842624 bytes |  | live | Stops matching once this many bytes have matched, across both families and every pair the rule is in. Changing the size starts the count again. |
| `ct-timeout-policy` | list of text, up to 32 characters, at most 4 |  | live | Names of /firewall/ct-timeout-policy rows for the connections this rule accepts, at most one per protocol and family, in place of the pair's and /firewall/conntrack's timeouts. |
| `helper` | text, up to 32 characters |  | live | A /firewall/helper's name: the connections this rule accepts are tracked by it, so their expected connections get in as related. Accept only, in a stateful pair. |
| `unresolved-hostname` | one of match-nothing, match-everything | `match-nothing` | live | What a hostname in this rule's alias does to a drop or reject while it has no answer and none is kept from before: match-nothing leaves the name out, so the rule uses the rest of the alias and an alarm says the name hasn't resolved; match-everything makes the rule deny every address in the alias's place until the name answers. A saved answer is always used. Accept rules and negated aliases ignore it and stay on the safe side: an accept waits for the answer, and a deny on a negated alias covers every address in its place. An alias missing other outside data, such as a feed, makes a deny match everything either way. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Source {#group-source}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `from` | reference to `/firewall/zone`, or one of self, any |  | live | **required** The zone the packets come from, self (the box itself) or any. |
| `src-address` | list of address match, at most 1024 |  | live | Source addresses, prefixes or ranges, of either family, such as 192.0.2.0/24 or 2001:db8::/32. A literal of one family narrows the row to that family. |
| `src-alias` | text, up to 33 characters |  | live | The name of an alias the source must be in, or !name for not in it. The row compiles once per family the alias holds. |
| `src-port` | list of text, up to 13 characters, at most 256 |  | live | Source ports and ranges, such as 1024-65535. A leading ! negates one. Needs a protocol with ports. |
| `src-service` | list of text, up to 32 characters, at most 64 |  | live | Names from /firewall/service-list: traffic from their ports, such as DNS replies. Not with src-port. |
| `in-interface` | text, up to 16 characters |  | live | The interface the packet arrives on, by name, so the row survives a PPP reconnect. A leading ! negates it. Applies when `from` is not `self`. |
| `src-mac-address` | text, up to 18 characters |  | live | The sender's MAC address, such as 00:00:5e:00:53:01. A leading ! negates it. It works only where the packet has a link-layer header, so not on PPP or WireGuard, and not for the box's own traffic. Applies when `from` is not `self`. |
| `orig-src-address` | list of address match, at most 1024 |  | live | The source as the connection's first packet had it, before any source NAT. Stateful only. Applies when `track` is `default`. Applies when `stage` is `forward`. |
| `src-address-type` | one of unicast, local, broadcast, multicast, blackhole, prohibit, unreachable |  | live | What the routing table says the source address is: unicast, local, broadcast, multicast, blackhole, prohibit or unreachable. |

### Destination {#group-destination}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `to` | reference to `/firewall/zone`, or one of self, any |  | live | **required** The zone the packets go to, self (the box itself) or any. any puts the rule in every matching pair, at this position in the list. |
| `dst-address` | list of address match, at most 1024 |  | live | Destination addresses, prefixes or ranges, as src-address. Where the packet is forwarded, this is the address after destination NAT. |
| `dst-alias` | text, up to 33 characters |  | live | The name of an alias the destination must be in, or !name for not in it. |
| `dst-port` | list of text, up to 13 characters, at most 256 |  | live | Destination ports and ranges, such as 443 or 8000-8100. A leading ! negates one. Needs a protocol with ports. |
| `dst-service` | list of text, up to 32 characters, at most 64 |  | live | Names from /firewall/service-list: traffic to their ports and protocols. Not with dst-port. |
| `out-interface` | text, up to 16 characters |  | live | The interface the packet leaves by, the real egress, by name. A leading ! negates it. Applies when `to` is not `self`. Applies when `track` is `default`. |
| `orig-dst-address` | list of address match, at most 1024 |  | live | The destination the connection's first packet had, before any destination NAT. Stateful only. Applies when `track` is `default`. Applies when `stage` is `forward`. |
| `dst-address-type` | one of unicast, local, broadcast, multicast |  | live | What the routing table says the destination is: unicast, local (an address of this box), broadcast or multicast. local is how a port forward follows an address that changes. |
| `dst-interface` | text, up to 15 characters |  | live | The destination is an address this interface holds, whatever that address is right now, so the row follows a changing address. |

### More matches {#group-more-matches}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `limit-when-full` | one of accept, drop |  | live | What a new source or key gets while the set of its dst-limit or connection-limit is full: accept leaves it to the rules below, unlimited and counted in limit-untracked, and drop refuses it. Unset, it is drop on a rule that drops or rejects, and accept on any other, so a full set never turns a deny off. What a full set costs: a set holds 65,536 sources or keys, and whoever can show the rule that many (spoofed first packets on IPv4, or one /48 on IPv6 at the default /64 grouping) makes a drop or reject rule refuse every new source until the entries expire, so the one who fills the set denies the service to everyone else. An alarm is raised while limit-untracked rises on a row that refuses. accept keeps the service open and leaves the sources with no room unlimited. |
| `port-map` | reference to `/firewall/port-map` |  | live | A /firewall/port-map. On dest-nat, its IPv4 entries are the targets; on a filter rule, it allows what they translate to and its IPv6 pinholes. Applies when `track` is `default`. Applies when `stage` is `forward`. |
| `dscp` | int, 0 to 63 |  | live | The packet's DSCP value, 0 to 63. |
| `tcp-flags` | list of text, up to 5 characters, at most 8 |  | live | TCP flags that must be set, such as syn, and with ! in front, flags that must not be set. |
| `tcp-mss` | text, up to 12 characters |  | live | The MSS option value on a SYN or SYN-ACK: a number or a range, such as 536-1400. |
| `icmp-type` | list of text, up to 40 characters, at most 32 |  | live | ICMP types, by name such as echo-request, or as type:code. A type:code needs the row's family set to ipv4 or ipv6. |
| `limit` | text, up to 40 characters |  | live | Match only up to this rate, such as 10/second or 1 mbytes/second, with an optional burst as 10/second:20. Packets over it don't match. Without a burst nft allows 5 packets. |
| `packet-mark` | text, up to 64 characters |  | live | A named packet mark the packet carries, or no-mark for none. A leading ! negates it. Applies when `track` is `default`. Applies when `stage` is `forward`. |
| `routing-mark` | text, up to 64 characters |  | live | A named routing mark the packet carries, or no-mark for none. A leading ! negates it. Applies when `track` is `default`. Applies when `stage` is `forward`. |
| `connection-mark` | text, up to 64 characters |  | live | A named connection mark the connection carries, or no-mark for none. A leading ! negates it. Stateful only. Applies when `track` is `default`. Applies when `stage` is `forward`. |
| `connection-state` | list of one of new, established, related, invalid, untracked, at most 5 |  | live | Connection states to match: new, established, related, invalid or untracked. Stateful only, except untracked. On a rule the pair's implicit rows come first: established and related reach it only for a flow that moved here from another pair, or with implicit-established off; invalid only with implicit-invalid-drop off; untracked only above a track=no rule, and in a stateless pair every packet is untracked. Applies when `track` is `default`. Applies when `stage` is `forward`. |
| `connection-nat-state` | list of one of srcnat, dstnat, at most 2 |  | live | Match connections that source NAT (srcnat) or destination NAT (dstnat) translated. Stateful only. Source NAT happens after the rules, so on a rule srcnat holds only for a later packet, which the pair's established accept takes unless the flow moved here from another pair, and never on a rule to self. Applies when `track` is `default`. Applies when `stage` is `forward`. |
| `ttl` | text, up to 12 characters |  | live | The IPv4 time to live: a number or a range, or gt:, lt: or ne: and a number, such as lt:5. Narrows the row to IPv4. Applies when `family` is not `ipv6`. |
| `hop-limit` | text, up to 12 characters |  | live | The IPv6 hop limit, written as ttl is. Narrows the row to IPv6. Applies when `family` is not `ipv4`. |
| `packet-size` | text, up to 12 characters |  | live | The whole packet's length in bytes, IP header included: a size or a range. |
| `nth` | text, up to 11 characters |  | live | every:index. Counts the packets that reach this row, and matches one in every, starting at index, so 3:0 is every third packet. With a dst-limit or connection-limit it counts only the packets that limit matches, so 2:0 beside a connection-limit is every second packet over the count. |
| `random` | int, 1 to 99 percent |  | live | Match this percentage of packets, 1 to 99, chosen at random. With a dst-limit or connection-limit it chooses among the packets that limit matches. |
| `hash-split` | text, up to 80 characters |  | live | keys:denominator:remainder, such as src-address+dst-port:4:1. Hashes the keys into denominator buckets and matches one bucket, so all of one key's packets land together. Use it to split traffic evenly. |
| `symmetric-hash` | text, up to 11 characters |  | live | denominator:remainder, such as 2:0. Hashes the connection's addresses and ports into denominator buckets and matches one, giving both directions of a flow the same bucket. |
| `ip-header` | list of text, up to 6 characters, at most 4 |  | live | IPv6 extension headers (hop, dst, route, mh) the packet must have, or with ! in front must not have. Narrows the row to IPv6. Applies when `family` is not `ipv4`. |
| `ipv4-options` | list of text, up to 5 characters, at most 4 |  | live | IPv4 header options (lsrr, ssrr, rr, ra) the packet must have, or with ! in front must not have. Narrows the row to IPv4. Applies when `family` is not `ipv6`. |
| `priority` | int, 0 to 4294967295 |  | live | The packet's priority number, as a mangle set-priority row or the sending socket set it. |
| `connection-bytes` | text, up to 41 characters |  | live | Match by the bytes the connection has carried, both ways: a number or a range, such as 1000000-4294967295, with ! to negate. Stateful only, and needs acct on in /firewall/conntrack. Applies when `track` is `default`. Applies when `stage` is `forward`. |
| `connection-direction` | one of original, reply |  | live | Match the direction of the packet in its connection: original (from the side that opened it) or reply. Stateful only. On a rule, a reply reaches it only for a flow that moved here from another pair, or with the reverse pair's implicit-established off. Applies when `track` is `default`. Applies when `stage` is `forward`. |
| `connection-type` | list of one of ftp, tftp, sip, h323, irc, pptp, sane, snmp, snmp-trap, amanda, netbios-ns, at most 11 |  | live | Connections that a connection-tracking helper of one of these types let in, such as FTP's data connection. Matches the helper of the connection this one was expected by. Stateful only. Applies when `track` is `default`. Applies when `stage` is `forward`. |
| `realm` | int, 1 to 65535 |  | live | The routing realm number the packet's route belongs to. Narrows the row to IPv4. Applies when `family` is not `ipv6`. |
| `flow-label` | int, 0 to 1048575 |  | live | The IPv6 flow label, 0 to 1048575. Narrows the row to IPv6. Applies when `family` is not `ipv4`. |
| `packet-type` | one of host, broadcast, multicast, other |  | live | How the link layer addressed the frame: host (to this box), broadcast, multicast or other. Not for the box's own traffic, which is all host. Applies when `from` is not `self`. |
| `owner-user` | text, up to 40 characters |  | live | The user of the local socket that sent the packet, by name or number, or addon:\<name> for an addon's own user. Works only for traffic from the box itself (from=self). Applies when `from` is `self`. |
| `time` | text, up to 64 characters |  | live | Days, a time of day, or both, in the box's time zone: mon,fri 08:00-17:30. A range past midnight runs into the next day. Reloaded with no commit when the zone's offset changes. |
| `dst-limit` | text, up to 100 characters |  | live | rate[:burst],key[,expire[,ipv4-prefix[,ipv6-prefix]]]. Each key has its own limit: src-address, dst-address, src-and-dst-address, dst-address-and-port or addresses-and-dst-port. A key unseen for expire, 1m by default, is forgotten. A source address in the key is grouped by the prefixes: each IPv4 address by default, and each IPv6 /64, as a host's addresses are many in one /64. A changed setting starts a new, empty set. If the set is full, a key with no room is not limited: see limit-when-full. |
| `connection-limit` | text, up to 18 characters |  | live | count[,ipv4-prefix[,ipv6-prefix]]. Matches a source, or a source's prefix, with more connections than count, this one among them. IPv4 sources are each address by default, and IPv6 sources each /64, as a host's addresses are many in one /64. Stateful only. If the set is full, a source with no room is not limited: see limit-when-full. Applies when `track` is `default`. Applies when `stage` is `forward`. |
| `sctp-chunk` | list of one of data, init, init-ack, sack, heartbeat, heartbeat-ack, abort, shutdown, shutdown-ack, error, cookie-echo, cookie-ack, ecne, cwr, shutdown-complete, asconf-ack, forward-tsn, asconf, at most 18 |  | live | SCTP chunk types, such as init or abort. A packet matches if it carries any of them. |

### Logging {#group-logging}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `record-connections` | one of inherit, start, both, no | `inherit` | live | Record connections: whether this rule's connections go in the connection log, which History shows: inherit follows /firewall/settings connection-log-send, start writes a record when one starts, both also one when it ends, and no writes none. start and both don't override the settings: nothing is recorded while connection-log is off, for a drop or reject rule without connection-log-denied, on a stateless pair, or for a drop or reject rule on a pair in connection-log-drop-noise (an accept rule on such a pair is recorded as on any other). |
| `log` | yes or no | `false` | live | Log each packet this rule matches to the system log, within log-rate. Heavy on busy traffic. Stateful traffic is already in History; use per-packet logging mainly on stateless pairs. |
| `log-prefix` | text, up to 64 characters |  | live | The text that starts each log line from this rule. Unset, it is fw:\<from>>\<to>:\<name>. |
| `log-rate` | text, up to 32 characters |  | live | The most log lines a second, minute, hour or day, such as 10/second:20 with a burst. Limits only the log, not the match. Unset uses /firewall/settings log-rate. |
| `log-level` | one of emerg, alert, crit, err, warn, notice, info, debug, audit | `warn` | live | The syslog level of the line, with log-target=kernel. nflog has no level, so it is ignored there, and a warning says so. |
| `log-flags` | list of one of tcp-sequence, tcp-options, ip-options, skuid, ether, all, at most 6 |  | live | Extra details to put in each kernel log line, such as tcp-sequence or ether (the link-layer header), with log-target=kernel. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `packets` | counter | From this row's own nft counter, which survives a commit. |
| `bytes` | counter | From this row's own nft counter. |
| `last-hit` | time | When this row's counter was last seen to move: the read that saw it, an RFC 3339 time. Hits are seen when the counters are read for a status, so it is within last-hit-within seconds before this. Left out until it has moved while watched. |
| `last-hit-within` | timespan | How long before last-hit the hit could have been: the time between the two reads that saw the counter move. |
| `last-hit-since` | time | From when the counter has been watched: the core's first read of it, or the read after it was last reset (reset-counters, or the table loaded anew as at a start). A commit keeps a row's counter. |
| `last-hit-before` | yes or no | True when the counter already had packets when the watch began, so it was hit at some time before last-hit-since. |
| `implicit` | yes or no | Always false here: a row in this list is yours. The implicit rows the firewall adds show in compile. |
| `dynamic` | yes or no | True when an addon or service contributed this rule rather than the configuration. |
| `owner` | text, up to 256 characters | The addon or service that contributed it. Empty for your own rules. |
| `effective-family` | text, up to 256 characters | The family the rule really covers: narrowed to one by an address literal or a match that exists for one family. |
| `expansions` | gauge | How many nft rules this one became, as it expands per family, pair and list item. |
| `pairs` | list of text, up to 256 characters, at most 4096 | The zone pairs it is in. |
| `stateless` | yes or no | True when one of those pairs is stateless: its connections have no record in History, so per-packet logging is how its traffic is seen. |
| `log-lines` | counter | Log lines this rule wrote. |
| `log-suppressed` | counter | Matching packets this rule didn't log: over log-rate, or over the pair's per-source budget. |
| `log-per-source-held` | counter | Of those, what a source network's budget kept out (the pair's log-default-per-source). |
| `log-per-source-set-full` | counter | Packets from a network the pair's full budget set had no room for, left to log-rate alone. |
| `connection-limit-sources` | gauge | With connection-limit: how many sources, or prefixes, hold connections the limit counts now, both families. |
| `dst-limit-sources` | gauge | With dst-limit: how many keys the limit tracks now, both families. |
| `limit-untracked` | counter | Packets of the rule that dst-limit or connection-limit had no room for, a full set, which got limit-when-full. |
| `unresolved-hostnames` | list of text, up to 256 characters, at most 4096 | For each alias of the rule holding a hostname with no answer and none kept: the names, and which way the rule went for them as it is applied now, matching nothing for them or every address in their place. |
| `unreadable` | list of text, up to 256 characters, at most 4096 | Counts above that could not be read from the kernel, and why. They are left out, not shown as 0. |

## Actions

### `compile` {#action-compile}

Show the exact nft this rule compiles to, including any raw rules, without applying it. Checks it with nft -c.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | A candidate's id. Without one, this compiles what's running. |

### `reset-counters` {#action-reset-counters}

Zero this rule's packet and byte counters, or every rule's with no row given.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-FW-08` | Rule "{rule}" uses a numeric ICMP type on family=both. ICMP and ICMPv6 use different numbers. Use a type name, or set family=ipv4 or family=ipv6. |
| `E-FW-09` | So is a `track=` rule whose action isn't `accept`: it decides tracking for what it passes, and a drop has nothing to decide. `track=yes` in a stateful pair and `track=no` in a stateless one are ordinary rows, as a `to=any` rule can land in both. |
| `E-FW-10` | Rule "{rule}" matches {match}, but zone pair {from} -> {to} is stateless and has no connection state. |
| `E-FW-11` | A stateless pair whose egress route is an ECMP route spanning more than one zone is an error, because the classifier cannot predict the real nexthop. |
| `E-FW-14` | `in-interface` not in the `from` zone, or `out-interface` not in the `to` zone, is an error. `self` and `any` skip this check. |
| `E-FW-96` | \<field>=\<value> can never be true in zone pair \<from> -> \<to>: \<why> |
| `E-FW-97` | \<field>=\<value> is always true in zone pair \<from> -> \<to>, as \<why>: leave it out |
| `E-FW-15` | `out-interface` on `to=self`, `in-interface` on `from=self`, or `tcp-reset` without `protocol=tcp`, is an error. |
| `E-FW-16` | `track=` on a pair involving `self` is an error in MVP, for the reason in P4. |
| `W-FW-51` | `log-level` or `log-flags` with `log-target=nflog` is a warning that they do nothing. |
| `W-FW-06` | NAT rule "{nat}" matches destination {dst}, which routes to stateless pair {a} -> {b}. The classifier sees the address before NAT, so these packets get no connection tracking and NAT will not apply. |
| `W-FW-09` | `track=yes` with no matching reverse rule is a warning. |
| `W-FW-11` | A service bound on an interface with no rule allowing it is a warning. `Service {service} listens on {if} in zone {zone}, but {zone} -> self does not allow it.` It covers the resolver on an interface it is told to listen on, by name or by an address of it. An interface in no zone is another rule's. Nothing opens implicitly for the resolver. The DHCP servers are not covered: the firewall opens their ports on their own interface (an implicit row of the zone's pair), so they are never blocked by a pair with no rule of their own. |
| `W-FW-12` | A rule after an unconditional match in the same pair can never hit, and is a warning. |
| `W-FW-71` | Rule "{rule}" sets unresolved-hostname=match-everything, which only changes a drop or reject on an alias that isn't negated. Set it back to match-nothing, or check the rule's action and aliases. |
| `W-FW-74` | `reject-with` written on a rule whose `action` is not `reject`, or on a pair whose `default-action` is not `reject`, is a warning: it is stored and does nothing. Only a written value counts, not the default, and a disabled row is not checked. `Row "{row}" sets reject-with, which only answers a packet the row rejects, and its action is {action}. Unset reject-with, or change the action to reject.` The form shows the field only where it works, so a row gets here by the API or the command line, or by an action changed after the answer was chosen. |
| `W-FW-72` | A rule from or to `any` is written once for each pair of zones, and a rule that logs, matches a port or a service, or adds to an alias gets a chain of its own in each, so 2,000 of them on 8 zones are about 450,000 lines and 100 MB of text. The warning names the rules with the most pairs. **E-FW-62** is the same above 500,000 lines: the commit is refused, as nft would take minutes and gigabytes to check and load it. Name the zones a rule is for, or fold rules together. The estimate is one line a pair and two more where a rule has a chain of its own. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/rule` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/firewall/rule` | Stage a new row. `before` or `after`, a row's selector, in the query puts it in that place; without either it goes last. |
| `GET` | `/rest/firewall/rule/{selector}` | Read one row. |
| `PATCH` | `/rest/firewall/rule/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/firewall/rule/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/firewall/rule/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/firewall/rule/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/firewall/rule/{selector}/move` | Stage a new position: `before` or `after` in the body, a row's selector. |
| `POST` | `/rest/firewall/rule/{selector}/action/compile` | Run `compile`. |
| `POST` | `/rest/firewall/rule/{selector}/action/reset-counters` | Run `reset-counters`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/firewall/rule/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/firewall/rule` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "from": "example",
  "to": "example"
}
```

`from` names a row of `/firewall/zone`, by its key, or its id.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/firewall/rule/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "quota": 1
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


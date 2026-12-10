---
title: "Mangle"
description: "Marks, DSCP, TTL and MSS."
object: "/firewall/mangle"
generated: true
---

Path: `/firewall/mangle`

Marks, DSCP, TTL and MSS. A row carries on to the next by default, as setting a mark isn't a verdict. Never accepts or drops in the zone policy's sense.

Any number of rows, in an order that matters.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the row, but don't compile it. |
| `name` | text, up to 32 characters |  | live | In the nft comment and records. |
| `chain` | one of raw-prerouting, prerouting, input, forward, output, postrouting |  | live | **required** Where in the packet's path the row acts: raw-prerouting (before connection tracking), prerouting, input, forward, output or postrouting. raw-prerouting is the only place a mark can affect the stateless classifier. |
| `family` | one of both, ipv4, ipv6 | `both` | live | Which families the row is for: both, ipv4 or ipv6. An address of one family in a match narrows it further. |
| `action` | one of mark-packet, mark-connection, mark-routing, mark-tin, restore-mark, save-mark, change-dscp, change-ttl, change-hop-limit, change-mss, set-priority, clear-df |  | live | **required** What this row changes: a packet, connection or routing mark, the tin mark field, DSCP, TTL, hop limit or MSS, the packet's priority, or the IPv4 don't-fragment bit. restore-mark and save-mark copy a mark between the packet and the connection. |
| `new-packet-mark` | text, up to 64 characters |  | live | With mark-packet: the mark's name, or no-mark to clear it. The name always gets the same number, shown in mark-registry. Applies when `action` is `mark-packet`. |
| `new-connection-mark` | text, up to 64 characters |  | live | With mark-connection: the mark's name, or no-mark to clear it. Applies when `action` is `mark-connection`. |
| `new-routing-mark` | text, up to 64 characters |  | live | With mark-routing: the mark's name, or no-mark to clear it. /routing/rule matches the same name to choose a routing table. Applies when `action` is `mark-routing`. |
| `new-tin` | int, 0 to 15 |  | live | With mark-tin: the mark's tin field, bits 20 to 23, which a shaper with fwmark=tin-mark reads. 1 is the first tin, 0 clears it. Applies when `action` is `mark-tin`. |
| `new-dscp` | text, up to 5 characters |  | live | With change-dscp: the new DSCP, 0 to 63 or a name such as ef or cs1. nft updates the checksum. Applies when `action` is `change-dscp`. |
| `new-ttl` | text, up to 9 characters |  | live | With change-ttl: set:N to set the IPv4 TTL, or decrement or increment it. A TTL that reaches 0 is dropped by forwarding. Applies when `action` is `change-ttl`. |
| `new-hop-limit` | text, up to 9 characters |  | live | With change-hop-limit: set:N, decrement or increment, as new-ttl does for IPv6. Applies when `action` is `change-hop-limit`. |
| `new-mss` | int, 536 to 65495 bytes, or one of clamp-to-pmtu | `clamp-to-pmtu` | live | With change-mss: the MSS to set on TCP SYNs, 536 to 65495, or clamp-to-pmtu to use the path's MTU. It only ever lowers an MSS, never raises it. Applies when `action` is `change-mss`. |
| `clamp-interface` | text, up to 15 characters |  | live | With change-mss: clamp the MSS of packets in both directions on this interface. Packets arriving on it use its own MTU, as no route can be relied on there. Applies when `action` is `change-mss`. |
| `passthrough` | yes or no | `true` | live | yes carries on to the next mangle row after this one matches. no ends this mangle chain only, so later rows in it don't run. It is never a verdict: the packet still goes through the firewall. |
| `set-priority` | int, 0 to 4294967295 |  | live | With action=set-priority, or beside another action: the packet's priority, which a priority match and a shaper's classes read. |
| `clear-df` | yes or no | `false` | live | IPv4: clears do-not-fragment, with action=clear-df or beside another action, so a router on the way can fragment it. |
| `counters` | yes or no | `true` | live | Keep packet and byte counters for this row, shown in packets and bytes. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Match {#group-match}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `src-address` | list of address match, at most 1024 |  | live | Source addresses, prefixes or ranges, of either family, such as 192.0.2.0/24 or 2001:db8::/32. A literal of one family narrows the row to that family. |
| `dst-address` | list of address match, at most 1024 |  | live | Destination addresses, prefixes or ranges, as src-address. Where the packet is forwarded, this is the address after destination NAT. |
| `src-alias` | text, up to 33 characters |  | live | The name of an alias the source must be in, or !name for not in it. The row compiles once per family the alias holds. |
| `dst-alias` | text, up to 33 characters |  | live | The name of an alias the destination must be in, or !name for not in it. |
| `orig-dst-address` | list of address match, at most 1024 |  | live | The destination the connection's first packet had, before any destination NAT. Stateful only. Applies when `chain` is not `raw-prerouting`. |
| `dst-address-type` | one of unicast, local, broadcast, multicast |  | live | What the routing table says the destination is: unicast, local (an address of this box), broadcast or multicast. local is how a port forward follows an address that changes. |
| `dst-interface` | text, up to 15 characters |  | live | The destination is an address this interface holds, whatever that address is right now, so the row follows a changing address. |
| `protocol` | list of text, up to 16 characters, at most 32 |  | live | Protocols, by name or number, such as tcp, udp or 47. A leading ! negates one. icmp means ICMP on an IPv4 rule, ICMPv6 on an IPv6 rule and both on a rule for both families; ipv6-icmp is ICMPv6 alone. ipv6 is IPv6 carried inside another IP packet, not the IP family: choose the family with family. |
| `src-port` | list of text, up to 13 characters, at most 256 |  | live | Source ports and ranges, such as 1024-65535. A leading ! negates one. Needs a protocol with ports. |
| `dst-port` | list of text, up to 13 characters, at most 256 |  | live | Destination ports and ranges, such as 443 or 8000-8100. A leading ! negates one. Needs a protocol with ports. |
| `dst-service` | list of text, up to 32 characters, at most 64 |  | live | Names from /firewall/service-list: traffic to their ports and protocols. Not with dst-port. |
| `src-service` | list of text, up to 32 characters, at most 64 |  | live | Names from /firewall/service-list: traffic from their ports, such as DNS replies. Not with src-port. |
| `src-mac-address` | text, up to 18 characters |  | live | The sender's MAC address, such as 00:00:5e:00:53:01. A leading ! negates it. It works only where the packet has a link-layer header, so not on PPP or WireGuard, and not for the box's own traffic. Applies when `chain` is not `output`. |
| `dscp` | int, 0 to 63 |  | live | The packet's DSCP value, 0 to 63. |
| `tcp-flags` | list of text, up to 5 characters, at most 8 |  | live | TCP flags that must be set, such as syn, and with ! in front, flags that must not be set. |
| `tcp-mss` | text, up to 12 characters |  | live | The MSS option value on a SYN or SYN-ACK: a number or a range, such as 536-1400. |
| `icmp-type` | list of text, up to 40 characters, at most 32 |  | live | ICMP types, by name such as echo-request, or as type:code. A type:code needs the row's family set to ipv4 or ipv6. |
| `limit` | text, up to 40 characters |  | live | Match only up to this rate, such as 10/second or 1 mbytes/second, with an optional burst as 10/second:20. Packets over it don't match. Without a burst nft allows 5 packets. |
| `packet-mark` | text, up to 64 characters |  | live | A named packet mark the packet carries, or no-mark for none. A leading ! negates it. |
| `routing-mark` | text, up to 64 characters |  | live | A named routing mark the packet carries, or no-mark for none. A leading ! negates it. |
| `connection-mark` | text, up to 64 characters |  | live | A named connection mark the connection carries, or no-mark for none. A leading ! negates it. Stateful only. Applies when `chain` is not `raw-prerouting`. |
| `connection-state` | list of one of new, established, related, invalid, untracked, at most 5 |  | live | Connection states to match: new, established, related, invalid or untracked. Stateful only, except untracked. On a rule the pair's implicit rows come first: established and related reach it only for a flow that moved here from another pair, or with implicit-established off; invalid only with implicit-invalid-drop off; untracked only above a track=no rule, and in a stateless pair every packet is untracked. Applies when `chain` is not `raw-prerouting`. |
| `connection-nat-state` | list of one of srcnat, dstnat, at most 2 |  | live | Match connections that source NAT (srcnat) or destination NAT (dstnat) translated. Stateful only. Source NAT happens after the rules, so on a rule srcnat holds only for a later packet, which the pair's established accept takes unless the flow moved here from another pair, and never on a rule to self. Applies when `chain` is not `raw-prerouting`. |
| `orig-src-address` | list of address match, at most 1024 |  | live | The source as the connection's first packet had it, before any source NAT. Stateful only. Applies when `chain` is not `raw-prerouting`. |
| `src-address-type` | one of unicast, local, broadcast, multicast, blackhole, prohibit, unreachable |  | live | What the routing table says the source address is: unicast, local, broadcast, multicast, blackhole, prohibit or unreachable. |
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
| `connection-bytes` | text, up to 41 characters |  | live | Match by the bytes the connection has carried, both ways: a number or a range, such as 1000000-4294967295, with ! to negate. Stateful only, and needs acct on in /firewall/conntrack. Applies when `chain` is not `raw-prerouting`. |
| `connection-direction` | one of original, reply |  | live | Match the direction of the packet in its connection: original (from the side that opened it) or reply. Stateful only. On a rule, a reply reaches it only for a flow that moved here from another pair, or with the reverse pair's implicit-established off. Applies when `chain` is not `raw-prerouting`. |
| `connection-type` | list of one of ftp, tftp, sip, h323, irc, pptp, sane, snmp, snmp-trap, amanda, netbios-ns, at most 11 |  | live | Connections that a connection-tracking helper of one of these types let in, such as FTP's data connection. Matches the helper of the connection this one was expected by. Stateful only. Applies when `chain` is not `raw-prerouting`. |
| `realm` | int, 1 to 65535 |  | live | The routing realm number the packet's route belongs to. Narrows the row to IPv4. Applies when `family` is not `ipv6`. |
| `flow-label` | int, 0 to 1048575 |  | live | The IPv6 flow label, 0 to 1048575. Narrows the row to IPv6. Applies when `family` is not `ipv4`. |
| `packet-type` | one of host, broadcast, multicast, other |  | live | How the link layer addressed the frame: host (to this box), broadcast, multicast or other. Not for the box's own traffic, which is all host. Applies when `chain` is not `output`. |
| `owner-user` | text, up to 40 characters |  | live | The user of the local socket that sent the packet, by name or number, or addon:\<name> for an addon's own user. Works only for traffic from the box itself (from=self). Applies when `chain` is not `raw-prerouting` or `prerouting` or `forward`. |
| `time` | text, up to 64 characters |  | live | Days, a time of day, or both, in the box's time zone: mon,fri 08:00-17:30. A range past midnight runs into the next day. Reloaded with no commit when the zone's offset changes. |
| `dst-limit` | text, up to 100 characters |  | live | rate[:burst],key[,expire[,ipv4-prefix[,ipv6-prefix]]]. Each key has its own limit: src-address, dst-address, src-and-dst-address, dst-address-and-port or addresses-and-dst-port. A key unseen for expire, 1m by default, is forgotten. A source address in the key is grouped by the prefixes: each IPv4 address by default, and each IPv6 /64, as a host's addresses are many in one /64. A changed setting starts a new, empty set. If the set is full, a key with no room is not limited, and the row does not match it: it carries on to the rows below, unlimited, and is counted in limit-untracked. |
| `connection-limit` | text, up to 18 characters |  | live | count[,ipv4-prefix[,ipv6-prefix]]. Matches a source, or a source's prefix, with more connections than count, this one among them. IPv4 sources are each address by default, and IPv6 sources each /64, as a host's addresses are many in one /64. Stateful only. If the set is full, a source with no room is not limited, and the row does not match it: it carries on to the rows below, unlimited, and is counted in limit-untracked. Applies when `chain` is not `raw-prerouting`. |
| `sctp-chunk` | list of one of data, init, init-ack, sack, heartbeat, heartbeat-ack, abort, shutdown, shutdown-ack, error, cookie-echo, cookie-ack, ecne, cwr, shutdown-complete, asconf-ack, forward-tsn, asconf, at most 18 |  | live | SCTP chunk types, such as init or abort. A packet matches if it carries any of them. |
| `in-interface` | text, up to 16 characters |  | live | The interface the packet arrives on, by name, so the row survives a PPP reconnect. A leading ! negates it. Applies when `chain` is not `output`. |
| `out-interface` | text, up to 16 characters |  | live | The interface the packet leaves by, the real egress, by name. A leading ! negates it. Applies when `chain` is not `raw-prerouting` or `prerouting` or `input`. |
| `in-zone` | list of text, up to 17 characters, at most 64 |  | live | Match packets that arrive from one of these zones, by name, with ! to negate one. Firewall rules use from instead. Applies when `chain` is not `output`. |
| `out-zone` | list of text, up to 17 characters, at most 64 |  | live | Match packets that leave to one of these zones, by name, with ! to negate one. Firewall rules use to instead. Applies when `chain` is not `raw-prerouting` or `prerouting` or `input`. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `packets` | counter | From this row's own nft counter. |
| `bytes` | counter | From this row's own nft counter. |
| `last-hit` | time | When this row's counter was last seen to move: the read that saw it, an RFC 3339 time. Hits are seen when the counters are read for a status, so it is within last-hit-within seconds before this. Left out until it has moved while watched. |
| `last-hit-within` | timespan | How long before last-hit the hit could have been: the time between the two reads that saw the counter move. |
| `last-hit-since` | time | From when the counter has been watched: the core's first read of it, or the read after it was last reset (reset-counters, or the table loaded anew as at a start). A commit keeps a row's counter. |
| `last-hit-before` | yes or no | True when the counter already had packets when the watch began, so it was hit at some time before last-hit-since. |
| `limit-untracked` | counter | Packets of the row that dst-limit or connection-limit had no room for, a full set. The row does not match them and they carry on to the rows below, unlimited. |
| `unreadable` | list of text, up to 256 characters, at most 4096 | Counts above that could not be read from the kernel, and why. They are left out, not shown as 0. |
| `mark-registry` | list of text, up to 256 characters, at most 4096 | Every named mark, with its kind (packet, routing or connection) and the number it was given. |
| `marks-free` | list of text, up to 256 characters, at most 4096 | For each kind of mark, how many numbers are still free to give new names. |

## Actions

### `compile` {#action-compile}

Show the exact nft this row compiles to, without applying it.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | A candidate's id. Without one, this compiles what's running. |

### `reset-counters` {#action-reset-counters}

Zero this row's packet and byte counters, or every mangle row's with no row given.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-FW-22` | The setting for an action is required: `new-packet-mark` with `mark-packet`, and so on. |
| `E-FW-23` | Connection matches, `new-connection-mark`, `restore-mark` or `save-mark` in `chain=raw-prerouting` is an error, because conntrack has not run yet. |
| `E-FW-96` | `owner-user` in raw-prerouting, prerouting or forward, and `src-mac-address` or `packet-type` in output, are errors: they can never be true there (Where a match can be true). |
| `E-FW-24` | `new-routing-mark` in `forward`, `input` or `postrouting` is an error, because the route is already decided. |
| `E-FW-25` | `change-mss` in a chain before routing with `clamp-to-pmtu` is an error, because `rt mtu` needs a route. `change-mss` needs `protocol=tcp`, which is added automatically for `clamp-interface`. |
| `E-FW-26` | `new-mss` above the existing range match can never fire, and is an error. |
| `E-FW-27` | A mark name used with two kinds is an error. Each name has one kind. |
| `W-FW-16` | `mark-routing` outside `raw-prerouting` whose traffic overlaps a stateless pair is a warning, using the W-FW-05 text. |
| `W-FW-36` | A stateless pair whose traffic arrives on an interface with `return-path` in effect is a warning: with no connection, replies can't be pinned, and will follow routes. Use a `/routing/rule` with `src-address`. |
| `W-FW-37` | A destination NAT rule on a WAN into a zone behind a VPN kill switch is a warning: its replies leave by that WAN, as the port forward asks. |
| `W-FW-35` | `new-mss=clamp-to-pmtu` without `clamp-interface`, while `/routing/rule` is in use, is a warning: replies arriving on a link that's only in another routing table won't be clamped. Use `clamp-interface`, or a fixed value. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/mangle` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/firewall/mangle` | Stage a new row. `before` or `after`, a row's selector, in the query puts it in that place; without either it goes last. |
| `GET` | `/rest/firewall/mangle/{selector}` | Read one row. |
| `PATCH` | `/rest/firewall/mangle/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/firewall/mangle/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/firewall/mangle/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/firewall/mangle/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/firewall/mangle/{selector}/move` | Stage a new position: `before` or `after` in the body, a row's selector. |
| `POST` | `/rest/firewall/mangle/{selector}/action/compile` | Run `compile`. |
| `POST` | `/rest/firewall/mangle/{selector}/action/reset-counters` | Run `reset-counters`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/firewall/mangle/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/firewall/mangle` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "chain": "raw-prerouting",
  "action": "mark-packet",
  "new-packet-mark": "voip"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/firewall/mangle/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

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


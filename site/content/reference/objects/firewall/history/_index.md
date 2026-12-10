---
title: "Firewall history"
description: "What the firewall allowed and denied, newest first: each new connection, from its connection log record, and each denied attempt and each packet with no connection, from the connection log and the packet log."
object: "/firewall/history"
generated: true
---

Path: `/firewall/history`

What the firewall allowed and denied, newest first: each new connection, from its connection log record, and each denied attempt and each packet with no connection, from the connection log and the packet log. A connection whose rule also logged it is one row. Filter with ?from=, ?until=, ?kind=, ?rule=, ?src= and more.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `id` | text, up to 256 characters | The row's name: c and a connection log record's sequence number, or p and a packet log line's id. |
| `time` | text, up to 256 characters | When it happened: a connection's start, a denied attempt's first packet, a line's time. |
| `kind` | one of connection, denied, packet | connection: a connection the firewall allowed. denied: an attempt it dropped or rejected. packet: a logged packet with no connection, such as an invalid one, a stateless pair's, or an allowed packet whose connection has no record. |
| `decision` | one of allowed, denied | Whether the firewall let it through. |
| `action` | one of accept, drop, reject | What the deciding rule did. |
| `state` | one of open, ended | For a connection: open while the kernel still tracks it, ended once it has gone. Left out when that is not known, as for a connection older than the connection log's helper. |
| `age` | timespan | For an open connection: how long since it started. |
| `event` | text, up to 256 characters | The record's event, connection-start or connection-denied, or packet for a row from the packet log. |
| `from-zone` | text, up to 256 characters | The zone it came from. |
| `to-zone` | text, up to 256 characters | The zone it was going to. |
| `rule` | text, up to 256 characters | The rule that decided it, by the name it had then, or the pair's default action. |
| `rule-id` | text, up to 256 characters | The rule's id, which a rename doesn't change. |
| `protocol` | text, up to 256 characters | The protocol, such as tcp, udp, icmp or ipv6-icmp. |
| `in-interface` | text, up to 256 characters | The interface it arrived on. |
| `out-interface` | text, up to 256 characters | The interface it was leaving by. |
| `src` | text, up to 256 characters | The source address and port as sent, written [addr]:port for IPv6. |
| `dst` | text, up to 256 characters | The destination address and port as sent, before destination NAT. |
| `translated-src` | text, up to 256 characters | The source after source NAT. Empty if NAT didn't change it. |
| `translated-dst` | text, up to 256 characters | The destination after destination NAT. Empty if NAT didn't change it. |
| `src-nat-rule` | text, up to 256 characters | The NAT row that translated the source. |
| `dst-nat-rule` | text, up to 256 characters | The NAT row that translated the destination. |
| `nat` | text, up to 256 characters | What NAT did: none, source, destination or both. Left out for a row from the packet log, which can't say. |
| `src-country` | text, up to 256 characters | The source's country code, when the record was made. |
| `src-as` | text, up to 256 characters | The source's AS number. |
| `src-org` | text, up to 256 characters | The organisation that runs the source's AS. |
| `dst-country` | text, up to 256 characters | The destination's country code. |
| `dst-as` | text, up to 256 characters | The destination's AS number. |
| `dst-org` | text, up to 256 characters | The organisation that runs the destination's AS. |
| `count` | gauge | For a denied attempt: how many packets it sent, as retransmits of one attempt are one row. |
| `connection-id` | text, up to 256 characters | The kernel's number for the connection. |
| `sequence` | gauge | The connection log record's number. |
| `commit` | gauge | The commit whose configuration was in force. |
| `ended` | text, up to 256 characters | When the connection ended, with connection-log-send=both. |
| `duration` | timespan | How long it lasted, with connection-log-send=both. |
| `orig-bytes` | counter | Bytes sent in the original direction, with connection-log-send=both. |
| `orig-packets` | counter | Packets sent in the original direction. |
| `reply-bytes` | counter | Bytes sent in the reply direction. |
| `reply-packets` | counter | Packets sent in the reply direction. |
| `verdict` | text, up to 256 characters | The connection log's word for it: accepted, dropped or rejected. |
| `mangle` | list of text, up to 256 characters, at most 4096 | What each mangle row that matched changed. |
| `mss` | gauge | The MSS the SYN left with. |
| `mss-before` | gauge | The MSS before any clamp. |
| `reply-mss` | gauge | The MSS the SYN-ACK left with. |
| `reply-mss-before` | gauge | The SYN-ACK's MSS before any clamp. |
| `mss-clamped` | yes or no | True when a mangle row lowered the MSS. |
| `dscp-set` | gauge | The DSCP a mangle row set. |
| `ttl-set` | gauge | The TTL a mangle row set. |
| `marks-set` | list of text, up to 256 characters, at most 4096 | The marks a mangle row set. |
| `logged` | yes or no | True when the packet log also has this connection's or attempt's packets, from the rule's or the pair's log setting. Its text is in log-text. |
| `log-lines` | gauge | How many packet log lines are of this row. |
| `log-id` | text, up to 256 characters | The first such line's id in the system log. |
| `log-prefix` | text, up to 256 characters | The first line's log prefix, as the kernel wrote it. |
| `log-text` | text, up to 256 characters | The first line's fields, as the system log has them. |
| `log-severity` | text, up to 256 characters | The first line's severity. |
| `len` | text, up to 256 characters | From the packet log: the packet's length. |
| `ttl` | text, up to 256 characters | From the packet log: its TTL or hop limit. |
| `tcp-flags` | text, up to 256 characters | From the packet log: its TCP flags. |
| `icmp-type` | text, up to 256 characters | From the packet log: its ICMP type. |
| `icmp-code` | text, up to 256 characters | From the packet log: its ICMP code. |
| `ct-state` | text, up to 256 characters | From the packet log: the connection state the kernel gave the packet. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/history` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/firewall/history/{selector}` | Read one row, selected by its `name`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/firewall/history/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.


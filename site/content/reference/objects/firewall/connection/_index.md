---
title: "Connections"
description: "The live conntrack table."
object: "/firewall/connection"
generated: true
---

Path: `/firewall/connection`

The live conntrack table. Filter with ?src-address=, ?dst-address=, ?protocol=, ?dst-port=, ?from-zone=, ?to-zone= and more.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `protocol` | text, up to 256 characters | The connection's protocol, such as tcp, udp or icmp. |
| `src-address` | address | The source address as the first packet had it, before any NAT. |
| `src-port` | gauge | The source port as the first packet had it, before any NAT. |
| `dst-address` | address | The destination address as the first packet had it, before any NAT. |
| `dst-port` | gauge | The destination port as the first packet had it, before any NAT. |
| `reply-src-address` | address | The source address replies carry. It differs from dst-address when destination NAT applied. |
| `reply-src-port` | gauge | The source port replies carry. |
| `reply-dst-address` | address | The destination address replies carry. It differs from src-address when source NAT applied. |
| `reply-dst-port` | gauge | The destination port replies carry. |
| `srcnat` | yes or no | True when source NAT changed this connection's source. |
| `dstnat` | yes or no | True when destination NAT changed this connection's destination. |
| `tcp-state` | state | The TCP state connection tracking holds. Left out for other protocols. |
| `timeout` | timespan | Seconds until the connection expires if it stays idle. |
| `age` | timespan | Seconds since the connection started. Left out without timestamp on in /firewall/conntrack. |
| `orig-bytes` | counter | Bytes sent in the original direction. Left out while acct is off in /firewall/conntrack. |
| `orig-packets` | counter | Packets sent in the original direction. Left out while acct is off in /firewall/conntrack. |
| `repl-bytes` | counter | Bytes sent in the reply direction. Left out while acct is off in /firewall/conntrack. |
| `repl-packets` | counter | Packets sent in the reply direction. Left out while acct is off in /firewall/conntrack. |
| `orig-rate` | gauge | Bits a second in the original direction, measured between two reads of the table. Left out on the first read. |
| `repl-rate` | gauge | Bits a second in the reply direction, measured between two reads of the table. Left out on the first read. |
| `orig-packet-rate` | gauge | Packets a second in the original direction, measured between two reads of the table. |
| `repl-packet-rate` | gauge | Packets a second in the reply direction, measured between two reads of the table. |
| `total-bytes` | counter | Bytes in both directions together. Left out while acct is off in /firewall/conntrack. |
| `service` | text, up to 256 characters | The name of the /firewall/service-list row this connection's ports and protocol match, if any. |
| `in-interface` | text, up to 256 characters | The interface the first packet arrived on, from its connection log record. Empty without one. |
| `out-interface` | text, up to 256 characters | The interface the first packet left by, from its connection log record. Empty without one. |
| `src-country` | text, up to 256 characters | The source's country code, looked up in /firewall/ip-database. Empty for private addresses or with no database. |
| `src-as` | text, up to 256 characters | The source's AS number, looked up in /firewall/ip-database. |
| `dst-country` | text, up to 256 characters | The destination's country code, looked up in /firewall/ip-database. Empty for private addresses or with no database. |
| `dst-as` | text, up to 256 characters | The destination's AS number, looked up in /firewall/ip-database. |
| `src-host` | text, up to 256 characters | The source's host name, from DHCP leases and static DNS entries. Empty when none is known. |
| `dst-host` | text, up to 256 characters | The destination's host name, from DHCP leases and static DNS entries. Empty when none is known. |
| `connection-mark` | text, up to 256 characters | The connection mark's name, or empty when it has none. The zone numbers in the mark are not part of it. |
| `mark-raw` | gauge | The connection mark's whole number, with the zone numbers included. |
| `return-interface` | text, up to 256 characters | The interface replies to this connection are pinned to, so they leave by the interface it came in on, as with several WANs. Empty when not pinned. |
| `ct-zone` | gauge | The connection tracking zone the connection is in. 0 is the default. |
| `from-zone` | text, up to 256 characters | The zone the first packet came from, as recorded in the connection's mark. Empty for connections that began before the rules were loaded. |
| `to-zone` | text, up to 256 characters | The zone the connection goes to, as recorded in its mark. |
| `rule` | text, up to 256 characters | The name of the firewall rule that let it in, from the connection log, or unknown. |
| `src-nat-rule` | text, up to 256 characters | The NAT row that translated its source, from the connection log. |
| `dst-nat-rule` | text, up to 256 characters | The NAT row that translated its destination, from the connection log. |
| `assured` | yes or no | True once traffic has gone both ways and the connection counts as established, so it is the last to go when the table fills. |
| `seen-reply` | yes or no | True once a reply has been seen, so traffic has gone both ways. |
| `confirmed` | yes or no | True once the first packet has left the box, so the connection is in the table for good. |
| `dying` | yes or no | True while the connection is being removed from the table. |
| `expected` | yes or no | True for a connection a helper expected, such as an FTP data connection. |
| `uses-helper` | text, up to 256 characters | The kernel's helper tracking this connection, such as ftp, set by a rule's helper=. |
| `connection-type` | text, up to 256 characters | For an expected connection, the helper of the connection it was expected by, which let it in. |
| `flags` | text, up to 256 characters | One letter for each of these that is true: A assured, R seen-reply, E expected, D dying, O offloaded in software, H offloaded in hardware, s source NAT, d destination NAT, T tracked by a helper. |
| `offload` | yes or no | True when the connection is offloaded to the flowtable and skips the rules. |
| `hw-offload` | yes or no | True when the flowtable offloaded it to hardware. |
| `icmp-type` | id | For ICMP: the message type number. |
| `icmp-code` | id | For ICMP: the message code. |
| `icmp-id` | id | For ICMP: the identifier that pairs requests with replies. |
| `connection-id` | id | The kernel's number for the connection, for joining with its connection log records. |

## Actions

### `print` {#action-print}

List connections, filtered, sorted and limited by the arguments given.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `src-address` | text, up to 64 characters |  | live | Only connections whose original source is this address or prefix. |
| `dst-address` | text, up to 64 characters |  | live | Only connections whose original destination is this address or prefix. |
| `reply-src-address` | text, up to 64 characters |  | live | Only connections whose replies come from this address or prefix. |
| `reply-dst-address` | text, up to 64 characters |  | live | Only connections whose replies go to this address or prefix. |
| `protocol` | text, up to 16 characters |  | live | Only this protocol, by name or number. |
| `src-port` | int, 0 to 65535 |  | live | Only this original source port. |
| `dst-port` | int, 0 to 65535 |  | live | Only this original destination port. |
| `reply-src-port` | int, 0 to 65535 |  | live | Only connections whose replies come from this port. |
| `reply-dst-port` | int, 0 to 65535 |  | live | Only connections whose replies go to this port. |
| `src-service` | text, up to 32 characters |  | live | Only connections whose source ports and protocols match this /firewall/service-list row, such as dns for DNS replies. |
| `dst-service` | text, up to 32 characters |  | live | Only connections whose destination ports and protocols match this /firewall/service-list row. |
| `tcp-state` | text, up to 16 characters |  | live | Only connections in this TCP state, such as established. |
| `connection-mark` | text, up to 64 characters |  | live | Only connections with this named connection mark. |
| `mark` | int, 0 to 4294967295 |  | live | Only connections whose whole mark number is this, zone numbers included. |
| `ct-zone` | int, 0 to 65535 |  | live | Only connections in this connection tracking zone. |
| `from-zone` | text, up to 16 characters |  | live | Only connections that came from this zone, by name. |
| `to-zone` | text, up to 16 characters |  | live | Only connections that go to this zone, by name. |
| `srcnat` | yes or no |  | live | Only connections whose source NAT changed them (true) or didn't (false). |
| `dstnat` | yes or no |  | live | Only connections whose destination NAT changed them (true) or didn't (false). |
| `offload` | yes or no |  | live | Only connections that are offloaded to the flowtable (true) or aren't (false). |
| `assured` | yes or no |  | live | Only assured connections (true) or those not yet assured (false). |
| `seen-reply` | yes or no |  | live | Only connections that have seen traffic in both directions (true) or only one (false). |
| `min-age` | int, 0 to 1099511627776 s |  | live | Only connections at least this many seconds old. Needs timestamp on in /firewall/conntrack. |
| `max-timeout` | int, 0 to 1099511627776 s |  | live | Only connections that expire in at most this many seconds. |
| `sort` | text, up to 32 characters |  | live | A field to sort the result by, highest first, such as total-bytes. |
| `limit` | int, 1 to 1000000 |  | live | The most connections to return. |

### `watch` {#action-watch}

Return connection log records newer than a sequence number, for a client that follows the log. It needs the connection log on in /firewall/settings.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `since` | int, 0 to 4611686018427387904 |  | live | The sequence number of the last record the client has. Records after it are returned. |
| `wait` | duration, 0s to 1m |  | live | How long to wait for a new record before returning with none, up to a minute. |

### `group-by` {#action-group-by}

Count the connections and their bytes for each value of a field, such as each source address.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `field` | text, up to 32 characters |  | live | **required** The field to group by, such as src-address. |
| `src-address` | text, up to 64 characters |  | live | Only connections whose original source is this address or prefix. |
| `dst-address` | text, up to 64 characters |  | live | Only connections whose original destination is this address or prefix. |
| `reply-src-address` | text, up to 64 characters |  | live | Only connections whose replies come from this address or prefix. |
| `reply-dst-address` | text, up to 64 characters |  | live | Only connections whose replies go to this address or prefix. |
| `protocol` | text, up to 16 characters |  | live | Only this protocol, by name or number. |
| `src-port` | int, 0 to 65535 |  | live | Only this original source port. |
| `dst-port` | int, 0 to 65535 |  | live | Only this original destination port. |
| `reply-src-port` | int, 0 to 65535 |  | live | Only connections whose replies come from this port. |
| `reply-dst-port` | int, 0 to 65535 |  | live | Only connections whose replies go to this port. |
| `src-service` | text, up to 32 characters |  | live | Only connections whose source ports and protocols match this /firewall/service-list row, such as dns for DNS replies. |
| `dst-service` | text, up to 32 characters |  | live | Only connections whose destination ports and protocols match this /firewall/service-list row. |
| `tcp-state` | text, up to 16 characters |  | live | Only connections in this TCP state, such as established. |
| `connection-mark` | text, up to 64 characters |  | live | Only connections with this named connection mark. |
| `mark` | int, 0 to 4294967295 |  | live | Only connections whose whole mark number is this, zone numbers included. |
| `ct-zone` | int, 0 to 65535 |  | live | Only connections in this connection tracking zone. |
| `from-zone` | text, up to 16 characters |  | live | Only connections that came from this zone, by name. |
| `to-zone` | text, up to 16 characters |  | live | Only connections that go to this zone, by name. |
| `srcnat` | yes or no |  | live | Only connections whose source NAT changed them (true) or didn't (false). |
| `dstnat` | yes or no |  | live | Only connections whose destination NAT changed them (true) or didn't (false). |
| `offload` | yes or no |  | live | Only connections that are offloaded to the flowtable (true) or aren't (false). |
| `assured` | yes or no |  | live | Only assured connections (true) or those not yet assured (false). |
| `seen-reply` | yes or no |  | live | Only connections that have seen traffic in both directions (true) or only one (false). |
| `min-age` | int, 0 to 1099511627776 s |  | live | Only connections at least this many seconds old. Needs timestamp on in /firewall/conntrack. |
| `max-timeout` | int, 0 to 1099511627776 s |  | live | Only connections that expire in at most this many seconds. |
| `sort` | text, up to 32 characters |  | live | A field to sort the result by, highest first, such as total-bytes. |
| `limit` | int, 1 to 1000000 |  | live | The most connections to return. |

### `summary` {#action-summary}

Show how full the table is, and counts by protocol, state and zone pair.

### `kill` {#action-kill}

Delete the connections the arguments match from the table. That alone ends no flow: a TCP connection the rules still accept is tracked again by its next packet. With reset, TCP connections are ended too. Without confirm it only says how many it would delete. Giving no match arguments is an error, use kill-all for everything.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `confirm` | yes or no |  | live | Delete them. Without it, only the count is shown. |
| `reset` | yes or no |  | live | Also end each open TCP connection: both ends are sent a TCP reset, built from their own packets, and the box's own sockets are closed. The result says how many were reset at both ends, at one end, and removed only, and why. UDP and other protocols, and offloaded connections, can only be removed. Up to 4096 connections are reset in one kill; the rest are removed only. |
| `src-address` | text, up to 64 characters |  | live | Only connections whose original source is this address or prefix. |
| `dst-address` | text, up to 64 characters |  | live | Only connections whose original destination is this address or prefix. |
| `reply-src-address` | text, up to 64 characters |  | live | Only connections whose replies come from this address or prefix. |
| `reply-dst-address` | text, up to 64 characters |  | live | Only connections whose replies go to this address or prefix. |
| `protocol` | text, up to 16 characters |  | live | Only this protocol, by name or number. |
| `src-port` | int, 0 to 65535 |  | live | Only this original source port. |
| `dst-port` | int, 0 to 65535 |  | live | Only this original destination port. |
| `reply-src-port` | int, 0 to 65535 |  | live | Only connections whose replies come from this port. |
| `reply-dst-port` | int, 0 to 65535 |  | live | Only connections whose replies go to this port. |
| `src-service` | text, up to 32 characters |  | live | Only connections whose source ports and protocols match this /firewall/service-list row, such as dns for DNS replies. |
| `dst-service` | text, up to 32 characters |  | live | Only connections whose destination ports and protocols match this /firewall/service-list row. |
| `tcp-state` | text, up to 16 characters |  | live | Only connections in this TCP state, such as established. |
| `connection-mark` | text, up to 64 characters |  | live | Only connections with this named connection mark. |
| `mark` | int, 0 to 4294967295 |  | live | Only connections whose whole mark number is this, zone numbers included. |
| `ct-zone` | int, 0 to 65535 |  | live | Only connections in this connection tracking zone. |
| `from-zone` | text, up to 16 characters |  | live | Only connections that came from this zone, by name. |
| `to-zone` | text, up to 16 characters |  | live | Only connections that go to this zone, by name. |
| `srcnat` | yes or no |  | live | Only connections whose source NAT changed them (true) or didn't (false). |
| `dstnat` | yes or no |  | live | Only connections whose destination NAT changed them (true) or didn't (false). |
| `offload` | yes or no |  | live | Only connections that are offloaded to the flowtable (true) or aren't (false). |
| `assured` | yes or no |  | live | Only assured connections (true) or those not yet assured (false). |
| `seen-reply` | yes or no |  | live | Only connections that have seen traffic in both directions (true) or only one (false). |
| `min-age` | int, 0 to 1099511627776 s |  | live | Only connections at least this many seconds old. Needs timestamp on in /firewall/conntrack. |
| `max-timeout` | int, 0 to 1099511627776 s |  | live | Only connections that expire in at most this many seconds. |
| `sort` | text, up to 32 characters |  | live | A field to sort the result by, highest first, such as total-bytes. |
| `limit` | int, 1 to 1000000 |  | live | The most connections to return. |

### `kill-all` {#action-kill-all}

Delete every connection in the table. It cuts off all traffic in progress, including every NAT flow, until clients reconnect. Needs confirm.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `confirm` | yes or no |  | live | Flush the table. Without it, nothing is deleted. |

### `purge-zone` {#action-purge-zone}

Delete the connections whose recorded zones match, for a failover: the zones are in the connection's mark. Also ends their offload. It cuts those connections off.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `from-zone` | text, up to 16 characters |  | live | Delete connections that came from this zone, by name. |
| `to-zone` | text, up to 16 characters |  | live | Delete connections that go to this zone, by name. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-FW-35` | `kill` with no match is an error. `kill-all` is the only unfiltered form. |
| `E-FW-95` | a kill with reset is already running, and a second would remove its rule; try again in a few seconds |
| `W-FW-25` | `purge-zone` with `from-zone` or `to-zone` while no flow has recorded zones reports a count of 0 and a warning. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/connection` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/firewall/connection/{selector}` | Read one row, selected by its `name`. |
| `POST` | `/rest/firewall/connection/{selector}/action/print` | Run `print`. |
| `POST` | `/rest/firewall/connection/{selector}/action/watch` | Run `watch`. |
| `POST` | `/rest/firewall/connection/{selector}/action/group-by` | Run `group-by`. |
| `POST` | `/rest/firewall/connection/{selector}/action/summary` | Run `summary`. |
| `POST` | `/rest/firewall/connection/{selector}/action/kill` | Run `kill`. |
| `POST` | `/rest/firewall/connection/{selector}/action/kill-all` | Run `kill-all`. |
| `POST` | `/rest/firewall/connection/{selector}/action/purge-zone` | Run `purge-zone`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/firewall/connection/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `print` {#rest-action-print}

Every argument is optional; one is shown.

```json
{
  "src-address": "example"
}
```

#### `watch` {#rest-action-watch}

Every argument is optional; one is shown.

```json
{
  "since": 0
}
```

#### `group-by` {#rest-action-group-by}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "field": "example"
}
```

#### `summary` {#rest-action-summary}

Takes no arguments: send no body, or `{}`.

#### `kill` {#rest-action-kill}

Every argument is optional; one is shown.

```json
{
  "confirm": true
}
```

#### `kill-all` {#rest-action-kill-all}

Every argument is optional; one is shown.

```json
{
  "confirm": true
}
```

#### `purge-zone` {#rest-action-purge-zone}

Every argument is optional; one is shown.

```json
{
  "from-zone": "example"
}
```


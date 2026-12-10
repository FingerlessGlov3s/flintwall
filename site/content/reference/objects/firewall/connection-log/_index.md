---
title: "Connection log"
description: "One record per connection, written when it starts: what allowed it, what NAT did to it, and what mangle did."
object: "/firewall/connection-log"
generated: true
---

Path: `/firewall/connection-log`

One record per connection, written when it starts: what allowed it, what NAT did to it, and what mangle did. Filter with ?src=, ?rule=, ?event=, ?from-zone=, ?since= and more.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `sequence` | gauge | The record's number. It goes up by one for each record, so a gap shows that records were lost. |
| `time` | text, up to 256 characters | When the connection started. |
| `event` | text, up to 256 characters | connection-start, connection-end or connection-denied. |
| `from-zone` | text, up to 256 characters | The zone the connection came from, as the rule that let it in had it. |
| `to-zone` | text, up to 256 characters | The zone the connection goes to, as the rule that let it in had it. |
| `rule` | text, up to 256 characters | The name the allowing rule had when the record was made. Includes the implicit rows and default actions. |
| `rule-id` | text, up to 256 characters | The rule's id, which a rename doesn't change, so it still finds the rule's records. |
| `src-nat-rule` | text, up to 256 characters | The name of the NAT row that translated the source, as it was then. |
| `dst-nat-rule` | text, up to 256 characters | The name of the NAT row that translated the destination, as it was then. |
| `nat` | text, up to 256 characters | What NAT did to the connection: none, source, destination or both. |
| `mangle` | list of text, up to 256 characters, at most 4096 | What each mangle row that matched actually changed, such as a mark set or a DSCP rewritten. |
| `mss` | gauge | The MSS the SYN carried when it left, after any clamp. |
| `mss-before` | gauge | The MSS the SYN carried before any clamp. |
| `reply-mss` | gauge | The MSS the SYN-ACK carried when it left, after any clamp. |
| `reply-mss-before` | gauge | The MSS the SYN-ACK carried before any clamp. |
| `mss-clamped` | yes or no | True when a mangle row lowered the MSS in either direction. |
| `dscp-set` | gauge | The DSCP a mangle row set. Empty if no row changed it. |
| `ttl-set` | gauge | The TTL a mangle row set. Empty if no row changed it. |
| `marks-set` | list of text, up to 256 characters, at most 4096 | The marks a mangle row set, by name. Empty if no row changed any. |
| `count` | gauge | For denied records: how many packets this one attempt sent, as retransmits of it are folded into one record. |
| `protocol` | text, up to 256 characters | The connection's protocol, such as tcp or udp. |
| `in-interface` | text, up to 256 characters | The interface the first packet arrived on, by the name it had when the record was made. |
| `out-interface` | text, up to 256 characters | The interface it left by, by the name it had when the record was made. |
| `src` | text, up to 256 characters | The source address and port as the client sent them, written [addr]:port for IPv6. |
| `dst` | text, up to 256 characters | The destination address and port as the client sent them, before any destination NAT. |
| `translated-src` | text, up to 256 characters | The source after source NAT. Empty if NAT didn't change it. |
| `translated-dst` | text, up to 256 characters | The destination after destination NAT. Empty if NAT didn't change it. |
| `src-country` | text, up to 256 characters | Source's country code, from /firewall/ip-database when the record was made. Public addresses only. |
| `src-as` | text, up to 256 characters | The source's AS number, written AS\<number>, looked up in /firewall/ip-database when the record was made. |
| `src-org` | text, up to 256 characters | The organisation that runs the source's AS, looked up when the record was made. |
| `dst-country` | text, up to 256 characters | Destination's country code, as for src-country. |
| `dst-as` | text, up to 256 characters | The destination's AS number, written AS\<number>, looked up when the record was made. |
| `dst-org` | text, up to 256 characters | The organisation that runs the destination's AS, looked up when the record was made. |
| `verdict` | text, up to 256 characters | What the firewall did: accepted, dropped or rejected. |
| `connection-id` | text, up to 256 characters | The kernel's number for the connection, which links its start and end records. |
| `commit` | gauge | The number of the commit whose configuration was in force when the record was made. |
| `ended` | text, up to 256 characters | When the connection ended. Only on end records. |
| `duration` | timespan | How long the connection lasted, in seconds. Only on end records. |
| `orig-bytes` | counter | Bytes sent in the original direction. Only on end records. |
| `orig-packets` | counter | Packets sent in the original direction. Only on end records. |
| `reply-bytes` | counter | Bytes sent in the reply direction. Only on end records. |
| `reply-packets` | counter | Packets sent in the reply direction. Only on end records. |

## Actions

### `print` {#action-print}

List connection log records, filtered by the arguments given.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `since` | int, 0 to 4611686018427387904 |  | live | Only records after this sequence number. |
| `src` | text, up to 64 characters |  | live | Only records with this source address. |
| `dst` | text, up to 64 characters |  | live | Only records with this destination address. |
| `rule` | text, up to 64 characters |  | live | Only records of this rule, by its name or id. |
| `event` | text, up to 32 characters |  | live | Only this event: connection-start, connection-end or connection-denied. |
| `from-zone` | text, up to 16 characters |  | live | Only records from this zone, by name. |
| `to-zone` | text, up to 16 characters |  | live | Only records to this zone, by name. |
| `limit` | int, 1 to 1000000 |  | live | The most records to return. 1000 if unset. |

### `export` {#action-export}

Export the records as CSV or JSON, optionally only those after a sequence number.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `format` | one of csv, json |  | live | The file format: csv or json. json if unset. |
| `since` | int, 0 to 4611686018427387904 |  | live | Only records after this sequence number. |

### `stats` {#action-stats}

Show how many records were written, how many log messages and conntrack events were lost, and whether events are being dropped now. Lost ones mean the log has gaps.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/connection-log` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/firewall/connection-log/{selector}` | Read one row, selected by its `name`. |
| `POST` | `/rest/firewall/connection-log/{selector}/action/print` | Run `print`. |
| `POST` | `/rest/firewall/connection-log/{selector}/action/export` | Run `export`. |
| `POST` | `/rest/firewall/connection-log/{selector}/action/stats` | Run `stats`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/firewall/connection-log/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `print` {#rest-action-print}

Every argument is optional; one is shown.

```json
{
  "since": 0
}
```

#### `export` {#rest-action-export}

Every argument is optional; one is shown.

```json
{
  "format": "csv"
}
```

#### `stats` {#rest-action-stats}

Takes no arguments: send no body, or `{}`.


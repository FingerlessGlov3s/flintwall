---
title: "VXLAN"
description: "A VXLAN segment: a layer 2 interface over UDP."
object: "/interface/vxlan"
generated: true
---

Path: `/interface/vxlan`

A VXLAN segment: a layer 2 interface over UDP. It usually joins a bridge.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 15 characters |  | flap | **required** The kernel's name for this interface. |
| `mac-address` | MAC address, or one of random | `random` | flap | random is generated once from this row's permanent id, so it stays stable. |
| `mtu` | int, 576 to 65535 bytes, or one of auto | `auto` | live | auto is the kernel's: 1500, or with an interface, what fits in it, its MTU less 50 bytes, or 70 on IPv6. A number must fit the same way. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Segment {#group-segment}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `vni` | int, 1 to 16777215 |  | recreate | **required** The VXLAN network identifier, 1 to 16777215: both ends must use the same one. A change recreates the interface. |
| `group` | address |  | recreate | A multicast group to flood to. Needs interface. |
| `interface` | text, up to 15 characters |  | recreate | The underlay device. |
| `vtep` | list of address, no repeats, at most 256 |  | live | Remote tunnel endpoints that unknown and broadcast frames are copied to, one by one, when there is no multicast group. IPv6 vteps need local-address (or a group), as the kernel takes the outer family from it. Applies live. |
| `port` | int, 1 to 65535 | `4789` | recreate | UDP destination port. |
| `src-port-range` | list of int, 1 to 65535, at least 2, at most 2 |  | recreate | Two ints, the lowest and highest UDP source port. |
| `local-address` | address |  | recreate | Outer source address. |

### Outer header {#group-outer-header}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `ttl` | int, 0 to 255, or one of auto | `auto` | recreate | TTL on the outer packets, 0 to 255, or auto for the kernel's choice. |
| `dscp` | int, 0 to 63, or one of inherit | `0` | recreate | DSCP on the outer packets, 0 to 63, or inherit to copy the inner packet's. |
| `dont-fragment` | one of unset, set, inherit | `unset` | recreate | The DF bit on an IPv4 outer header: set always, unset never, or inherit from the inner packet. Ignored over IPv6. |
| `checksum` | yes or no | `false` | recreate | UDP checksums, on an IPv4 outer header. |
| `flowlabel` | int, 0 to 1048575 | `0` | recreate | Flow label of an IPv6 outer header. |
| `udp6-zero-checksum-tx` | yes or no | `false` | recreate | Send UDP with no checksum, on an IPv6 outer header. |
| `udp6-zero-checksum-rx` | yes or no | `false` | recreate | Take UDP with no checksum, on an IPv6 outer header. |
| `rem-csum` | one of none, rx, tx, both | `none` | recreate | Remote checksum offload, each way. |

### Forwarding {#group-forwarding}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `learning` | yes or no | `true` | recreate | Learn remote addresses from traffic. |
| `ageing` | int, 0 to 2147483648 s | `300` | recreate | Seconds a learned remote address stays in the forwarding table without traffic. 0 keeps it forever. |
| `max-fdb-size` | int, 0 to 2147483648 count | `4096` | recreate | Largest forwarding table. 0 is unlimited. |
| `proxy` | yes or no | `false` | recreate | Answer ARP in the driver. |
| `rsc` | yes or no | `false` | recreate | Route short circuit: send straight to the far end of a learned route. |

### Firewall {#group-firewall}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `allow-from` | list of text, up to 64 characters, no repeats, at most 64 |  | live | Zones allowed to reach this tunnel's outer traffic: a visible row in each zone -> self. |
| `mss-clamp` | int, 536 to 65495 bytes, or one of none, pmtu | `none` | live | Shorthand for a clamp in both directions, shown as a mangle row in compile. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `mac-address` | MAC address | The address in use. |
| `fdb` | list of text, up to 128 characters, at most 4096 | Static and learned forwarding entries, and their remote endpoints. |
| `running` | yes or no | Up. A tunnel has no signal from the far end, so use /routing/check for that. Can be used as a trigger condition. |
| `actual-mtu` | gauge | The MTU in use. |
| `rx-bytes` | counter | Bytes received. |
| `tx-bytes` | counter | Bytes sent. |
| `rx-errors` | counter | Receive errors. |
| `tx-errors` | counter | Transmit errors. |
| `rx-rate` | gauge | Bits per second received, sampled each second. |
| `tx-rate` | gauge | Bits per second sent. |
| `rx-packet-rate` | gauge | Packets per second received. |
| `tx-packet-rate` | gauge | Packets per second sent. |
| `rx-error-rate` | gauge | Receive errors per second. |
| `tx-error-rate` | gauge | Transmit errors per second. |
| `rx-drop-rate` | gauge | Receive drops per second. |
| `tx-drop-rate` | gauge | Transmit drops per second. |
| `utilisation` | text, up to 64 characters | Percent of the negotiated speed, each way. Empty with no real speed. |
| `peak-rx-rate` | gauge | Highest receive rate in the last 5 minutes. |
| `peak-tx-rate` | gauge | Highest transmit rate in the last 5 minutes. |
| `rate-history` | json | The last 5 minutes at one sample per second, for the small graph: a list of rx and tx bits per second. |
| `rx-byte` | counter | Bytes received, from a 64-bit counter, relative to the last reset-counters. |
| `tx-byte` | counter | Bytes sent. |
| `rx-packet` | counter | Packets received. |
| `tx-packet` | counter | Packets sent. |
| `rx-error` | counter | Receive errors. |
| `tx-error` | counter | Transmit errors. |
| `rx-drop` | counter | Receive drops. |
| `tx-drop` | counter | Transmit drops. |
| `link-downs` | counter | Times the carrier has gone down. |
| `last-link-up-time` | time | When the carrier last came up, as seen by the watcher. Left out until it has. |
| `last-link-down-time` | time | When the carrier last went down. Left out until it has. |

## Actions

### `monitor` {#action-monitor}

Returns the current status.

### `flush-fdb` {#action-flush-fdb}

Removes learned forwarding entries.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/interface/vxlan` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/interface/vxlan` | Stage a new row. |
| `GET` | `/rest/interface/vxlan/{selector}` | Read one row. |
| `PATCH` | `/rest/interface/vxlan/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/interface/vxlan/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/interface/vxlan/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/interface/vxlan/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/interface/vxlan/{selector}/action/monitor` | Run `monitor`. |
| `POST` | `/rest/interface/vxlan/{selector}/action/flush-fdb` | Run `flush-fdb`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/interface/vxlan/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/interface/vxlan/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/interface/vxlan` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "vni": 1
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/interface/vxlan/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `monitor` {#rest-action-monitor}

Takes no arguments: send no body, or `{}`.

#### `flush-fdb` {#rest-action-flush-fdb}

Takes no arguments: send no body, or `{}`.


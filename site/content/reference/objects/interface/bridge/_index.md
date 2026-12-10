---
title: "Bridge"
description: "A software bridge: layer 2 forwarding, with VLAN filtering available."
object: "/interface/bridge"
generated: true
---

Path: `/interface/bridge`

A software bridge: layer 2 forwarding, with VLAN filtering available.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 15 characters |  | live | **required** The kernel's name for this interface. |
| `auto-mac` | yes or no | `true` | live | Keep a stable address, generated once from this row's permanent id. |
| `admin-mac` | MAC address |  | live | The address to use, with auto-mac off. Applies when `auto-mac` is `false`. |
| `ageing-time` | duration, 0s to 1d | `5m` | live | How long a learned address stays. 0 means forever. |
| `igmp-snooping` | yes or no | `false` | live | Off by default: snooping without a querier stops multicast after the membership timeout. |
| `group-fwd-mask` | int, 0 to 65535 | `0` | live | Link-local groups 01:80:c2:00:00:0X to forward, one bit for each X. The kernel refuses bits 0 to 2: STP, pause and LACP. |
| `no-linklocal-learn` | yes or no | `false` | live | Don't learn addresses from link-local frames. |
| `max-learned-entries` | int, 1 to 4294967295, or one of unlimited | `unlimited` | live | Most addresses to learn. Static ones don't count. |
| `arp` | one of no, yes, proxy-arp, local-proxy-arp | `yes` | live | ARP on the bridge's own interface. proxy-arp answers for addresses routed elsewhere, and local-proxy-arp also for hosts on the same port, as private VLANs need. |
| `arp-timeout` | duration, 1s to 1h, or one of auto | `auto` | live | How long a neighbour stays reachable, or auto for the kernel's default. Set here, it's ahead of /ip/settings/interface. |
| `mtu` | int, 68 to 65535 bytes, or one of auto | `auto` | live | auto tracks the smallest port. A value stops the tracking, and ports aren't changed. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Spanning tree {#group-spanning-tree}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `protocol-mode` | one of none, stp, rstp, mstp | `none` | recreate | none or stp. rstp and mstp are refused until a daemon is packaged. |
| `forward-delay` | duration, 2s to 30s | `15s` | live | Time spent listening and learning. |
| `hello-time` | duration, 1s to 10s | `2s` | live | Time between hello packets. |
| `max-message-age` | duration, 6s to 40s | `20s` | live | How long a message stays valid. |
| `priority` | int, 0 to 65535 | `32768` | flap | Bridge priority for the spanning tree election: lower wins root. Roles are re-evaluated at once with STP on. |

### VLAN {#group-vlan}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `vlan-filtering` | yes or no | `false` | flap | Forward on VLAN membership as well. Takes effect at once, so set the VLAN table first. |
| `pvid` | int, 1 to 4094 | `1` | live | VLAN of the bridge's own port, with vlan-filtering on. |
| `frame-types` | one of admit-all, admit-only-vlan-tagged | `admit-all` | live | admit-only-vlan-tagged gives the bridge's own port no pvid, so it only takes tagged frames. |
| `ether-type` | one of 0x8100, 0x88a8 | `0x8100` | flap | The VLAN tag type, with vlan-filtering on. Frames of the old type stop matching at once. |
| `vlan-stats` | yes or no | `false` | live | Count traffic per VLAN. |
| `vlan-stats-per-port` | yes or no | `false` | live | Count it per port as well. The kernel takes this only while no port has a VLAN. |

### Multicast {#group-multicast}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `multicast-querier` | yes or no | `false` | live | Send IGMP and MLD queries when no other querier is heard, so snooping keeps working. |
| `querier-uses-bridge-address` | yes or no | `false` | live | Source the queries from the bridge's own address rather than 0.0.0.0. |
| `multicast-router` | one of no, temporary-query, permanent | `temporary-query` | live | Whether the bridge's own port counts as a multicast router: learned from queries, always, or never. |
| `igmp-version` | one of 2, 3 | `2` | live | The IGMP version of the bridge's queries. |
| `mld-version` | one of 1, 2 | `1` | live | The MLD version of the bridge's queries. |
| `last-member-query-count` | int, 1 to 2147483647 | `2` | live | Queries sent after a leave before a group goes. |
| `last-member-interval` | duration, 10ms to 1h | `1s` | live | Between those queries. |
| `membership-interval` | duration, 10ms to 1d | `4m20s` | live | How long a group stays with no report. |
| `querier-interval` | duration, 10ms to 1d | `4m15s` | live | How long another querier is believed to be there after its last query. |
| `query-interval` | duration, 1s to 1d | `2m5s` | live | Between general queries. |
| `query-response-interval` | duration, 10ms to 1h | `10s` | live | How long hosts have to answer a query. Shorter than query-interval. |
| `startup-query-count` | int, 1 to 2147483647 | `2` | live | Queries sent at start. |
| `startup-query-interval` | duration, 1s to 1d | `31s250ms` | live | Between those. |
| `mcast-hash-max` | int, 1 to 2147483647 | `4096` | live | Most groups the bridge tracks. |
| `mcast-vlan-snooping` | yes or no | `false` | live | Snoop per VLAN, as /interface/bridge/vlan sets. Needs vlan-filtering. |
| `mcast-stats` | yes or no | `false` | live | Count IGMP and MLD messages. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `running` | yes or no | Up, with a carrier. Can be used as a trigger condition. |
| `actual-mtu` | gauge | The MTU in use. |
| `l2mtu` | gauge | Same as the MTU on Linux. |
| `mac-address` | MAC address | The address in use. |
| `bridge-id` | text, up to 128 characters | This bridge's id. |
| `root-bridge-id` | text, up to 128 characters | The root bridge's id. |
| `root-bridge` | yes or no | Whether this bridge is the root. |
| `root-port` | gauge | The port towards the root. |
| `root-path-cost` | gauge | The cost to the root. |
| `topology-change` | yes or no | Whether a topology change is in progress. |
| `port-count` | gauge | Ports in this bridge, from the kernel. |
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

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/interface/bridge` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/interface/bridge` | Stage a new row. |
| `GET` | `/rest/interface/bridge/{selector}` | Read one row. |
| `PATCH` | `/rest/interface/bridge/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/interface/bridge/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/interface/bridge/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/interface/bridge/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/interface/bridge/{selector}/action/monitor` | Run `monitor`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/interface/bridge/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/interface/bridge/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/interface/bridge` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/interface/bridge/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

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


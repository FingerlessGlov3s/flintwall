---
title: "VLAN"
description: "An 802.1Q or 802.1ad sub-interface on an Ethernet, bond or bridge parent."
object: "/interface/vlan"
generated: true
---

Path: `/interface/vlan`

An 802.1Q or 802.1ad sub-interface on an Ethernet, bond or bridge parent.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 15 characters |  | live | **required** The kernel's name for this interface. |
| `parent` | text, up to 15 characters |  | recreate | **required** The interface carrying the tag. Fixed at creation. It needs a row of its own that brings it up: a port has to have an /interface/ethernet row, or the VLAN is refused. |
| `vlan-id` | int, 1 to 4094 |  | recreate | **required** The tag. Can't change in place, so a change recreates the interface. |
| `protocol` | one of 802.1Q, 802.1ad | `802.1Q` | recreate | The tag type. Fixed at creation. |
| `mac-address` | MAC address |  | live | Without one, the parent's. Adds a unicast filter on the parent while up. |
| `arp` | one of no, yes, proxy-arp, local-proxy-arp | `yes` | live | ARP on the VLAN. proxy-arp answers for addresses routed elsewhere, and local-proxy-arp also for hosts on the same port, as private VLANs need. |
| `arp-timeout` | duration, 1s to 1h, or one of auto | `auto` | live | How long a neighbour stays reachable, or auto for the kernel's default. Set here, it's ahead of /ip/settings/interface. |
| `mtu` | int, 68 to 65535 bytes | `1500` | live | Always written, as the kernel would otherwise take the parent's. Doesn't touch the parent. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Binding {#group-binding}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `loose-binding` | yes or no | `false` | live | Don't follow the parent's link state. |
| `reorder-hdr` | yes or no | `true` | live | Insert the tag only just before the physical device. |
| `bridge-binding` | yes or no | `false` | live | On a bridge, follow the link state of the bridge's ports in this VLAN, not the bridge's. |
| `mvrp` | yes or no | `false` | live | Register the VLAN with MVRP. |

### QoS {#group-qos}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `ingress-qos-map` | list of text, up to 14 characters, no repeats, at most 8 |  | live | PCP of received frames to internal priority, as 5:2. |
| `egress-qos-map` | list of text, up to 14 characters, no repeats, at most 64 |  | live | Internal priority of sent frames to PCP, as 2:5. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `running` | yes or no | Up, with a carrier. Can be used as a trigger condition. |
| `actual-mtu` | gauge | The kernel lowers it if the parent shrinks below it. |
| `l2mtu` | gauge | Same as the MTU on Linux. |
| `mac-address` | MAC address | The address in use. |
| `held-down` | text, up to 128 characters | Why this VLAN is down though its row is enabled: the interface it is stacked on is disabled, and the kernel does not raise a VLAN over a down link. Empty when it is not held. |
| `counters` | text, up to 128 characters | See the rate fields. |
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

### `reset-counters` {#action-reset-counters}

Stores a baseline, see /interface.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/interface/vlan` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/interface/vlan` | Stage a new row. |
| `GET` | `/rest/interface/vlan/{selector}` | Read one row. |
| `PATCH` | `/rest/interface/vlan/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/interface/vlan/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/interface/vlan/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/interface/vlan/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/interface/vlan/{selector}/action/reset-counters` | Run `reset-counters`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/interface/vlan/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/interface/vlan/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/interface/vlan` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "parent": "example",
  "vlan-id": 1
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/interface/vlan/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `reset-counters` {#rest-action-reset-counters}

Takes no arguments: send no body, or `{}`.


---
title: "Veth"
description: "A virtual Ethernet pair: whatever enters one end leaves the other."
object: "/interface/veth"
generated: true
---

Path: `/interface/veth`

A virtual Ethernet pair: whatever enters one end leaves the other. Both ends are made together, each is an interface of its own, and what's set here is set on both, apart from the names and addresses.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 15 characters |  | live | **required** The kernel's name for this interface. |
| `peer-name` | text, up to 15 characters |  | live | **required** The other end's name. Set when the pair is made, and a change renames it. |
| `mac-address` | MAC address |  | live | Without one, an address made once from this row's id, the same on every boot. |
| `peer-mac-address` | MAC address |  | live | The other end's. Without one, made from this row's id too. |
| `arp` | one of no, yes, proxy-arp, local-proxy-arp | `yes` | live | ARP on both ends. proxy-arp answers for addresses routed elsewhere, and local-proxy-arp also for hosts on the same port, as private VLANs need. |
| `arp-timeout` | duration, 1s to 1h, or one of auto | `auto` | live | How long a neighbour stays reachable, or auto for the kernel's default. Set here, it's ahead of /ip/settings/interface. |
| `mtu` | int, 68 to 65535 bytes | `1500` | live | Written to both ends, as a frame larger than the far end's MTU is dropped there. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Offload {#group-offload}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `gro` | one of yes, no, driver | `driver` | live | Generic receive offload, which a veth does in NAPI. The kernel's is off. |
| `gro-list` | one of yes, no, driver | `driver` | live | Receive offload of UDP into fraglist packets, which forwarding can split again cheaply. |
| `udp-gro-forwarding` | one of yes, no, driver | `driver` | live | Receive offload of UDP that's forwarded, not only what's for this box. |
| `gso` | one of yes, no, driver | `driver` | live | Generic segmentation offload: the stack builds large packets and splits them late. driver leaves the driver's choice. |
| `tso` | one of yes, no, driver | `driver` | live | TCP segmentation offload. |
| `sg` | one of yes, no, driver | `driver` | live | Scatter-gather. Segmentation offloads need it. |
| `rx-checksum` | one of yes, no, driver | `driver` | live | Let the NIC verify received checksums. driver leaves the driver's choice. |
| `tx-checksum` | one of yes, no, driver | `driver` | live | Let the NIC compute transmitted checksums. driver leaves the driver's choice. |
| `rx-vlan` | one of yes, no, driver | `driver` | live | VLAN tag stripping. |
| `tx-vlan` | one of yes, no, driver | `driver` | live | VLAN tag insertion. |
| `gso-max-size` | size, 1 to 524288 bytes |  | live | Largest packet the stack builds for segmentation offload. Unset leaves the kernel's. |
| `gro-max-size` | size, 1 to 524288 bytes |  | live | Largest packet receive offload builds. Unset leaves the kernel's. |

### Queues {#group-queues}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `rx-channels` | int, 1 to 4096 |  | live | Receive queues in use, up to the number made with the pair, one per CPU. Unset leaves the kernel's, 1. |
| `tx-channels` | int, 1 to 4096 |  | live | Transmit queues in use, likewise. Unset leaves the kernel's, 1. |
| `tx-queue-len` | int, 0 to 4294967295 packets |  | live | Packets each end's device queue holds. Unset leaves the kernel's, 1000. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `running` | yes or no | Up, with a carrier, which needs both ends up. Can be used as a trigger condition. |
| `actual-mtu` | gauge | The MTU in use. |
| `mac-address` | MAC address | The address in use. |
| `peer` | text, up to 15 characters | The other end, by the kernel's link. |
| `peer-mac-address` | MAC address | The other end's address in use. |
| `peer-running` | yes or no | The other end is up, with a carrier. |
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
| `GET` | `/rest/interface/veth` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/interface/veth` | Stage a new row. |
| `GET` | `/rest/interface/veth/{selector}` | Read one row. |
| `PATCH` | `/rest/interface/veth/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/interface/veth/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/interface/veth/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/interface/veth/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/interface/veth/{selector}/action/reset-counters` | Run `reset-counters`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/interface/veth/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/interface/veth/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/interface/veth` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "peer-name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/interface/veth/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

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


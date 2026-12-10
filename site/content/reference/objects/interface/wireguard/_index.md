---
title: "WireGuard"
description: "A WireGuard tunnel: one kernel interface with a key, a listen port and any number of peers, including none."
object: "/interface/wireguard"
generated: true
---

Path: `/interface/wireguard`

A WireGuard tunnel: one kernel interface with a key, a listen port and any number of peers, including none.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 15 characters |  | flap | **required** The kernel's name for this interface. |
| `mtu` | int, 1280 to 65456 bytes | `1420` | live | Changing it doesn't recreate the interface or reset any peer. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Tunnel {#group-tunnel}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `listen-port` | int, 1 to 65535, or one of auto | `auto` | live | auto takes a number once, at creation, and keeps it for life. Peers sending to an old port stop reaching us until they update. |
| `private-key` | secret |  | flap | Base64, or auto to generate one. Never shown: a read gives the public key. A new key expires every peer's session. A secret: shown as a reference, never as its value. |
| `fwmark` | int, 1 to 4294967295, or one of none | `none` | live | Marks the encrypted packets, so a routing rule can keep them out of the tunnel. |

### Firewall {#group-firewall}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `allow-from` | list of text, up to 64 characters, no repeats, at most 64 |  | live | Zones allowed to reach this tunnel's outer traffic: a visible row in each zone -> self. |
| `mss-clamp` | int, 536 to 65495 bytes, or one of none, pmtu | `none` | live | Shorthand for a clamp in both directions, shown as a mangle row in compile. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `public-key` | text, up to 64 characters | Derived from the private key. |
| `listen-port` | gauge | The port in use. |
| `running` | yes or no | Up. Says nothing about peers: their health is last-handshake. Can be used as a trigger condition. |
| `mtu` | gauge | The MTU in use. |
| `fwmark` | gauge | The mark in use. |
| `peer-count` | gauge | Peers in the kernel, so disabled ones aren't counted. |
| `rx-bytes` | counter | Bytes received, tunnel total. |
| `tx-bytes` | counter | Bytes sent, tunnel total. |
| `managed-by` | text, up to 128 characters | Who holds a managed value on this tunnel, such as addon:vpn-manager. The grant is the addon's own config row. |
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

Returns tunnel and peer status.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/interface/wireguard` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/interface/wireguard` | Stage a new row. |
| `GET` | `/rest/interface/wireguard/{selector}` | Read one row. |
| `PATCH` | `/rest/interface/wireguard/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/interface/wireguard/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/interface/wireguard/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/interface/wireguard/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/interface/wireguard/{selector}/action/monitor` | Run `monitor`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/interface/wireguard/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/interface/wireguard/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/interface/wireguard` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/interface/wireguard/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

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


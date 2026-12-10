---
title: "WireGuard peers"
description: "One remote peer on a tunnel."
object: "/interface/wireguard/peer"
generated: true
---

Path: `/interface/wireguard/peer`

One remote peer on a tunnel. Allowed addresses never affect routing: routes go in /ip/route and /ipv6/route.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `interface` | reference to `/interface/wireguard` |  | flap | **required** The tunnel. Moving a peer is remove and add, and other peers aren't touched. |
| `public-key` | text, up to 44 characters |  | flap | **required** Identifies the peer. Changing it is remove and add for this peer only. |
| `name` | text, up to 64 characters |  | live | Used in logs and status. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Endpoint {#group-endpoint}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `endpoint-address` | address or name |  | live | An address or hostname. Empty means the peer is learned from its first valid packet. |
| `endpoint-port` | int, 1 to 65535 |  | live | Required with endpoint-address. |
| `endpoint-refresh` | one of stale, always, no | `stale` | live | When a hostname is looked up again. stale only while the handshake is old, so a working tunnel is left alone. |
| `endpoint-refresh-interval` | duration, 10s to 1h | `1m` | live | How often to resolve while a refresh is due. |
| `endpoint-stale-after` | duration, 30s to 1h | `3m` | live | A handshake older than this counts as stale. |

### Peer {#group-peer}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `allowed-address` | list of prefix, no repeats, at most 1024 |  | live | Which addresses this peer may send from, and which peer gets a packet already in the tunnel. Installs no routes, on any setting. |
| `preshared-key` | secret |  | live | Base64, none or auto. Never shown. A secret: shown as a reference, never as its value. |
| `persistent-keepalive` | int, 0 to 65535 s | `0` | live | Seconds between keepalives. 0 is off. |
| `responder` | yes or no | `false` | live | Answer handshakes without starting them, by programming no endpoint. |

### Client config {#group-client-config}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `client-address` | list of prefix, no repeats, at most 16 |  | live | The far end's own addresses, for show-client-config. Changes nothing here. |
| `client-dns` | list of address, no repeats, at most 8 |  | live | DNS servers for the far end, for show-client-config. |
| `client-endpoint` | text, up to 262 characters |  | live | This box as the far end should dial it, for show-client-config. |
| `client-keepalive` | int, 0 to 65535 s | `0` | live | The far end's keepalive, for show-client-config. 0 leaves it out. |
| `client-listen-port` | int, 1 to 65535 |  | live | The far end's own port, for show-client-config. |
| `client-allowed-address` | list of prefix, no repeats, at most 64 | `["0.0.0.0/0","::/0"]` | live | What the far end sends into the tunnel, for show-client-config. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `last-handshake` | time | When the peer last completed a handshake. Left out until it has. |
| `last-handshake-age` | timespan | Seconds since the last handshake, for a trigger's above=3m. With none yet, seconds since this peer was first seen in the kernel. Can be used as a trigger condition. |
| `rx-rate` | gauge | Bits per second received from this peer. |
| `tx-rate` | gauge | Bits per second sent to this peer. |
| `rate-history` | json | The last 5 minutes at one sample per second. |
| `rx` | counter | Bytes. Kernel counters reset if the peer is removed and re-added. |
| `tx` | counter | Bytes. |
| `current-endpoint-address` | address | The source of the latest authenticated packet, so it shows roaming. |
| `current-endpoint-port` | gauge | As above. |
| `endpoint-roamed` | yes or no | The current endpoint differs from the configured one. |
| `endpoint-resolved` | text, up to 128 characters | The address a hostname gave, and the last DNS error. |
| `endpoint-last-resolve` | time | When DNS was last asked. Left out until it has been. |
| `endpoint-last-change` | time | When an answer last moved the endpoint. Left out until it has. |
| `allowed-address` | list of prefix, at most 1024 | As the kernel has it, so drift is visible. |
| `persistent-keepalive` | gauge | As the kernel has it. |
| `has-preshared-key` | yes or no | Whether the kernel holds one. The key itself is dropped right after this comparison. |
| `dynamic` | yes or no | Owned by the tunnel's managed-by. |

## Actions

### `resolve-endpoint` {#action-resolve-endpoint}

Looks a hostname endpoint up again now.

### `show-client-config` {#action-show-client-config}

A config for the far end, from the client settings, with its private key left for the far end to put in and no preshared key.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/interface/wireguard/peer` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/interface/wireguard/peer` | Stage a new row. |
| `GET` | `/rest/interface/wireguard/peer/{selector}` | Read one row. |
| `PATCH` | `/rest/interface/wireguard/peer/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/interface/wireguard/peer/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/interface/wireguard/peer/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/interface/wireguard/peer/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/interface/wireguard/peer/{selector}/action/resolve-endpoint` | Run `resolve-endpoint`. |
| `POST` | `/rest/interface/wireguard/peer/{selector}/action/show-client-config` | Run `show-client-config`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/interface/wireguard/peer/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/interface/wireguard/peer` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "interface": "example",
  "public-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
}
```

`interface` names a row of `/interface/wireguard`, by its key, or its id.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/interface/wireguard/peer/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "name": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `resolve-endpoint` {#rest-action-resolve-endpoint}

Takes no arguments: send no body, or `{}`.

#### `show-client-config` {#rest-action-show-client-config}

Takes no arguments: send no body, or `{}`.


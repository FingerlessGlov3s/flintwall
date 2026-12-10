---
title: "BGP sessions"
description: "Each peer's live state, read from the routing daemon's control socket and the kernel's socket counters."
object: "/routing/bgp/session"
generated: true
---

Path: `/routing/bgp/session`

Each peer's live state, read from the routing daemon's control socket and the kernel's socket counters.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `name` | text, up to 256 characters | The peer's name. |
| `state` | state | The BGP session state: Idle, Connect, Active, OpenSent, OpenConfirm, Established or Close. Only Established carries routes. Can be used as a trigger condition. |
| `protocol-state` | state | The routing daemon's protocol state: up, down, start or stop, with its own extra information. |
| `uptime` | timespan | How long the session has been Established. Left out while it is not. |
| `last-started` | time | When the session was last started. |
| `last-stopped` | time | When the session last stopped. |
| `last-error` | text, up to 256 characters | The routing daemon's full text for the last error. |
| `last-error-class` | text, up to 256 characters | The kind of the last error: Error, Socket, Received, BGP Error or Automatic shutdown. |
| `last-notification-received` | text, up to 256 characters | The last NOTIFICATION from the peer: code and subcode by name, with any shutdown message. |
| `last-notification-sent` | text, up to 256 characters | The last NOTIFICATION this box sent: code and subcode by name. |
| `notification-history` | list of text, up to 256 characters, at most 4096 | Every notification sent or received, from the routing daemon's log. |
| `neighbor-address` | text, up to 256 characters | The peer's address, as the routing daemon has it. |
| `neighbor-as` | id | The peer's AS number. |
| `local-as` | id | The AS number this box uses for the session. |
| `neighbor-id` | text, up to 256 characters | The peer's router id. |
| `source-address` | address | The local address the session uses. |
| `session-flags` | list of text, up to 256 characters, at most 4096 | Properties of the session: external, internal, multihop, route-reflector and AS4. |
| `local-capabilities` | list of text, up to 256 characters, at most 4096 | The capabilities this side offered. |
| `neighbor-capabilities` | list of text, up to 256 characters, at most 4096 | The capabilities the peer offered. |
| `negotiated-role` | text, up to 256 characters | The BGP role agreed with the peer (RFC 9234). |
| `hold-time` | timespan | The negotiated hold time, in seconds. |
| `hold-timer-remaining` | timespan | Time left before the hold timer expires and the session drops. |
| `keepalive-time` | timespan | The negotiated keepalive interval, in seconds. |
| `keepalive-timer-remaining` | timespan | Time left until the next keepalive is sent. |
| `send-hold-timer` | text, up to 256 characters | Time left on the send hold timer, which drops a session the peer is not reading. |
| `tx-pending` | gauge | Bytes waiting to be sent to the peer. A growing value means a stalled peer. |
| `error-wait-timer` | text, up to 256 characters | Time left of the wait after an error before the session restarts. |
| `connect-delay-timer` | text, up to 256 characters | Time left of the delay before the first connection attempt. |
| `restart-timer` | text, up to 256 characters | Time left before the session is restarted automatically. |
| `neighbor-graceful-restart` | text, up to 256 characters | Whether the peer is restarting, so its routes are held as stale. |
| `ll-stale-timer` | text, up to 256 characters | Time left of the long-lived stale period for the peer's routes. |
| `tcp-ao-state` | text, up to 256 characters | The TCP-AO keys in use: the current key and the one the peer wants next. |
| `channel-state` | list of text, up to 256 characters, at most 4096 | The state of each family's channel. |
| `import-state` | list of text, up to 256 characters, at most 4096 | The import state of each family. |
| `export-state` | list of text, up to 256 characters, at most 4096 | The export state of each family. |
| `channel-table` | list of text, up to 256 characters, at most 4096 | The table each family's channel uses. |
| `channel-preference` | list of text, up to 256 characters, at most 4096 | The route preference each family's channel gives its routes. |
| `input-filter-name` | list of text, up to 256 characters, at most 4096 | The import filter function each family uses. |
| `output-filter-name` | list of text, up to 256 characters, at most 4096 | The export filter function each family uses. |
| `limits` | list of text, up to 256 characters, at most 4096 | Each limit, its action, and whether it was hit. |
| `prefixes-received` | list of text, up to 256 characters, at most 4096 | Routes received, per family, from the import table. |
| `prefixes-accepted` | list of text, up to 256 characters, at most 4096 | Routes accepted by the import chain, per family. Can be used as a trigger condition. |
| `prefixes-filtered` | list of text, up to 256 characters, at most 4096 | Routes rejected by the import chain, per family. |
| `prefixes-advertised` | list of text, up to 256 characters, at most 4096 | Routes sent to the peer, per family. |
| `prefixes-preferred` | list of text, up to 256 characters, at most 4096 | Routes from this peer that won best-path selection, per family. |
| `route-change-stats` | list of text, up to 256 characters, at most 4096 | How many routes were imported, filtered, exported and withdrawn, per family. |
| `updates-in` | gauge | Route changes received. Not the count of UPDATE messages. |
| `updates-out` | gauge | Route changes sent. |
| `bytes-in` | counter | Bytes received on the session's TCP socket. |
| `bytes-out` | counter | Bytes sent on the session's TCP socket. |
| `segments-in` | gauge | TCP segments received on the session's socket. |
| `segments-out` | gauge | TCP segments sent on the session's socket. |
| `established-transitions` | counter | How many times the session has become Established, counted from the routing daemon's log so a fast flap is not missed. |
| `bfd-state` | state | The state of the BFD session serving this peer: Up, Down, Init or AdminDown, none when no session serves it, unknown when the sessions could not be read. |
| `limit-hit` | yes or no | A limit has acted, and neither clear-limit nor limit-restart-after has undone it yet. Can be used as a trigger condition. |

## Actions

### `show-routes` {#action-show-routes}

Lists a peer's routes, at a chosen point in the path, as the route inspector.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `peer` | text, up to 64 characters |  | live | The peer's name. |
| `view` | one of received, accepted, filtered, candidates-out, advertised, rejected-out, sent | `accepted` | live | Where in the path to look: received, accepted or filtered on import, or candidates-out, advertised, rejected-out or sent on export. |
| `family` | one of ipv4, ipv6 |  | live | Only this family. |
| `prefix` | prefix |  | live | Only this prefix and longer ones inside it. |
| `limit` | int, 1 to 100000 | `1000` | live | Show at most this many routes. |
| `after` | prefix |  | live | Continue after this prefix, as the reply's next-after gives it, to page through a long list. An error if no route for it is found. |

### `reset` {#action-reset}

Restarts the session, which drops its routes until it is Established again.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `message` | text, up to 255 characters |  | live | Text sent in the Cease notification and kept in the audit log. |

### `refresh-in` {#action-refresh-in}

Asks the peer to send all its routes again, without resetting the session.

### `resend-out` {#action-resend-out}

Sends this side's routes to the peer again.

### `reload-filters` {#action-reload-filters}

Runs the import or export chains again over the routes already held, without asking the peer.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `direction` | one of in, out, both | `both` | live | Which chain to run again: in, out or both. |

### `clear-limit` {#action-clear-limit}

Enables a peer that a limit disabled or stopped.

### `stop` {#action-stop}

Disables the session until it is reset or the next commit.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `message` | text, up to 255 characters |  | live | Text sent to the peer in the Cease notification. |

### `lookup` {#action-lookup}

Lists every candidate route for an address or prefix, from every peer, with its attributes.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `address` | prefix |  | live | **required** The address or prefix to look up. |
| `limit` | int, 1 to 10000 | `100` | live | Show at most this many candidates. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/bgp/session` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/routing/bgp/session/{selector}` | Read one row, selected by its `name`. |
| `POST` | `/rest/routing/bgp/session/{selector}/action/show-routes` | Run `show-routes`. |
| `POST` | `/rest/routing/bgp/session/{selector}/action/reset` | Run `reset`. |
| `POST` | `/rest/routing/bgp/session/{selector}/action/refresh-in` | Run `refresh-in`. |
| `POST` | `/rest/routing/bgp/session/{selector}/action/resend-out` | Run `resend-out`. |
| `POST` | `/rest/routing/bgp/session/{selector}/action/reload-filters` | Run `reload-filters`. |
| `POST` | `/rest/routing/bgp/session/{selector}/action/clear-limit` | Run `clear-limit`. |
| `POST` | `/rest/routing/bgp/session/{selector}/action/stop` | Run `stop`. |
| `POST` | `/rest/routing/bgp/session/{selector}/action/lookup` | Run `lookup`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/bgp/session/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `show-routes` {#rest-action-show-routes}

Every argument is optional; one is shown.

```json
{
  "peer": "example"
}
```

#### `reset` {#rest-action-reset}

Every argument is optional; one is shown.

```json
{
  "message": "example"
}
```

#### `refresh-in` {#rest-action-refresh-in}

Takes no arguments: send no body, or `{}`.

#### `resend-out` {#rest-action-resend-out}

Takes no arguments: send no body, or `{}`.

#### `reload-filters` {#rest-action-reload-filters}

Every argument is optional; one is shown.

```json
{
  "direction": "in"
}
```

#### `clear-limit` {#rest-action-clear-limit}

Takes no arguments: send no body, or `{}`.

#### `stop` {#rest-action-stop}

Every argument is optional; one is shown.

```json
{
  "message": "example"
}
```

#### `lookup` {#rest-action-lookup}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "address": "2001:db8::1/64"
}
```


---
title: "BFD sessions"
description: "Each live BFD session, read from the routing daemon."
object: "/routing/bfd/session"
generated: true
---

Path: `/routing/bfd/session`

Each live BFD session, read from the routing daemon.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `address` | address | The neighbour's address. |
| `interface` | text, up to 256 characters | The interface the session runs over. |
| `session-type` | text, up to 256 characters | Direct, or Multihop. |
| `state` | state | The session state: AdminDown, Down, Init or Up. Can be used as a trigger condition. |
| `multihop` | yes or no | Whether the session is multihop. |
| `state-changes` | counter | How many times the session changed state, from the routing daemon's log. |
| `remote-state` | state | The state the neighbour reports for the session. |
| `last-change` | time | When the session last changed state. |
| `local-diagnostic` | text, up to 256 characters | Why this side took the session down. |
| `remote-diagnostic` | text, up to 256 characters | The reason the neighbour reports for taking it down. |
| `local-discriminator` | gauge | This side's session identifier. |
| `remote-discriminator` | gauge | The neighbour's session identifier. |
| `transmit-timer` | text, up to 256 characters | Time left until the next BFD packet is sent. |
| `detect-timer` | text, up to 256 characters | Time left until the session is declared down if no packet arrives. |
| `local-min-tx` | text, up to 256 characters | The transmit interval this side asked for. |
| `local-min-rx` | text, up to 256 characters | The receive interval this side asked for. |
| `local-multiplier` | gauge | This side's detection multiplier. |
| `remote-min-tx` | text, up to 256 characters | The transmit interval the neighbour asked for. |
| `remote-min-rx` | text, up to 256 characters | The receive interval the neighbour asked for. |
| `remote-multiplier` | gauge | The neighbour's detection multiplier. |
| `local-demand` | yes or no | Whether this side uses demand mode. |
| `remote-demand` | yes or no | Whether the neighbour uses demand mode. |
| `auth-type` | text, up to 256 characters | The authentication type in use. |
| `client` | list of text, up to 256 characters, at most 4096 | The peers, neighbours and routes that asked for this session. |
| `history` | list of text, up to 256 characters, at most 4096 | Each state change, with its diagnostic, from the routing daemon's log. |

## Actions

### `show-sessions` {#action-show-sessions}

Lists BFD sessions, filtered by address, interface, family, or direct or multihop.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `address` | address |  | live | Only the session to this address. |
| `interface` | text, up to 15 characters |  | live | Only sessions on this interface. |
| `family` | one of ipv4, ipv6 |  | live | Only this family. |
| `type` | one of direct, multihop |  | live | Only direct or only multihop sessions. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/bfd/session` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/routing/bfd/session/{selector}` | Read one row, selected by its `name`. |
| `POST` | `/rest/routing/bfd/session/{selector}/action/show-sessions` | Run `show-sessions`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/bfd/session/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `show-sessions` {#rest-action-show-sessions}

Every argument is optional; one is shown.

```json
{
  "address": "2001:db8::1"
}
```


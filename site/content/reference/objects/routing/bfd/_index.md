---
title: "BFD"
description: "BFD session parameters for interfaces, for multihop sessions, or for a session to a neighbour with no client protocol."
object: "/routing/bfd"
generated: true
---

Path: `/routing/bfd`

BFD session parameters for interfaces, for multihop sessions, or for a session to a neighbour with no client protocol. A session uses the one block that applies to it, never a mix: the first block in the list whose interfaces match. Live sessions are in /routing/bfd/session.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 64 characters |  | live | **required** A name for the block. |
| `scope` | one of interface, multihop, neighbor | `interface` | flap | What the block applies to: interface (the interfaces listed), multihop (all multihop sessions), or neighbor (one named neighbour). There is one multihop block per VRF. |
| `vrf` | text, up to 32 characters | `main` | restart | The VRF this belongs to. Only main is accepted until VRFs exist; the generated config always says vrf default, so adding VRFs later changes only values. |
| `interfaces` | list of text, up to 64 characters, at most 64 |  | flap | For scope=interface: the interfaces, by name or pattern, the block applies to, with a leading - to leave one out (written before the others, as BIRD takes the first pattern that matches). Every interface when unset. When two blocks can match one interface, the first block in the list that does is the one used. |
| `passive` | yes or no | `false` | flap | Send no BFD packets until the peer does. At least one side must be active. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Neighbor {#group-neighbor}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `neighbor-address` | address |  | flap | For scope=neighbor: the neighbour's address. Gives a BFD session that no routing protocol asked for. |
| `neighbor-interface` | text, up to 15 characters |  | flap | The interface the neighbour is reached through. |
| `neighbor-local-address` | text, up to 80 characters |  | flap | The local address of a multihop neighbour session. Required for multihop. Each box of an HA pair keeps its own. Stays on this box and isn't sent to an HA peer. |
| `neighbor-multihop` | yes or no | `false` | flap | The neighbour is more than one hop away. |

### Timers {#group-timers}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `min-tx` | duration, 1ms to 1m | `300ms` | flap | The interval between BFD packets sent once the session is up. The slower of this and the peer's receive interval is used. |
| `min-rx` | duration, 1ms to 1m | `300ms` | flap | The shortest interval between received packets this side will accept. Very short values, such as the routing daemon's own 10 ms, are too fast for PPP links. |
| `idle-tx` | duration, 1ms to 1m | `1s` | flap | The interval between BFD packets sent while the session is not up. |
| `multiplier` | int, 1 to 255 | `3` | flap | How many packets in a row may be missed before the session is declared down. Detection time is this times the receive interval. |

### Authentication {#group-authentication}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `authentication` | one of none, simple, keyed-md5, keyed-sha1, meticulous-keyed-md5, meticulous-keyed-sha1 | `none` | flap | How BFD packets are authenticated. none sends them unprotected; the keyed and meticulous types use the password. Multihop sessions should authenticate (RFC 5883). |
| `password` | secret |  | flap | The authentication key. Stored as a secret. A secret: shown as a reference, never as its value. |
| `password-id` | int, 0 to 255 |  | flap | The id of the key, sent with each packet. 1 when unset. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `sessions` | gauge | How many live sessions use this block. |
| `implicit` | yes or no | Whether the core made this block itself because use-bfd was set with no block configured. Implicit blocks are shown read-only and never written to the config. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/bfd` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/routing/bfd` | Stage a new row. |
| `GET` | `/rest/routing/bfd/{selector}` | Read one row. |
| `PATCH` | `/rest/routing/bfd/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/bfd/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/routing/bfd/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/routing/bfd/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/bfd/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/routing/bfd/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/routing/bfd` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/routing/bfd/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "vrf": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


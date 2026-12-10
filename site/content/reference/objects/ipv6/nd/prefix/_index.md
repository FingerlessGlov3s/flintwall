---
title: "Advertised prefixes"
description: "A prefix advertised on an interface, literal or from a pool."
object: "/ipv6/nd/prefix"
generated: true
---

Path: `/ipv6/nd/prefix`

A prefix advertised on an interface, literal or from a pool.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `prefix` | IPv6 prefix |  | live | The prefix to advertise. Set this or from-pool. |
| `from-pool` | text, up to 63 characters |  | live | Take the prefix from this /ipv6/pool, following it with no commit. |
| `subnet-id` | text, up to 4 characters |  | live | Which piece of the pool. Unset is the piece the interface's own address from that pool takes. |
| `interface` | text, up to 15 characters |  | live | **required** Where it's advertised. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Flags {#group-flags}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `on-link` | yes or no | `true` | live | The L flag: hosts treat addresses in the prefix as on this link, and send traffic for them directly. |
| `autonomous` | yes or no | `true` | live | The A flag: hosts make their own addresses in the prefix (SLAAC). Needs a /64. |
| `router-address` | yes or no | `false` | live | Send the box's own address on the interface in place of the prefix, the R flag, as Mobile IPv6 needs. |
| `dhcp6-pd-preferred` | yes or no | `false` | live | The P flag, RFC 9762: hosts should ask for a prefix by DHCPv6 rather than make addresses. |

### Lifetimes {#group-lifetimes}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `valid-lifetime` | int, 0 to 4294967294 s, or one of unlimited | `86400` | live | Seconds addresses made from the prefix stay valid, or unlimited. Capped for a prefix from a delegation to what is left upstream. |
| `preferred-lifetime` | int, 0 to 4294967294 s, or one of unlimited | `14400` | live | Seconds addresses made from the prefix are preferred, or unlimited. Capped for a prefix from a delegation to what is left upstream. |
| `decrement-lifetimes` | yes or no | `false` | live | Count the advertised lifetimes down in real time, so hosts see them run out, rather than restarting them in every advertisement. |

### Removal {#group-removal}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `deprecate-on-remove` | yes or no | `true` | live | Keep advertising it with a preferred lifetime of 0 for deprecate-for when it's removed or disabled. |
| `deprecate-for` | duration, 0s to 7d | `2h` | live | How long a removed prefix is deprecated for. |
| `deprecate-valid-lifetime` | int, 0 to 4294967294 s | `7200` | live | Seconds. The valid lifetime advertised while the prefix is deprecating. |
| `deprecate-on-exit` | yes or no | `false` | live | When radvd stops, its last RA deprecates this prefix: preferred 0, valid a little over 2 hours. Only with one router advertising it. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | advertised, deprecating, waiting-for-pool, waiting-for-nd or disabled. |
| `on-interface` | yes or no | Whether an address on the interface lies in the prefix. |
| `deprecating-until` | text, up to 512 characters | When a deprecating prefix stops being advertised. |
| `effective-prefix` | prefix | The prefix now, from the pool or as written. |
| `advertised-valid-lifetime` | timespan | The valid lifetime going out now, after the caps. |
| `advertised-preferred-lifetime` | timespan | The preferred lifetime going out now, after the caps. |

## Actions

### `remove-now` {#action-remove-now}

Skips deprecation: the prefix goes out once more with preferred and valid lifetimes of 0, and then not at all.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ipv6/nd/prefix` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ipv6/nd/prefix` | Stage a new row. |
| `GET` | `/rest/ipv6/nd/prefix/{selector}` | Read one row. |
| `PATCH` | `/rest/ipv6/nd/prefix/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ipv6/nd/prefix/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ipv6/nd/prefix/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ipv6/nd/prefix/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ipv6/nd/prefix/{selector}/action/remove-now` | Run `remove-now`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ipv6/nd/prefix/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/ipv6/nd/prefix` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "interface": "eth0",
  "prefix": "2001:db8:1::/64"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ipv6/nd/prefix/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `remove-now` {#rest-action-remove-now}

Takes no arguments: send no body, or `{}`.


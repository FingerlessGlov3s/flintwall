---
title: "IPv6 pools"
description: "A named IPv6 prefix: static, or fed by a DHCPv6 client's delegation."
object: "/ipv6/pool"
generated: true
---

Path: `/ipv6/pool`

A named IPv6 prefix: static, or fed by a DHCPv6 client's delegation. Addresses, advertised prefixes and NPTv6 take pieces of it by subnet-id, and follow it when it changes.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | label, 1 to 63 characters |  | live | **required** Also what \<interface>@\<pool> names. |
| `prefix` | IPv6 prefix |  | live | A static prefix. Empty when a DHCPv6 client feeds the pool. generate-ula fills it with a ULA /48. |
| `prefix-length` | int, 1 to 128 | `64` | live | The length of each piece taken from the pool, such as 64 for a LAN. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `actual-prefix` | prefix | The prefix now. Empty while a delegated pool has none. |
| `valid-lifetime` | timespan | What's left of the delegation's valid lifetime, or forever for a static pool. |
| `preferred-lifetime` | timespan | What's left of its preferred lifetime. |
| `dynamic` | yes or no | Fed by a client. |
| `allocations` | list of text, up to 256 characters, at most 4096 | Each piece taken, its subnet-id, and what holds it, or why it waits. |
| `fed-by` | text, up to 256 characters | The client that feeds the pool. |
| `changed-at` | time | When the prefix last changed. |
| `previous-prefix` | list of text, up to 256 characters, at most 64 | Prefixes it held before, while they're still being deprecated, and until when. |
| `state` | one of static, delegated, waiting-for-delegation, delegation-unusable | Where the prefix comes from now. Can be used as a trigger condition. |

## Actions

### `generate-ula` {#action-generate-ula}

Fills prefix with a ULA /48 from a random global id, as RFC 4193 says, in the candidate.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ipv6/pool` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ipv6/pool` | Stage a new row. |
| `GET` | `/rest/ipv6/pool/{selector}` | Read one row. |
| `PATCH` | `/rest/ipv6/pool/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ipv6/pool/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ipv6/pool/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ipv6/pool/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ipv6/pool/{selector}/action/generate-ula` | Run `generate-ula`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ipv6/pool/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/ipv6/pool/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ipv6/pool` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ipv6/pool/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `generate-ula` {#rest-action-generate-ula}

Takes no arguments: send no body, or `{}`.


---
title: "IPv6 neighbours"
description: "Static neighbour discovery entries: print lists these rows, and print kernel lists the whole neighbour table, learnt entries too."
object: "/ipv6/neighbor"
generated: true
---

Path: `/ipv6/neighbor`

Static neighbour discovery entries: print lists these rows, and print kernel lists the whole neighbour table, learnt entries too. IPv4 neighbours are in /ip/neighbor.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Removes the entry. The row stays in config. |
| `address` | IPv6 address |  | live | **required** The neighbour's address. |
| `interface` | text, up to 15 characters |  | live | **required** The interface the neighbour is reached on. The entry is installed again if the interface returns. |
| `mac-address` | MAC address, or one of none |  | live | The neighbour's MAC address, or none on a NOARP device. Required unless the entry is published. |
| `state` | one of permanent, noarp, reachable, stale | `permanent` | live | permanent never ages out. noarp is accepted without any validation. reachable and stale age like a learnt entry. |
| `published` | yes or no | `false` | live | A proxy entry: answers for address on this interface, with proxy-ndp on the interface in /ipv6/settings/interface. |
| `router` | yes or no | `false` | live | Mark the neighbour as a router, as neighbour discovery does. |
| `managed` | yes or no | `false` | live | The kernel keeps the entry resolved itself, so a gateway's entry is always fresh. Takes no mac-address. |
| `extern-learn` | yes or no | `false` | live | Mark the entry as learnt outside the kernel's own resolution, so garbage collection never removes it. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | The kernel's state for the entry: reachable, stale, delay, probe, failed, incomplete, noarp, permanent or none. |
| `dynamic` | yes or no | True when no config row matches: the kernel learnt it. |
| `owner` | text, up to 128 characters | Who made the entry: static (a config row) or kernel. |
| `family` | text, up to 128 characters | The address family: ipv6. |
| `is-router` | yes or no | True when neighbour discovery marked the neighbour as a router. |
| `used-seconds` | timespan | Seconds since the entry was last used. |
| `confirmed-seconds` | timespan | Seconds since the neighbour last confirmed it is reachable. |
| `updated-seconds` | timespan | Seconds since the entry last changed. |
| `vrf` | text, up to 128 characters | The VRF the entry is in, or main when it is in none. |

## Actions

### `flush` {#action-flush}

Deletes dynamic (learnt) neighbour discovery entries, optionally only those of one interface. Static entries stay.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `interface` | text, up to 15 characters |  | live | Only this interface. |

### `remove-dynamic` {#action-remove-dynamic}

Deletes one dynamic entry.

Arguments:

### General {#group-general-remove-dynamic}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `address` | IPv6 address |  | live | **required** The entry's address. |
| `interface` | text, up to 15 characters |  | live | **required** The entry's interface. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ipv6/neighbor` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ipv6/neighbor` | Stage a new row. |
| `GET` | `/rest/ipv6/neighbor/{selector}` | Read one row. |
| `PATCH` | `/rest/ipv6/neighbor/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ipv6/neighbor/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ipv6/neighbor/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ipv6/neighbor/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ipv6/neighbor/{selector}/action/flush` | Run `flush`. |
| `POST` | `/rest/ipv6/neighbor/{selector}/action/remove-dynamic` | Run `remove-dynamic`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ipv6/neighbor/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/ipv6/neighbor` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "address": "2001:db8::1",
  "interface": "eth0"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ipv6/neighbor/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `flush` {#rest-action-flush}

Every argument is optional; one is shown.

```json
{
  "interface": "eth0"
}
```

#### `remove-dynamic` {#rest-action-remove-dynamic}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "address": "2001:db8::1",
  "interface": "eth0"
}
```


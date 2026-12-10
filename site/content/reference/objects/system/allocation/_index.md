---
title: "Identity numbers"
description: "Every number given out from a pool (marks, routing tables, zones and the rest) and whether its owner is still in the config."
object: "/system/allocation"
generated: true
---

Path: `/system/allocation`

Every number given out from a pool (marks, routing tables, zones and the rest) and whether its owner is still in the config. Read from the allocator, never stored. purge frees retired numbers.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `pool` | text, up to 64 characters | The pool the number comes from, such as marks or routing tables. |
| `owner` | text, up to 256 characters | The row id, or name, the number belongs to. |
| `number` | text, up to 16 characters | The number given out. |
| `state` | state | in-use, or retired once its owner left the running config. |

## Actions

### `purge` {#action-purge}

Frees retired numbers in a pool, so a new owner can have them once the pool's fresh numbers run out. Refused for a number a retained revision uses, as a rollback to it would give its row a different number, unless force=yes. Audited.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `pool` | one of companion-label, connection-mark, conntrack-zone, container-userns, container-veth, dhcp-subnet, htb-class, ipv6-subnet-id, nexthop, packet-mark, return-path, routing-mark, routing-table, tin-mark, uid, wireguard-port, zone |  | live | **required** The pool to purge from. |
| `owner` | text, up to 256 characters |  | live | Only this owner's number. Unset is every retired number in the pool. |
| `force` | yes or no |  | live | Free numbers a retained revision uses too. Rolling back to that revision then gives the row a new number, and connections older than the purge may carry the old one. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/allocation` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/system/allocation/{selector}` | Read one row, selected by its `name`. |
| `POST` | `/rest/system/allocation/{selector}/action/purge` | Run `purge`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/allocation/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `purge` {#rest-action-purge}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "pool": "companion-label"
}
```


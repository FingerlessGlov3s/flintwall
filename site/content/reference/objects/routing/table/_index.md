---
title: "Routing tables"
description: "Named routing tables, each a kernel table number that never changes."
object: "/routing/table"
generated: true
---

Path: `/routing/table`

Named routing tables, each a kernel table number that never changes. Built-in and managed tables show in the kernel view, read-only.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Withdraws all routes from this table. Rules using it then fail the commit. |
| `name` | text, up to 64 characters |  | live | **required** The table's name, used by routes, rules and checks. A rename keeps its number. |
| `table-id` | int, 1 to 4294967294, or one of auto | `auto` | restart | The kernel table number. auto picks one once and keeps it. Setting a different number moves every route in the table. |
| `fib` | yes or no | `true` | flap | Whether routes reach the kernel. no keeps them in the routing daemon only. |
| `terminal` | one of auto, none, blackhole, unreachable, prohibit | `auto` | live | A last route in the table at the lowest priority there is, so a lookup that finds nothing else ends there instead of falling to the next rule. auto is blackhole when a rule needs it. |
| `terminal-family` | one of both, ipv4, ipv6 | `both` | live | Which families get the terminal route. Narrowing it is refused while a rule of the other family needs it. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Routing daemon {#group-routing-daemon}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `multipath` | yes or no | `false` | live | Let BIRD merge equal BGP or OSPF paths into one multipath route in the kernel. Shared by every instance writing to this table. |
| `multipath-limit` | int, 1 to 16 | `16` | live | The most paths merged into one multipath route. |
| `scan-time` | int, 1 to 3600 s | `20` | live | Seconds between BIRD's rescans of this kernel table. |
| `netlink-rx-buffer` | size, 65536 to 1073741824 bytes | `8388608` | live | The size of BIRD's netlink receive buffer for this table. An overrun makes BIRD rescan the table, and raises a warning. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `id` | id | The table's number in the kernel. |
| `used` | yes or no | Whether any rule, route or check uses the table. |
| `referenced-by` | list of text, up to 256 characters, at most 4096 | The objects that use the table. |
| `vrf` | text, up to 256 characters | The VRF that holds the table. None until VRFs exist. |
| `terminal-installed` | text, up to 256 characters | Per family, whether the terminal route is in the kernel. no, when one is required, raises an alarm. |
| `route-count-ipv4` | gauge | IPv4 routes the kernel has in this table. |
| `route-count-ipv6` | gauge | IPv6 routes the kernel has in this table. |
| `bird-tables` | list of text, up to 256 characters, at most 4096 | The routing daemon's tables behind this one, if any. None until BGP or OSPF use it. |

## Actions

### `show-routes` {#action-show-routes}

Shows every route the kernel has in this table.

### `mrt-dump` {#action-mrt-dump}

Dumps BIRD's copy of a table, every family it holds, to an MRT file on the state dataset, for a support bundle or offline tools. Run it on a table, or on no table with the table argument set to main, which has no row.

Arguments:

### General {#group-general-mrt-dump}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `table` | one of main, local, default |  | live | A built-in table to dump, when the action is not run on a table. main is the one BGP and OSPF use by default. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/table` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/routing/table` | Stage a new row. |
| `GET` | `/rest/routing/table/{selector}` | Read one row. |
| `PATCH` | `/rest/routing/table/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/table/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/routing/table/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/routing/table/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/routing/table/{selector}/action/show-routes` | Run `show-routes`. |
| `POST` | `/rest/routing/table/{selector}/action/mrt-dump` | Run `mrt-dump`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/table/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/routing/table/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/routing/table` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/routing/table/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `show-routes` {#rest-action-show-routes}

Takes no arguments: send no body, or `{}`.

#### `mrt-dump` {#rest-action-mrt-dump}

Every argument is optional; one is shown.

```json
{
  "table": "main"
}
```


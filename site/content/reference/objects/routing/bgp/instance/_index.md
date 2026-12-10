---
title: "BGP instances"
description: "A BGP identity: the AS, router id, table and best path options its peers share."
object: "/routing/bgp/instance"
generated: true
---

Path: `/routing/bgp/instance`

A BGP identity: the AS, router id, table and best path options its peers share.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 64 characters |  | live | **required** The name peers and templates use to refer to this instance. |
| `as` | int, 1 to 4294967295 |  | flap | **required** This box's AS number. Changing it restarts every peer of the instance. |
| `router-id` | IPv4 address, or one of auto | `auto` | flap | The BGP identifier, an IPv4 address. auto uses /routing/bird's. Each box of an HA pair keeps its own. Stays on this box and isn't sent to an HA peer. |
| `ha-router-id` | IPv4 address |  | flap | On an HA pair, the router id used by this instance's active-only peers on whichever box is active, so neighbours see one BGP identifier across a failover. Shared by the pair, never either box's own. Unset, each box uses its own. |
| `vrf` | text, up to 32 characters | `main` | restart | The VRF this belongs to. Only main is accepted until VRFs exist; the generated config always says vrf default, so adding VRFs later changes only values. |
| `routing-table` | reference to `/routing/table`, or one of main, local, default | `main` | flap | The table this instance's routes go in and come from. Individual peers may choose their own. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Reflection {#group-reflection}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `cluster-id` | IPv4 address |  | flap | The route reflection cluster id, an IPv4 address. The router id when unset. |
| `confederation` | int, 1 to 4294967295 |  | flap | The AS number of the whole confederation, when this AS is one sub-AS of it. |

### Selection {#group-selection}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `distance-external` | int, 1 to 255 | `20` | flap | The administrative distance of eBGP routes. Lower wins against other protocols' routes for the same prefix. |
| `distance-internal` | int, 1 to 255 | `200` | flap | The administrative distance of iBGP routes. Lower wins against other protocols' routes for the same prefix. |
| `ignore-as-path-len` | yes or no | `false` | flap | Leave AS path length out of best-path selection. |
| `med-metric` | yes or no | `false` | flap | Compare MED between routes from different neighbouring ASes, which is normally only done within one. |
| `deterministic-med` | yes or no | `false` | flap | Group routes by neighbouring AS before comparing MED, so the choice does not depend on arrival order. |
| `igp-metric` | yes or no | `true` | flap | Use the IGP metric to the next hop in best-path selection. |
| `prefer-older` | yes or no | `false` | flap | Among otherwise equal eBGP routes, prefer the oldest, which keeps a stable route instead of the lowest router id. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `router-id-actual` | text, up to 256 characters | The router id the routing daemon is using. |
| `peer-count` | gauge | Peers configured on this instance. |
| `established-count` | gauge | Peers of this instance with an established session. Left out when it could not be read. |
| `routes-ipv4` | gauge | IPv4 routes in the instance's table. |
| `routes-ipv6` | gauge | IPv6 routes in the instance's table. |

## Actions

### `show-config` {#action-show-config}

Shows this instance's generated routing daemon config, with secrets masked.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/bgp/instance` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/routing/bgp/instance` | Stage a new row. |
| `GET` | `/rest/routing/bgp/instance/{selector}` | Read one row. |
| `PATCH` | `/rest/routing/bgp/instance/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/bgp/instance/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/routing/bgp/instance/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/routing/bgp/instance/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/routing/bgp/instance/{selector}/action/show-config` | Run `show-config`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/bgp/instance/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/routing/bgp/instance/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/routing/bgp/instance` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "as": 1
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/routing/bgp/instance/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "vrf": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `show-config` {#rest-action-show-config}

Takes no arguments: send no body, or `{}`.


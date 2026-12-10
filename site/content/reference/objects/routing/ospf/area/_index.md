---
title: "OSPF areas"
description: "An OSPF area within one instance."
object: "/routing/ospf/area"
generated: true
---

Path: `/routing/ospf/area`

An OSPF area within one instance.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 64 characters |  | live | **required** The name interface rows use to refer to this area. |
| `instance` | reference to `/routing/ospf/instance` |  | restart | **required** The OSPF instance this area belongs to. Changing it restarts the area. |
| `area-id` | text, up to 15 characters |  | flap | **required** The area id, as a number or dotted quad. 0.0.0.0 is the backbone. |
| `type` | one of default, stub, nssa | `default` | flap | default is a normal area, stub takes no external routes, nssa allows a limited kind of external route. Every router in the area must agree. |
| `no-summaries` | yes or no | `false` | flap | Block inter-area routes too, making a totally stubby area. Always written, because BIRD's own default is the reverse of its name. |
| `default-cost` | int, 1 to 16777215 | `1000` | flap | The cost of the default route sent into a stub or NSSA area. |
| `ranges` | list of text, up to 80 characters, at most 1024 |  | flap | Summary routes announced out of this area: a prefix, or prefix hidden to announce nothing for it. |
| `stubnets` | list of text, up to 100 characters, at most 1024 |  | flap | Stub networks announced from this area in addition to its interfaces' networks: a prefix, optionally hidden, summary or with a cost. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### NSSA {#group-nssa}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `default-cost2` | int, 1 to 16777215 |  | flap | The cost of a type 2 default route sent into an NSSA area. |
| `default-nssa` | yes or no | `false` | flap | Send a default route into the NSSA area. |
| `nssa-translator` | one of candidate, yes | `candidate` | flap | Whether this border router translates NSSA routes into external routes for the rest of the network. candidate lets the election choose; yes always translates. |
| `nssa-translator-stability` | int, 1 to 65535 s | `40` | flap | Seconds a translator keeps translating after another border router takes over, to avoid flapping. |
| `external-ranges` | list of text, up to 100 characters, at most 1024 |  | flap | Summaries for NSSA routes as they are translated: a prefix, optionally hidden or with a tag. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `area-id` | text, up to 256 characters | The area id, as the routing daemon reports it. |
| `is-stub` | yes or no | Whether the area is a stub area. |
| `is-nssa` | yes or no | Whether the area is an NSSA. |
| `transit-capable` | yes or no | Whether the area can carry transit traffic, such as through a virtual link. |
| `nssa-translation` | text, up to 256 characters | Whether this router is translating NSSA routes for the rest of the network. |
| `interface-count` | gauge | Interfaces in the area. |
| `neighbor-count` | gauge | Neighbours in the area. |
| `adjacent-neighbor-count` | gauge | Neighbours with a full adjacency in the area. |
| `area-networks` | list of text, up to 256 characters, at most 4096 | Networks inside the area. |
| `area-external-networks` | list of text, up to 256 characters, at most 4096 | External networks seen by the area. |

## Actions

### `show-lsdb` {#action-show-lsdb}

Shows this area's link state database.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/ospf/area` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/routing/ospf/area` | Stage a new row. |
| `GET` | `/rest/routing/ospf/area/{selector}` | Read one row. |
| `PATCH` | `/rest/routing/ospf/area/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/ospf/area/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/routing/ospf/area/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/routing/ospf/area/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/routing/ospf/area/{selector}/action/show-lsdb` | Run `show-lsdb`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/ospf/area/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/routing/ospf/area/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/routing/ospf/area` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "instance": "example",
  "area-id": "0.0.0.1"
}
```

`instance` names a row of `/routing/ospf/instance`, by its key, or its id.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/routing/ospf/area/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `show-lsdb` {#rest-action-show-lsdb}

Takes no arguments: send no body, or `{}`.


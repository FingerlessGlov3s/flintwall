---
title: "OSPF instances"
description: "One OSPF process: version 2 for IPv4, or version 3 for IPv6 or IPv4."
object: "/routing/ospf/instance"
generated: true
---

Path: `/routing/ospf/instance`

One OSPF process: version 2 for IPv4, or version 3 for IPv6 or IPv4. Two families need two instances, as BIRD requires.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 64 characters |  | live | **required** The name areas use to refer to this instance. |
| `version` | one of 2, 3 | `2` | restart | OSPF version 2 or 3. Changing it restarts the instance. |
| `address-family` | one of auto, ipv4, ipv6 | `auto` | restart | The family the instance carries. auto is ipv4 on version 2 and ipv6 on version 3; version 3 over IPv4 follows RFC 5838. Changing it restarts the instance. |
| `router-id` | IPv4 address, or one of auto | `auto` | flap | The OSPF router id, an IPv4 address. auto uses /routing/bird's. Each box of an HA pair keeps its own, because two routers with one id break OSPF. A change restarts the instance in the routing daemon, so its adjacencies and BFD sessions drop and form again. With BFD sessions in the instance on a routing daemon release not known to take that safely, the whole daemon restarts instead, so every routing session restarts. Stays on this box and isn't sent to an HA peer. |
| `vrf` | text, up to 32 characters | `main` | restart | The VRF this belongs to. Only main is accepted until VRFs exist; the generated config always says vrf default, so adding VRFs later changes only values. |
| `routing-table` | reference to `/routing/table`, or one of main, local, default | `main` | flap | The table this instance's routes go in and come from. A change restarts the instance in the routing daemon, so its adjacencies and BFD sessions drop and form again. With BFD sessions in the instance on a routing daemon release not known to take that safely, the whole daemon restarts instead, so every routing session restarts. |
| `distance` | int, 1 to 255 | `110` | flap | The administrative distance of OSPF routes, intra-area, inter-area and external alike. Lower wins against other protocols' routes for the same prefix. |
| `instance-id` | int, 0 to 255 | `0` | flap | The instance id of this OSPF process, which neighbours must share. An interface may set its own. A change restarts the instance in the routing daemon, so its adjacencies and BFD sessions drop and form again. With BFD sessions in the instance on a routing daemon release not known to take that safely, the whole daemon restarts instead, so every routing session restarts. |
| `rfc1583-compat` | yes or no | `false` | flap | Use the older RFC 1583 rule for choosing between external routes. All routers in the domain must use the same setting. A change restarts the instance in the routing daemon, so its adjacencies and BFD sessions drop and form again. With BFD sessions in the instance on a routing daemon release not known to take that safely, the whole daemon restarts instead, so every routing session restarts. |
| `rfc5838` | yes or no | `true` | flap | On version 3, restrict instance ids by address family as RFC 5838 describes. A change restarts the instance in the routing daemon, so its adjacencies and BFD sessions drop and form again. With BFD sessions in the instance on a routing daemon release not known to take that safely, the whole daemon restarts instead, so every routing session restarts. |
| `stub-router` | yes or no | `false` | flap | Announce this router as out of transit (RFC 6987), such as before maintenance, so others route around it. Set by itself for graceful-shutdown-wait before a planned reboot. |
| `tick` | int, 1 to 3600 s | `1` | flap | Seconds the instance waits to batch changes before it recalculates routes. |
| `ecmp` | yes or no | `true` | flap | Use several equal-cost paths to a destination. |
| `ecmp-limit` | int, 1 to 16 | `16` | flap | Use at most this many equal-cost paths. |
| `merge-external` | yes or no | `false` | flap | Merge external routes for one prefix from several LSAs into one route. |
| `passive-default` | yes or no | `false` | flap | Make every interface passive unless its row sets passive to no. A passive interface is announced but forms no adjacency. |
| `lsa-alarm` | int, 1 to 10000000 |  | live | Raise an alarm when the link state database holds more LSAs than this. BIRD has no limit of its own. |
| `debug` | list of one of states, routes, filters, interfaces, events, packets, no repeats, at most 6 |  | live | What BIRD logs for this instance, in addition to the defaults. Verbose settings such as packets can fill the log. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Policy {#group-policy}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `in-filter` | text, up to 64 characters |  | live | The /routing/filter chain applied to routes going into the table, not to the link state database. Everything is accepted when unset. |
| `out-filter` | text, up to 64 characters |  | live | The /routing/filter chain applied to routes announced, after redistribute. Nothing else is announced when unset. |
| `redistribute` | list of one of connected, static, bgp, dhcp, ppp, slaac, addon, no repeats, at most 7 |  | live | Route origins announced into OSPF as external routes. |
| `redistribute-metric` | int, 1 to 16777215 | `10000` | live | The metric given to redistributed routes. |
| `redistribute-metric-type` | one of 1, 2 | `2` | live | The external metric type of redistributed routes: 1 adds the internal cost to the metric, 2 compares the external metric only. |
| `redistribute-tag` | int, 0 to 4294967295 | `0` | live | The route tag given to redistributed routes, which a filter can match. |
| `originate-default` | one of never, always, if-installed | `never` | live | Whether to announce a default route. never announces none; if-installed announces one while the box has a default route; always announces one regardless. |

### Graceful restart {#group-graceful-restart}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `graceful-restart` | one of no, aware, yes | `aware` | flap | How graceful restart (RFC 3623) is handled: no ignores it, aware helps a restarting neighbour, yes also restarts gracefully. OSPF recovers only from planned outages. |
| `graceful-restart-time` | int, 1 to 1800 s | `120` | flap | Seconds a graceful restart may take before neighbours give up on this box. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | The protocol state: up, down, start, stop or flush, or not-running when the routing daemon has no such protocol. Can be used as a trigger condition. |
| `state-info` | text, up to 256 characters | The routing daemon's own note beside the state, such as Running. |
| `since` | time | When the protocol last changed state. |
| `last-error` | text, up to 256 characters | The last error the routing daemon reported. |
| `rfc1583-compat` | yes or no | Whether the running instance uses the RFC 1583 rule. |
| `stub-router` | yes or no | Whether the running instance announces itself as a stub router. |
| `area-count` | gauge | Areas in the instance. |
| `lsa-count` | gauge | LSAs in the link state database. |
| `routes-imported` | gauge | Routes the instance has put in the table. |
| `routes-exported` | gauge | Routes the instance announces. |
| `route-change-stats` | list of text, up to 256 characters, at most 4096 | How many routes were imported, filtered, exported and withdrawn. |
| `router-id-actual` | text, up to 256 characters | The router id the instance is using. |

## Actions

### `show-lsdb` {#action-show-lsdb}

Shows the link state database.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `area` | text, up to 15 characters |  | live | Only this area. |
| `type` | text, up to 16 characters |  | live | Only this LSA type. |
| `router` | IPv4 address |  | live | Only LSAs of this router. |
| `self` | yes or no |  | live | Only LSAs this router originated. |

### `show-state` {#action-show-state}

Shows the network state the instance has computed.

### `show-topology` {#action-show-topology}

Shows the network topology the instance has learned.

### `restart` {#action-restart}

Restarts the instance, which drops its adjacencies and routes until they are rebuilt.

### `reload-filters` {#action-reload-filters}

Runs the filter chains again over the routes already held.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/ospf/instance` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/routing/ospf/instance` | Stage a new row. |
| `GET` | `/rest/routing/ospf/instance/{selector}` | Read one row. |
| `PATCH` | `/rest/routing/ospf/instance/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/ospf/instance/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/routing/ospf/instance/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/routing/ospf/instance/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/routing/ospf/instance/{selector}/action/show-lsdb` | Run `show-lsdb`. |
| `POST` | `/rest/routing/ospf/instance/{selector}/action/show-state` | Run `show-state`. |
| `POST` | `/rest/routing/ospf/instance/{selector}/action/show-topology` | Run `show-topology`. |
| `POST` | `/rest/routing/ospf/instance/{selector}/action/restart` | Run `restart`. |
| `POST` | `/rest/routing/ospf/instance/{selector}/action/reload-filters` | Run `reload-filters`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/ospf/instance/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/routing/ospf/instance/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/routing/ospf/instance` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/routing/ospf/instance/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "vrf": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `show-lsdb` {#rest-action-show-lsdb}

Every argument is optional; one is shown.

```json
{
  "area": "0.0.0.1"
}
```

#### `show-state` {#rest-action-show-state}

Takes no arguments: send no body, or `{}`.

#### `show-topology` {#rest-action-show-topology}

Takes no arguments: send no body, or `{}`.

#### `restart` {#rest-action-restart}

Takes no arguments: send no body, or `{}`.

#### `reload-filters` {#rest-action-reload-filters}

Takes no arguments: send no body, or `{}`.


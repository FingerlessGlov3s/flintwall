---
title: "OSPF neighbours"
description: "OSPF neighbours, read from the routing daemon."
object: "/routing/ospf/neighbor"
generated: true
---

Path: `/routing/ospf/neighbor`

OSPF neighbours, read from the routing daemon.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `instance` | text, up to 256 characters | The OSPF instance the neighbour belongs to. |
| `area` | text, up to 256 characters | The area of the interface it was found on. |
| `router-id` | text, up to 256 characters | The neighbour's router id. |
| `priority` | gauge | The neighbour's designated router priority. |
| `state` | state | The adjacency state: down, attempt, init, 2-way, exstart, exchange, loading or full. Full means routes are exchanged. Can be used as a trigger condition. |
| `position` | text, up to 256 characters | The neighbour's role on the link: ptp, dr, bdr or other. |
| `timeout` | text, up to 256 characters | Time left before the neighbour is declared dead if it stays silent. |
| `interface` | text, up to 256 characters | The interface the neighbour is on. |
| `address` | address | The neighbour's address. |
| `dr` | text, up to 256 characters | The designated router the neighbour reports, per link. |
| `bdr` | text, up to 256 characters | The backup designated router the neighbour reports, per link. |
| `adjacency-since` | time | When the adjacency came up, from the routing daemon's log. Starts over when BIRD restarts. |
| `state-changes` | counter | How many times the neighbour changed state, from the routing daemon's log. |

## Actions

### `show-lsdb` {#action-show-lsdb}

Shows the link state advertisements this neighbour's router originated.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/ospf/neighbor` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/routing/ospf/neighbor/{selector}` | Read one row, selected by its `name`. |
| `POST` | `/rest/routing/ospf/neighbor/{selector}/action/show-lsdb` | Run `show-lsdb`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/ospf/neighbor/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `show-lsdb` {#rest-action-show-lsdb}

Takes no arguments: send no body, or `{}`.


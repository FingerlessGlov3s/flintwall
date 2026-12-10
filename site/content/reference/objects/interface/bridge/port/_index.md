---
title: "Bridge ports"
description: "Membership of one interface in a bridge."
object: "/interface/bridge/port"
generated: true
---

Path: `/interface/bridge/port`

Membership of one interface in a bridge.

Any number of rows. A row is named by `interface`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `interface` | text, up to 15 characters |  | flap | **required** The interface joining. An address on it stops working, so move it to the bridge. |
| `bridge` | text, up to 15 characters |  | flap | **required** The bridge it joins. |
| `learn` | yes or no | `true` | live | Learn source addresses here. |
| `unknown-unicast-flood` | yes or no | `true` | live | Flood unknown unicast out of this port. |
| `unknown-multicast-flood` | yes or no | `true` | live | Flood unknown multicast out of this port. |
| `broadcast-flood` | yes or no | `true` | live | Flood broadcast out of this port. |
| `hairpin` | yes or no | `false` | live | Send frames back out of the port they came in on. |
| `isolated` | yes or no | `false` | live | An isolated port can only reach ports that aren't isolated. |
| `proxy-arp` | yes or no | `false` | live | Answer ARP for hosts the bridge knows, on this port. |
| `neigh-suppress` | yes or no | `false` | live | Answer ARP and neighbour discovery for this port's hosts, rather than flooding it. |
| `locked` | yes or no | `false` | live | Only forward from hosts with a static entry, as 802.1X uses. |
| `mab` | yes or no | `false` | live | Learn locked hosts' addresses as blocked entries, for authentication by address. Needs locked and learn. |
| `backup-port` | text, up to 15 characters |  | live | Another port of the bridge that takes this one's traffic while it has no carrier. |
| `group-fwd-mask` | int, 0 to 65535 | `0` | live | Link-local groups to forward from this port, as on the bridge. The kernel refuses bit 1, pause. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### VLAN {#group-vlan}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `pvid` | int, 1 to 4094 | `1` | live | VLAN for untagged frames, with vlan-filtering on. |
| `frame-types` | one of admit-all, admit-only-vlan-tagged | `admit-all` | live | Whether untagged frames get a VLAN at all. |

### Spanning tree {#group-spanning-tree}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `path-cost` | int, 1 to 65535, or one of auto | `auto` | flap | auto uses the kernel's table by speed. |
| `priority` | int, 0 to 240 | `128` | flap | A multiple of 16. |
| `bpdu-guard` | yes or no | `false` | live | Disable the port if it receives a BPDU. |

### Multicast {#group-multicast}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `fast-leave` | yes or no | `false` | live | Drop a group from this port at its leave, without the last-member queries. For a port with one host. |
| `multicast-router` | one of no, temporary-query, permanent | `temporary-query` | live | Whether a multicast router is behind this port: learned from queries, always, or never. |
| `mcast-to-unicast` | yes or no | `false` | live | Send multicast out of this port as unicast to each member, as wireless needs. |
| `mcast-max-groups` | int, 0 to 4294967295 | `0` | live | Most groups this port joins. 0 is no limit. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `status` | one of inactive, in-bridge | Whether the kernel has this interface in the bridge. Can be used as a trigger condition. |
| `state` | state | disabled, listening, learning, forwarding or blocking. Can be used as a trigger condition. |
| `port-id` | id | The port's id. |
| `actual-path-cost` | gauge | The cost in use. |

## Actions

### `monitor` {#action-monitor}

Returns the current status.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/interface/bridge/port` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/interface/bridge/port` | Stage a new row. |
| `GET` | `/rest/interface/bridge/port/{selector}` | Read one row. |
| `PATCH` | `/rest/interface/bridge/port/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/interface/bridge/port/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/interface/bridge/port/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/interface/bridge/port/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/interface/bridge/port/{selector}/action/monitor` | Run `monitor`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/interface/bridge/port/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `interface`: `/rest/interface/bridge/port/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/interface/bridge/port` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "interface": "eth0",
  "bridge": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/interface/bridge/port/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `monitor` {#rest-action-monitor}

Takes no arguments: send no body, or `{}`.


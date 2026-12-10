---
title: "OSPF interfaces"
description: "Which interfaces run OSPF in an area, and how."
object: "/routing/ospf/interface"
generated: true
---

Path: `/routing/ospf/interface`

Which interfaces run OSPF in an area, and how. Interfaces are chosen by name or pattern, so PPP interfaces that come and go need no commit.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `area` | reference to `/routing/ospf/area` |  | flap | **required** The area these interfaces belong to. |
| `interfaces` | list of text, up to 64 characters, at most 64 |  | flap | The interfaces to run OSPF on, by name or pattern, with a leading - to leave one out. BIRD takes the first pattern that matches, so exclusions are written before the others whatever order they are given in here. Required unless this row is a virtual link. |
| `networks` | list of prefix, at most 64 |  | flap | Run OSPF only for these prefixes on the interface, for every pattern in interfaces. OSPF version 2 only. |
| `instance-id` | int, 0 to 255 |  | flap | The instance id for these interfaces. The instance's when unset. |
| `type` | one of broadcast, nbma, ptp, ptmp, auto | `auto` | flap | The network type: broadcast, nbma, ptp (point to point) or ptmp (point to multipoint). auto lets BIRD decide from the interface. |
| `cost` | int, 1 to 65535 | `10` | live | The cost of sending over the interface. A change applies without resetting adjacencies. |
| `priority` | int, 0 to 255 | `1` | flap | The priority in designated router elections. The highest wins and 0 is never elected. |
| `passive` | one of auto, yes, no | `auto` | flap | Whether the interface is passive: its network is announced but no hellos are sent and none are heard. auto follows the instance's passive-default. |
| `ecmp-weight` | int, 1 to 256 | `1` | flap | This interface's share when equal-cost paths are used. |
| `check-link` | yes or no | `true` | flap | Take the interface down in OSPF as soon as it loses carrier, instead of waiting for the dead interval. |
| `ttl-security` | one of no, yes, tx-only | `no` | flap | Send OSPF with TTL 255. yes also drops received packets with a lower TTL; tx-only only sends. |
| `rx-buffer` | int, 256 to 65535, or one of auto, normal, large | `auto` | flap | The receive buffer size in bytes. auto sizes it to the interface MTU; normal and large are preset sizes. |
| `tx-length` | int, 256 to 65535 bytes |  | flap | The largest OSPF packet sent, in bytes. The interface MTU when unset. |
| `link-lsa-suppression` | yes or no | `false` | flap | Do not send link LSAs on point-to-point and point-to-multipoint interfaces. OSPF version 3 only. |
| `strict-nonbroadcast` | yes or no | `false` | flap | On NBMA and point-to-multipoint networks, talk only to the listed neighbours. |
| `real-broadcast` | yes or no | `false` | flap | Send to the interface's broadcast address instead of the OSPF multicast group, on broadcast and point-to-point networks, a non-standard workaround. It does nothing on point-to-multipoint or non-broadcast networks. |
| `ptp-netmask` | one of auto, yes, no | `auto` | flap | Whether point-to-point interfaces announce their netmask. For interoperation only; auto follows BIRD's default. |
| `ptp-address` | one of auto, yes, no | `auto` | flap | Whether point-to-point interfaces announce their peer's address as a stub network. For interoperation only; auto follows BIRD's default. |
| `tx-class` | int, 0 to 255 |  | flap | The DS field (DSCP and ECN bits) set on OSPF's packets. |
| `neighbors` | list of text, up to 64 characters, at most 256 |  | flap | Neighbour addresses, each optionally followed by eligible. Required on NBMA and point-to-multipoint networks, and link-local addresses on OSPF version 3. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Timers {#group-timers}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `hello-interval` | int, 1 to 65535 s | `10` | flap | Seconds between hello packets. Neighbours on the link must use the same value. |
| `dead-interval` | int, 2 to 65535 s | `40` | flap | Seconds without a hello before a neighbour is declared dead. Must be above hello-interval, and match on the link. |
| `retransmit-interval` | int, 2 to 65535 s | `5` | flap | Seconds before an unacknowledged update is sent again. |
| `transmit-delay` | int, 1 to 65535 s | `1` | flap | Seconds added to the age of updates sent on this interface, to allow for the time they take to travel. |
| `wait-interval` | int, 2 to 65535 s |  | flap | Seconds to wait before a designated router election. Four times hello-interval when unset. |
| `poll-interval` | int, 1 to 65535 s | `20` | flap | Seconds between hellos to a neighbour that is down, on an NBMA network. |
| `use-bfd` | yes or no | `false` | flap | Run a BFD session to each neighbour for quick failure detection. Changing it restarts what runs it: turning it on for an instance with no BFD session restarts that OSPF instance, and any change where the instance already holds BFD sessions restarts the routing daemon, so every routing session on the box drops and forms again. |

### Authentication {#group-authentication}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `auth` | one of none, simple, keyed-md5, keyed-sha1, hmac-sha1, hmac-sha256, hmac-sha384, hmac-sha512 | `none` | flap | Authentication of OSPF packets: none, simple (version 2 only, and weak), or a cryptographic algorithm named as BIRD names it. |
| `auth-key` | secret |  | flap | The key for auth. Stored as a secret. More keys, for rollover, go in /routing/ospf/auth-key. A secret: shown as a reference, never as its value. |
| `auth-id` | int, 0 to 255 | `1` | flap | The id of the key, sent with each packet. |

### Virtual link {#group-virtual-link}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `vlink-neighbor-id` | IPv4 address |  | flap | Makes this row a virtual link to the router with this id. |
| `vlink-transit-area` | reference to `/routing/ospf/area` |  | flap | The area the virtual link crosses. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `interface` | list of text, up to 256 characters, at most 4096 | The interfaces the routing daemon made from this row. |
| `network-type` | text, up to 256 characters | The network type in use. |
| `area` | text, up to 256 characters | The area the interface is in. |
| `state` | text, up to 256 characters | The interface state, such as DR, BDR, Other, PtP or Down. Can be used as a trigger condition. |
| `priority` | gauge | The priority in use. |
| `cost` | gauge | The cost in use. |
| `ecmp-weight` | gauge | The equal-cost weight in use. |
| `hello-timer` | text, up to 256 characters | Time left until the next hello is sent. |
| `poll-timer` | text, up to 256 characters | Time left until the next poll hello. |
| `wait-timer` | text, up to 256 characters | Time left in the wait before a designated router election. |
| `dead-timer` | text, up to 256 characters | Time left before a silent neighbour is declared dead. |
| `retransmit-timer` | text, up to 256 characters | Time left before updates are retransmitted. |
| `dr-id` | text, up to 256 characters | The designated router's router id. |
| `dr-address` | address | The designated router's address. |
| `bdr-id` | text, up to 256 characters | The backup designated router's router id. |
| `bdr-address` | address | The backup designated router's address. |
| `matched-devices` | list of text, up to 256 characters, at most 4096 | The interfaces the row's names and patterns match now. |

## Actions

### `show-neighbors` {#action-show-neighbors}

Shows the neighbours on this row's interfaces, as /routing/ospf/neighbor.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/ospf/interface` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/routing/ospf/interface` | Stage a new row. |
| `GET` | `/rest/routing/ospf/interface/{selector}` | Read one row. |
| `PATCH` | `/rest/routing/ospf/interface/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/ospf/interface/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/routing/ospf/interface/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/routing/ospf/interface/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/routing/ospf/interface/{selector}/action/show-neighbors` | Run `show-neighbors`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/ospf/interface/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/routing/ospf/interface` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "area": "example"
}
```

`area` names a row of `/routing/ospf/area`, by its key, or its id.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/routing/ospf/interface/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `show-neighbors` {#rest-action-show-neighbors}

Takes no arguments: send no body, or `{}`.


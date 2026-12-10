---
title: "Nexthops"
description: "The kernel's nexthop objects: one gateway, interface or blackhole, or a group of them with weights, that routes point at by name."
object: "/routing/nexthop"
generated: true
---

Path: `/routing/nexthop`

The kernel's nexthop objects: one gateway, interface or blackhole, or a group of them with weights, that routes point at by name. Changing one changes every route through it at once.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Takes the nexthop out of the kernel, which takes the routes that use it with it. |
| `name` | text, up to 64 characters |  | live | **required** The name routes and groups use to refer to this nexthop. A rename keeps its number. |
| `nexthop-id` | int, 1 to 4294967295, or one of auto | `auto` | recreate | The kernel's number for it. auto picks one once and keeps it. A different number makes a new object, so every route through it is written again. |
| `protocol` | int, 1 to 255, or one of static | `static` | live | The origin number the kernel records for it. static is 4, as Flintwall's own routes have. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Single {#group-single}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `gateway` | address |  | live | Where to send traffic. Must be reachable from an address on the box, or on the link when onlink is on. |
| `interface` | text, up to 15 characters |  | live | Send out of this interface. With no gateway it is an interface nexthop. |
| `onlink` | yes or no | `false` | live | Treat the gateway as directly on the link even with no covering prefix. Needs an interface. |
| `blackhole` | yes or no | `false` | live | Silently drop what is sent here. Takes no gateway or interface. |
| `fdb` | yes or no | `false` | recreate | Make a nexthop for a bridge's or VXLAN's forwarding entries, not for routes: a gateway only, with no interface. Changing it makes the object again. |
| `family` | one of auto, ipv4, ipv6 | `auto` | recreate | The family of the nexthop. auto is the gateway's family, or IPv4 with no gateway. An IPv6 route can only use an IPv6 nexthop, so an interface or blackhole nexthop for IPv6 needs ipv6. Changing it makes the object again. |

### Group {#group-group}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `group` | list of reference to `/routing/nexthop`, at most 256 |  | live | Makes this a group: the member nexthops, each one with no group of its own. Nothing else is set on a group. |
| `weight` | list of int, 1 to 65535, at most 256 |  | live | A share of traffic per member, in the same order as group. 1 each if unset. |
| `group-type` | one of mpath, resilient | `mpath` | recreate | mpath hashes each flow over the members. resilient keeps a table of buckets, so a change moves only the flows it has to. The kernel cannot turn one into the other, so a change makes the group again. |
| `buckets` | int, 1 to 65535 | `128` | recreate | How many buckets a resilient group has. The kernel cannot change them in place, so a change makes the group again. |
| `idle-timer` | duration, 0s to 497d2h27m52s950ms | `2m` | live | A resilient group's bucket can move to another member once it has been idle this long. |
| `unbalanced-timer` | duration, 0s to 497d2h27m52s950ms | `0s` | live | A resilient group that stays unbalanced this long moves buckets whether they are idle or not. 0 never forces it. |
| `hw-stats` | yes or no | `false` | live | Ask drivers that can to count each member's packets in hardware too. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `id` | id | The kernel's number for it. |
| `installed` | yes or no | Whether the kernel has it, as asked. |
| `inactive-reason` | text, up to 256 characters | Why it is not in the kernel: disabled, interface-missing, interface-down, no-carrier, member-missing, gateway-unreachable or apply-error. |
| `kind` | text, up to 256 characters | What the kernel has: gateway, interface, blackhole, fdb or group. |
| `kernel-scope` | text, up to 256 characters | The scope the kernel gave it. |
| `kernel-protocol` | gauge | The origin number the kernel has for it. |
| `flags` | list of text, up to 256 characters, at most 4096 | Flags from the kernel: dead, linkdown, onlink, offload or trap. |
| `members` | list of text, up to 256 characters, at most 4096 | A group's members as the kernel has them, each with its weight. |
| `member-packets` | list of text, up to 256 characters, at most 4096 | Packets sent through each member, from the kernel's group statistics. |
| `resilient-buckets` | gauge | A resilient group's buckets, as the kernel has them. |
| `resilient-idle-timer` | text, up to 256 characters | The idle timer the kernel has for a resilient group. |
| `resilient-unbalanced-timer` | text, up to 256 characters | The unbalanced timer the kernel has for a resilient group. |
| `unbalanced-time` | text, up to 256 characters | How long a resilient group has been unbalanced. 0 when it is not. |
| `hw-stats-used` | yes or no | Whether a driver counts this group's packets in hardware. |
| `used-by` | list of text, up to 256 characters, at most 4096 | The routes and groups that use it. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/nexthop` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/routing/nexthop` | Stage a new row. |
| `GET` | `/rest/routing/nexthop/{selector}` | Read one row. |
| `PATCH` | `/rest/routing/nexthop/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/nexthop/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/routing/nexthop/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/routing/nexthop/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/nexthop/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/routing/nexthop/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/routing/nexthop` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "gateway": "192.0.2.1"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/routing/nexthop/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


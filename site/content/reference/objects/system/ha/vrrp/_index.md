---
title: "VRRP instances"
description: "One VRRPv3 virtual router per interface and family."
object: "/system/ha/vrrp"
generated: true
---

Path: `/system/ha/vrrp`

One VRRPv3 virtual router per interface and family. Every instance is in one sync group, so the box fails over as a whole.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 32 characters |  | live | **required** The instance's name, for display. keepalived sees it as fw_\<row id>. |
| `interface` | text, up to 15 characters |  | restart | **required** The interface the instance sends VRRP adverts on and holds its virtual addresses on. Its loss faults the group, so it is tracked implicitly. |
| `virtual-router-id` | int, 1 to 255 |  | flap | **required** The virtual router id, 1 to 255. It must be the same on both boxes and unique on the segment. |
| `priority` | int, 1 to 254 | `100` | flap | This box's VRRP priority, 1 to 254. The box with the higher priority is preferred as active. Different on each box. Stays on this box and isn't sent to an HA peer. |
| `preempt` | yes or no | `false` | flap | Take the active role back from a lower-priority active box. Off by default: failing back is then a deliberate failover. |
| `preempt-delay` | int, 0 to 1000 s | `300` | flap | Seconds to wait before preempting, with preempt on. Preemption also waits for takeover-ready. |
| `advert-interval` | duration, 10ms to 40s950ms | `1s` | flap | How often the active box sends adverts, a multiple of 10 ms. It is sent in centiseconds on the wire. |
| `virtual-address` | list of prefix, no repeats, at most 20 |  | flap | **required** The VIPs, one family. On IPv6 the first is link-local, the address hosts use as their router. |
| `virtual-address-extra` | list of prefix, no repeats, at most 1024 |  | flap | More virtual addresses, not listed in the advert, which keeps the advert small. They move with the instance. |
| `sync-group` | text, up to 32 characters | `flintwall` | flap | The name of the sync group, which makes the instances change state together. Every instance must have the same one. |
| `lower-prio-no-advert` | yes or no | `false` | flap | Do not answer an advert from a lower-priority box with one of ours. |
| `higher-prio-send-advert` | yes or no | `true` | flap | Send an advert on hearing a higher priority, before going to backup. On, so the active hears the box giving up the VIPs and announces itself to the hosts that last heard that box answer (with garp-lower-prio-repeat). |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Unicast {#group-unicast}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `unicast-source` | address |  | flap | This box's own address on interface, which unicast adverts are sent from. Different on each box. Stays on this box and isn't sent to an HA peer. |
| `unicast-peer` | list of address, no repeats, at most 8 |  | flap | Send adverts to these addresses, the peer's on interface, instead of multicasting them. Stays on this box and isn't sent to an HA peer. |
| `unicast-min-ttl` | int, 0 to 255 |  | flap | Drop adverts from a unicast peer that arrive with a TTL lower than this. |
| `unicast-max-ttl` | int, 0 to 255 |  | flap | Drop adverts from a unicast peer that arrive with a TTL higher than this. |
| `unicast-ttl` | int, 1 to 255 |  | flap | The TTL (hop limit) of unicast adverts this box sends. |
| `unicast-fault-no-peer` | yes or no | `false` | flap | Put the instance into FAULT while there is no unicast peer configured. |
| `check-unicast-src` | yes or no | `true` | flap | Drop unicast adverts from any address that is not in unicast-peer. |

### Virtual MAC {#group-virtual-mac}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `use-vmac` | yes or no | `false` | restart | The virtual MAC VRRP defines (00-00-5E-00-01-VRID for IPv4, 00-00-5E-00-02-VRID for IPv6), on a macvlan named fwv\<vrid>-4 or -6 that carries the virtual addresses. Hosts then keep their neighbour entry for the gateway across a failover. The macvlan is in the zones its interface is in. Needs a restart of the instance. |
| `vmac-xmit-base` | yes or no | `false` | restart | With use-vmac: send and receive adverts on the parent interface, not the macvlan. |

### Tracking {#group-tracking}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `track-interface` | list of text, up to 15 characters, no repeats, at most 32 |  | flap | Interfaces whose failure puts the whole group into FAULT. |
| `track-check` | list of reference to `/routing/check`, no repeats, at most 32 |  | live | /routing/check rows whose failure makes this box give up the active role, judged by track-check-mode. |
| `track-check-mode` | one of relative, absolute | `relative` | live | relative: fail over only when the peer's check is up or not-applicable. absolute: on any local failure. |

### Events {#group-events}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `notify-event` | list of one of master, backup, fault, stop, priority-change, no repeats, at most 5 | `["master","backup","fault","stop"]` | live | Which state changes are reported to addons and written to the log. |
| `notify-log-level` | one of debug, info, warning, error | `warning` | live | The level those changes are logged at. |

### GARP {#group-garp}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `garp-delay` | int, 0 to 1000 s | `5` | flap | Seconds after MASTER before the second batch of gratuitous ARPs and NAs. 0 is off. |
| `garp-repeat` | int, 1 to 100 | `5` | flap | How many gratuitous ARPs and unsolicited NAs are in each batch. |
| `garp-refresh` | int, 0 to 86400 s | `0` | flap | Seconds between further batches while this box is active. 0 is off. |
| `garp-refresh-repeat` | int, 1 to 100 | `1` | flap | How many are in each further batch. |
| `garp-interval` | duration, 0s to 1s | `0s` | flap | The gap between gratuitous ARPs in a batch. 0 sends them back to back. |
| `na-interval` | duration, 0s to 1s | `0s` | flap | The gap between unsolicited IPv6 neighbour advertisements in a batch. 0 sends them back to back. |
| `garp-lower-prio-delay` | int, 0 to 1000 s | `5` | flap | Seconds after hearing an advert of lower priority before the second batch of gratuitous ARPs and NAs. 0 is off. |
| `garp-lower-prio-repeat` | int, 0 to 100 | `5` | flap | How many gratuitous ARPs and NAs the active sends when it hears an advert of lower priority, which is how the hosts learn it is the router again after a split heals. 0 is off. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | init, backup, master, fault, stop or deleted, from keepalived's FIFO, or not-running when keepalived has no such instance. Can be used as a trigger condition. |
| `effective-priority` | gauge | The priority keepalived is using now, which a failed check or interface can lower. Can be used as a trigger condition. |
| `vip` | list of text, up to 1024 characters | Each virtual address, with whether it is on the interface now, its flags (such as tentative or dadfailed) and when it last moved, read from the kernel. Can be used as a trigger condition. |
| `last-transition` | text, up to 4096 characters | When and why the instance last changed state. Can be used as a trigger condition. |
| `fault-reason` | text, up to 4096 characters | Which interface or check put it into FAULT. Can be used as a trigger condition. |
| `transitions` | counter | How many times the instance changed state since boot. Can be used as a trigger condition. |
| `vmac-interface` | text, up to 4096 characters | The macvlan keepalived made and its virtual MAC, when use-vmac is on. Can be used as a trigger condition. |
| `vmac-group` | text, up to 4096 characters | Whether this box holds the VRRP group on the parent of the virtual-MAC interface: joined, or why it can't be. Shown when use-vmac is on. Can be used as a trigger condition. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/ha/vrrp` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/ha/vrrp` | Stage a new row. |
| `GET` | `/rest/system/ha/vrrp/{selector}` | Read one row. |
| `PATCH` | `/rest/system/ha/vrrp/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/ha/vrrp/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/ha/vrrp/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/ha/vrrp/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/ha/vrrp/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/system/ha/vrrp/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/ha/vrrp` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "interface": "eth0",
  "virtual-router-id": 1,
  "virtual-address": ["2001:db8::1/64"]
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/ha/vrrp/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


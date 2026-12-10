---
title: "Routing daemon"
description: "Settings of the BIRD routing daemon, shared by every BGP, OSPF, BFD and RPKI protocol."
object: "/routing/bird"
generated: true
---

Path: `/routing/bird`

Settings of the BIRD routing daemon, shared by every BGP, OSPF, BFD and RPKI protocol. BIRD runs only while one of those is configured.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `router-id` | IPv4 address, or one of auto | `auto` | flap | The default router id for every protocol. auto is a loopback's IPv4 /32, or a random value made once and kept, never a PPP or DHCP address. Each box of an HA pair keeps its own. Stays on this box and isn't sent to an HA peer. |
| `hostname` | text, up to 64 characters | `flintwall` | flap | The name BIRD sends when a peer has advertise-hostname on. It is never the system's name by default, so the real name stays off WAN ports. Each box of an HA pair keeps its own. Stays on this box and isn't sent to an HA peer. |
| `debug` | list of one of states, routes, filters, interfaces, events, packets, no repeats, at most 6 |  | live | What every protocol logs, in the bgp, ospf, bfd and rpki log topics. Verbose settings such as packets can fill the log. |
| `rov` | yes or no | `true` | live | Once an RPKI cache or a static ROA is configured, reject RPKI-invalid routes on eBGP import. Off stops this for the whole box, with a warning, and keeps the caches and ROAs. |

### Threads {#group-threads}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `threads` | int, 1 to 64 | `1` | restart | How many worker threads BIRD uses. One is enough for typical tables; more showed no gain in memory tests. Changing it restarts BIRD. |
| `thread-max-latency` | duration, 1ms to 1h |  | restart | The longest a BIRD worker may run before yielding. BIRD's own default when unset. Changing it restarts BIRD. |
| `thread-min-time` | duration, 1ms to 1h |  | restart | The shortest time a BIRD worker keeps a task before it may be rescheduled. BIRD's own default when unset. Changing it restarts BIRD. |
| `thread-max-time` | duration, 1ms to 1h |  | restart | The longest time a BIRD worker keeps a task before it must be rescheduled. BIRD's own default when unset. Changing it restarts BIRD. |
| `thread-wakeup-time` | duration, 1ms to 1h |  | restart | How long an idle BIRD worker waits before it wakes to look for work. BIRD's own default when unset. Changing it restarts BIRD. |

### BFD {#group-bfd}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `bfd-accept` | list of one of ipv4, ipv6, direct, multihop, no repeats, at most 4 |  | flap | Which incoming BFD sessions BIRD accepts: by family (ipv4, ipv6) or kind (direct, multihop). All when unset. |
| `bfd-strict-bind` | yes or no | `false` | flap | Use one BFD socket per interface, bound to that interface's address, rather than one shared socket. |
| `bfd-zero-udp6-checksum-rx` | yes or no | `false` | flap | Accept IPv6 BFD packets whose UDP checksum is zero, which some peers send. |

### Restarts {#group-restarts}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `graceful-restart-wait` | int, 1 to 3600 s | `240` | restart | Seconds BIRD waits for its sessions to come back after a graceful restart, and how long the core keeps BIRD's routes in the kernel after BIRD died before it removes them. Changing it restarts BIRD. |
| `graceful-shutdown-wait` | duration, 0s to 1h | `30s` | live | Before a planned reboot or BIRD restart, or a planned HA failover or maintenance hold that closes active-only BGP peers, how long routes are announced with the GRACEFUL_SHUTDOWN community before sessions close, so neighbours can move traffic away. During an HA hold the virtual addresses stay on this box for the wait. |

### Watchdog {#group-watchdog}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `watchdog-warning` | duration, 0s to 1h | `5s` | restart | A BIRD main loop that takes longer than this is logged as a warning. 0 turns it off. |
| `watchdog-timeout` | duration, 0s to 1h | `1m` | restart | BIRD aborts when its main loop is stuck this long, so the core restarts it instead of it holding stale sessions. 0 turns it off. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | running, stopped, not needed, restarting, or failed with BIRD's own reason. Can be used as a trigger condition. |
| `version` | text, up to 256 characters | The BIRD version. |
| `uptime` | timespan | How long BIRD has been running. Left out while it is not running. |
| `last-reconfiguration` | time | When BIRD last loaded a new configuration. |
| `router-id-actual` | text, up to 256 characters | The router id BIRD is using. |
| `router-id-source` | text, up to 256 characters | Where the router id came from when it is auto: configured, loopback or generated. |
| `restarts` | counter | Unexpected BIRD exits since the core started. Each one is followed by a restart with its routes kept. |
| `memory-tables` | gauge | Bytes BIRD uses for routing tables. |
| `memory-attributes` | gauge | Bytes BIRD uses for route attributes, about half of its memory with full tables. |
| `memory-protocols` | gauge | Bytes BIRD uses for protocols. |
| `memory-total` | gauge | Bytes BIRD uses in all. |
| `config-check` | text, up to 256 characters | The result of checking the running config with BIRD's own syntax check. |

## Actions

### `show-config` {#action-show-config}

Shows the generated BIRD config, with secrets masked. It holds every peer, area and filter, so it needs read on /routing as a whole.

### `configure-check` {#action-configure-check}

Checks what the candidate config would generate with BIRD's own syntax check.

### `graceful-restart` {#action-graceful-restart}

Restarts BIRD gracefully, keeping its routes in the kernel while it comes back.

### `restart` {#action-restart}

Announces a graceful shutdown to neighbours, then restarts BIRD.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/bird` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/routing/bird` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/bird` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/routing/bird/status` | Read the live status. |
| `POST` | `/rest/routing/bird/action/show-config` | Run `show-config`. |
| `POST` | `/rest/routing/bird/action/configure-check` | Run `configure-check`. |
| `POST` | `/rest/routing/bird/action/graceful-restart` | Run `graceful-restart`. |
| `POST` | `/rest/routing/bird/action/restart` | Run `restart`. |

### Changing a row

`PATCH /rest/routing/bird` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `show-config` {#rest-action-show-config}

Takes no arguments: send no body, or `{}`.

#### `configure-check` {#rest-action-configure-check}

Takes no arguments: send no body, or `{}`.

#### `graceful-restart` {#rest-action-graceful-restart}

Takes no arguments: send no body, or `{}`.

#### `restart` {#rest-action-restart}

Takes no arguments: send no body, or `{}`.


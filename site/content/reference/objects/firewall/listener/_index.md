---
title: "Listening sockets"
description: "Every TCP socket listening and every UDP socket bound, read from the kernel, with the zones whose input policy lets traffic reach it."
object: "/firewall/listener"
generated: true
---

Path: `/firewall/listener`

Every TCP socket listening and every UDP socket bound, read from the kernel, with the zones whose input policy lets traffic reach it. Filter with ?exposure=.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `name` | text, up to 256 characters | Protocol, address and port: tcp 0.0.0.0:22. |
| `protocol` | text, up to 256 characters | tcp or udp. |
| `address` | address | The bound address. 0.0.0.0 and :: are every address. |
| `port` | gauge | The bound port. |
| `family` | text, up to 256 characters | ipv4, ipv6, or both for an IPv6 wildcard socket that also takes IPv4 as v4-mapped. |
| `scope` | text, up to 256 characters | loopback (only the box itself), address (one address, reachable through any interface of the box) or wildcard (every address). |
| `process` | text, up to 256 characters | The process holding the socket, if one could be found. |
| `pid` | id | Its process id. Left out when none was found. |
| `user-id` | id | The numeric id of the user that owns the socket. |
| `address-zone` | text, up to 256 characters | The zone of the interface that holds the bound address, if there is one. |
| `exposed-to` | list of text, up to 256 characters, at most 4096 | Zones that are not management zones, whose input policy lets traffic reach this socket: an accepting rule or default. Empty for loopback. |
| `management-to` | list of text, up to 256 characters, at most 4096 | Zones reaching it as management: a zone with role=management, or the management services of any zone. |
| `exposure` | text, up to 256 characters | exposed (some zone in exposed-to), management (only management-to), or none. |
| `ephemeral` | yes or no | The port is in the kernel's client range (ip_local_port_range): a client's socket more than a service. fw-update leaves UDP ones out of its trial check. |
| `detail` | list of text, up to 256 characters, at most 4096 | One line for each zone that reaches it, with the rule or the row that let it in. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/listener` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/firewall/listener/{selector}` | Read one row, selected by its `name`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/firewall/listener/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.


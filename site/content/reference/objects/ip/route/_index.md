---
title: "IPv4 routes"
description: "Static IPv4 routes: print lists these rows, and print kernel lists the kernel's IPv4 routes of every origin (connected, dynamic, managed and external as well)."
object: "/ip/route"
generated: true
---

Path: `/ip/route`

Static IPv4 routes: print lists these rows, and print kernel lists the kernel's IPv4 routes of every origin (connected, dynamic, managed and external as well). A WireGuard peer's allowed addresses never add a route.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Removes the route from the kernel. It stays in the config. |
| `dst-address` | IPv4 prefix |  | flap | **required** The destination prefix, an IPv4 one. Editing it removes the route and adds a new one. |
| `gateway` | list of gateway address or interface, at most 64 |  | live | Where to send: an address, an interface, or address%interface. More than one makes a multipath route. An IPv6 link-local address needs %interface. |
| `type` | one of unicast, blackhole, unreachable, prohibit | `unicast` | flap | unicast sends to the gateway; blackhole drops silently, unreachable and prohibit drop with an ICMP error. Any type other than unicast takes no gateway. |
| `distance` | int, 1 to 255 | `1` | flap | The route's preference: the lowest wins. The kernel metric is distance times 1000, so changing it deletes the route and adds it again. |
| `routing-table` | reference to `/routing/table`, or one of main, local, default | `main` | flap | The table the route goes in: a name from /routing/table, or main. |
| `vrf` | text, up to 32 characters |  | flap | The VRF the route belongs to. Anything other than main is refused until VRFs exist. |
| `ha-role` | one of any, active, standby | `any` | live | On an HA pair, active or standby installs the route on that role's box only, and holds it otherwise. For example a WireGuard route with pref-src set to the shared address, or a standby's default route via a LAN shared address. |
| `pref-src` | text, up to 80 characters |  | live | The source address for traffic this box originates on the route. A local address, which the route waits for, or interface@pool: that interface's address from that IPv6 pool, followed with no commit. |
| `onlink` | yes or no | `false` | live | Treat the gateway as directly attached even with no covering prefix. Needs an interface. |
| `weight` | list of int, 1 to 256, at most 64 |  | live | A share of traffic per gateway, for a multipath route, in the same order. 1 each if unset. |
| `tos` | int, 0 to 255 | `0` | flap | Match only packets with this DS field. Part of the kernel's key for the route. The two ECN bits must be 0. |
| `nexthop-group` | reference to `/routing/nexthop` |  | live | Send by this /routing/nexthop, one or a group, in place of gateway. A change to the nexthop changes the route with no write to it. An IPv6 route needs an IPv6 nexthop, or a group of them. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Recursion {#group-recursion}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `scope` | int, 0 to 255 | `30` | live | This route's rank when other routes resolve their gateways through it. Not the kernel's scope. |
| `target-scope` | int, 0 to 255 | `10` | live | The highest-ranked route that may resolve this route's gateway. |

### Metrics {#group-metrics}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `mtu` | int, 68 to 65535 bytes |  | live | The path MTU for this route, in bytes. |
| `advmss` | int, 64 to 65535 bytes |  | live | The TCP MSS advertised for connections on this route, in bytes. Local TCP only: forwarded traffic is clamped by the firewall. |
| `kernel-scope` | int, 0 to 255, or one of auto, global, site, link, host | `auto` | flap | The kernel's scope for the route, as a name or number. auto is link with no gateway and global otherwise. |
| `mtu-lock` | yes or no | `false` | live | Stop path MTU discovery changing mtu. |
| `hoplimit` | int, 1 to 255 |  | live | The hop limit or TTL of this box's own packets on the route. |
| `window` | int, 1 to 2147483647 bytes |  | live | The largest TCP window to advertise on the route. Local TCP only. |
| `cwnd` | int, 1 to 2147483647 packets |  | live | A cap on the TCP congestion window. Local TCP only, and takes effect only with a lock, which is not a setting. |
| `initcwnd` | int, 1 to 2147483647 packets |  | live | The initial TCP congestion window, in segments. Local TCP only. |
| `initrwnd` | int, 1 to 2147483647 packets |  | live | The initial TCP receive window, in segments. Local TCP only. |
| `ssthresh` | int, 1 to 2147483647 packets |  | live | The initial TCP slow start threshold. Local TCP only. |
| `rtt` | duration, 1ms to 1h |  | live | The initial TCP round-trip time estimate. Local TCP only. |
| `rttvar` | duration, 1ms to 1h |  | live | The initial TCP round-trip variance estimate. Local TCP only. |
| `rto-min` | duration, 1ms to 1h |  | live | The shortest TCP retransmit timeout. Local TCP only. |
| `reordering` | int, 1 to 2147483647 packets |  | live | How much reordering TCP tolerates before it counts a loss. Local TCP only. |
| `quickack` | yes or no |  | live | Turn delayed TCP acknowledgements off. Local TCP only. |
| `congctl` | text, up to 16 characters |  | live | The TCP congestion control algorithm, which must be loaded. Local TCP only. |
| `fastopen-no-cookie` | yes or no |  | live | Allow TCP Fast Open with no cookie. Local TCP only. |
| `ecn` | yes or no |  | live | Turn ECN for TCP on or off. Local TCP only. |
| `realm` | text, up to 11 characters |  | live | The destination realm, or source/destination, for traffic classification. |

### Checks {#group-checks}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `check-gateway` | one of none, icmp, arp, bfd | `none` | live | Probe the route's gateway, as written, with ICMP every 10 seconds (a recursive route's gateway is probed at its own address, not at the immediate one it resolves to): two failures withdraw the route and one success restores it. arp and bfd are refused: nothing reads them yet. |
| `check` | reference to `/routing/check` |  | live | A /routing/check that controls the route: while it is down, the route is out of the kernel, whatever its type. |
| `check-mode` | one of all, any | `all` | live | With check and check-gateway both set: all needs both to be up, any needs either. |
| `if-all-checks-down` | one of withdraw, keep | `withdraw` | live | What to do when every check-driven route to this destination in this table has its checks down. withdraw removes them all, which fails closed. keep leaves this one in, for probe targets that fail while the links work. |
| `flush-on-withdraw` | yes or no | `true` | live | When a check withdraws this route, end the connections NATed to the address of the interface it went out by, so they reconnect by the next way out. Connections NATed to an address in a BGP-announced block or routed prefix, which can fail over unchanged, are left. Set here, it overrides the check's own setting. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `origin` | text, up to 256 characters | What produced the route, from the kernel's protocol number: connected, static, ppp, dhcp, slaac, addon, ospf, bgp, managed, boot (the management port's default the boot set, with management-from=boot) or external. |
| `dynamic` | yes or no | Whether the route was made by something other than a static row. |
| `active` | yes or no | Whether the route is in the kernel and has the lowest metric for its destination. Can be used as a trigger condition. |
| `installed` | yes or no | Whether the route is in the kernel at all. A default route with a higher metric is installed but not active. |
| `inactive-reason` | text, up to 256 characters | Why the route is not in the kernel: disabled, interface-missing, interface-down, no-carrier, gateway-unresolved, recursion-limit, pref-src-not-local, pref-src-waiting-for-pool, check-failed, filtered, higher-metric, boot-route (the management port's default the boot set beats it: set management-from=config in /ip/settings) or apply-error. |
| `table` | text, up to 256 characters | The name of the table the route is in. |
| `distance` | gauge | The distance, worked out from the kernel metric. |
| `metric` | gauge | The kernel's metric for the route. |
| `immediate-gw` | text, up to 256 characters | The gateway the kernel has for the route: for a row whose route the kernel holds as one with other rows' (the same table, destination and metric), the row's own first gateway. |
| `immediate-interface` | text, up to 256 characters | The interface the kernel has for the route: for a row that shares its kernel route with other rows, the interface of the row's own first next hop. |
| `hop-interfaces` | list of text, up to 256 characters, at most 4096 | The interface of every next hop, each once, in the kernel's order. For one next hop it is the immediate interface alone. For a row that shares its kernel route with other rows, only the row's own next hops. |
| `local-address` | address | The preferred source address the kernel has for the route. |
| `recursion-chain` | list of text, up to 256 characters, at most 4096 | The routes used to resolve the gateway, in order. |
| `kernel-scope` | text, up to 256 characters | The kernel's scope for the route. |
| `next-hops` | list of text, up to 256 characters, at most 4096 | Each next hop, with its weight and flags. For a row that shares its kernel route with other rows, only the row's own next hops; the others are in shared-next-hops. |
| `shared-next-hops` | list of text, up to 256 characters, at most 4096 | The other rows' next hops that the kernel holds in the same route as this row's (the same table, destination and metric), so traffic is spread across both, with weight and flags. Empty when the route is the row's alone. |
| `ecmp` | yes or no | Whether the route has more than one next hop: of the row's own, for a row that shares its kernel route with other rows. |
| `flags` | list of text, up to 256 characters, at most 4096 | Flags from the kernel: dead, onlink, linkdown or offload. |
| `check-state` | state | The state of the controlling check: up, down, unknown while it has not yet answered or failed enough to say, or none when the route has no check. |
| `check-latency` | text, up to 256 characters | The controlling check's latest reply time. |
| `check-detail` | text, up to 256 characters | Why the controlling check is in its state: with several targets, how many are failing and passing against its down-when and up-when; with one, its last error while it is down. |
| `flushed-connections` | gauge | With flush-on-withdraw: how many connections the last withdrawal ended. |
| `last-flush` | text, up to 256 characters | With flush-on-withdraw: when the last withdrawal flushed, the addresses it flushed for, and any error. |
| `flush-state` | state | With flush-on-withdraw: none, running, running with another queued, done or failed. A flush runs after the commit that withdrew the route, one at a time per route. A withdrawal during a run gets a run of its own after it. |
| `flush-progress` | text, up to 256 characters | While a flush runs: how many connections it has looked at out of those to look at, and how many it has ended. |
| `bird-attributes` | text, up to 256 characters | For BGP and OSPF routes only: the routing daemon's attributes for the route. |
| `bgp-peer` | text, up to 256 characters | For BGP routes only: the peer it came from. |
| `ospf-metric1` | text, up to 256 characters | For OSPF routes only: the type 1 external metric. |
| `ospf-metric2` | text, up to 256 characters | For OSPF routes only: the type 2 external metric. |
| `ospf-tag` | text, up to 256 characters | For OSPF routes only: the route tag. |
| `ospf-router-id` | text, up to 256 characters | For OSPF routes only: the router that announced it. |
| `age` | timespan | How long the routing daemon has had the route. Only for its routes, as the kernel keeps no such time. |
| `owner` | text, up to 256 characters | What produced the route: static for a row of the configuration, or the name of what published it, such as /ip/dhcp-client eth1 for a lease. |

## Actions

### `lookup` {#action-lookup}

Asks the kernel which route a packet would use, and which rule picked it.

Arguments:

### General {#group-general-lookup}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `destination` | address |  | live | **required** The destination address to look up. |

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `source` | address |  | live | Look up as if the packet came from this source address. |
| `mark` | int, 0 to 4294967295 |  | live | Look up as if the packet carried this firewall mark. |
| `interface` | text, up to 15 characters |  | live | Look up as if the packet arrived on this interface. Needs a source. |
| `uid` | int, 0 to 4294967295 |  | live | Look up as if the packet came from a local socket of this user. |

### `explain` {#action-explain}

Explains why a route is not active, with its recursion chain and the candidate routes.

### `reapply` {#action-reapply}

Writes this route to the kernel again, and reports the kernel's answer.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `W-MGMT-1` | this default route leaves by {interface}, in zone {zone}, which grants management, and has a check, and it is the only {family} default in its table: while the check is down a management client beyond the gateway has no route back to this box. Add a second default route, or set if-all-checks-down=keep on this one |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/route` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/route` | Stage a new row. |
| `GET` | `/rest/ip/route/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/route/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/route/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/route/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ip/route/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ip/route/{selector}/action/lookup` | Run `lookup`. |
| `POST` | `/rest/ip/route/{selector}/action/explain` | Run `explain`. |
| `POST` | `/rest/ip/route/{selector}/action/reapply` | Run `reapply`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/route/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/ip/route` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "dst-address": "192.0.2.0/24",
  "gateway": ["192.0.2.1"]
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/route/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "vrf": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `lookup` {#rest-action-lookup}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "destination": "2001:db8::1"
}
```

#### `explain` {#rest-action-explain}

Takes no arguments: send no body, or `{}`.

#### `reapply` {#rest-action-reapply}

Takes no arguments: send no body, or `{}`.


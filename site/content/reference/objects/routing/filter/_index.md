---
title: "Route filters"
description: "Route policy chains: ordered rows, each with matches, settings and an action, compiled to a BIRD function per chain and family."
object: "/routing/filter"
generated: true
---

Path: `/routing/filter`

Route policy chains: ordered rows, each with matches, settings and an action, compiled to a BIRD function per chain and family. Rows with the same chain name run in order.

Any number of rows, in an order that matters.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `chain` | text, up to 64 characters |  | live | **required** The chain this row belongs to. Rows with the same chain run in order, top to bottom. |
| `default-action` | one of accept, reject | `reject` | live | What happens to a route that reaches the end of the chain without being accepted or rejected: reject by default, which fails closed. Set once per chain. |
| `action` | one of accept, reject, continue, jump, return, raw | `accept` | live | What the row does when it matches: accept or reject the route, continue to the next row, jump to another chain, return from this chain, or raw to run the row's raw text. |
| `jump-target` | text, up to 64 characters |  | live | The chain that a jump action calls. |
| `raw` | text, up to 8192 characters |  | live | Raw BIRD filter statements, checked only by BIRD's own syntax check. Marked everywhere as raw because Flintwall cannot vouch for them. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Match {#group-match}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `match-prefix` | list of text, up to 64 characters, at most 4096 |  | live | Match routes for these prefixes, each optionally with {low,high} for a range of lengths, + for it and longer, or - for it and shorter. |
| `match-prefix-list` | list of text, up to 64 characters, at most 64 |  | live | Match routes whose prefix is in any of these /routing/prefix-list lists. |
| `match-prefix-length` | text, up to 23 characters |  | live | Match routes whose prefix length is this number or within this range, such as 8-24. |
| `match-as-path` | text, up to 256 characters |  | live | Match the AS path against a pattern in the supported regex subset. Anything else is an error, never a different match. |
| `match-as-path-mask` | text, up to 256 characters |  | live | Match the AS path against a BIRD mask, written between [= and =]. |
| `match-as-path-list` | list of text, up to 64 characters, at most 64 |  | live | Match the AS path against any pattern in these /routing/as-path-list lists. |
| `match-as-path-length` | text, up to 23 characters |  | live | Match routes whose AS path has this number of ASes, or within this range. |
| `match-first-as` | list of int, 1 to 4294967295, at most 256 |  | live | Match routes whose path starts with any of these AS numbers, the neighbour's AS. |
| `match-origin-as` | list of int, 1 to 4294967295, at most 256 |  | live | Match routes whose path ends with any of these AS numbers, the originating AS. |
| `match-community` | list of text, up to 32 characters, at most 256 |  | live | Match routes carrying these standard communities, as a:b with * for any half. See match-community-mode. |
| `match-large-community` | list of text, up to 40 characters, at most 256 |  | live | Match routes carrying these large communities, as a:b:c with * for any part. See match-community-mode. |
| `match-ext-community` | list of text, up to 64 characters, at most 256 |  | live | Match routes carrying these extended communities, as kind:a:b. See match-community-mode. |
| `match-community-list` | list of text, up to 64 characters, at most 64 |  | live | Match routes carrying communities from these /routing/community-list lists. |
| `match-community-mode` | one of any, all, exact | `any` | live | Whether a route must carry any of the listed communities, all of them, or exactly them. The same for large and extended communities. |
| `match-next-hop` | list of text, up to 64 characters, at most 256 |  | live | Match routes whose BGP next hop is one of these addresses or prefixes. |
| `match-gateway` | list of text, up to 64 characters, at most 256 |  | live | Match routes whose resolved next hop, the gateway, is one of these addresses or prefixes. |
| `match-origin` | one of igp, egp, incomplete |  | live | Match the BGP origin attribute: igp, egp or incomplete. |
| `match-local-pref` | text, up to 23 characters |  | live | Match routes with this LOCAL_PREF, or within this range. |
| `match-med` | text, up to 23 characters |  | live | Match routes with this MED, or within this range. |
| `match-protocol` | list of one of bgp, ospf, ospf-ia, ospf-ext1, ospf-ext2, static, connected, no repeats, at most 7 |  | live | Match routes by where BIRD learned them, such as bgp, ospf or static. |
| `match-kernel-origin` | list of one of static, ppp, dhcp, slaac, addon, no repeats, at most 5 |  | live | Match routes by which Flintwall writer put them in the kernel: static, ppp, dhcp, slaac or addon. |
| `match-route-type` | one of unicast, blackhole, unreachable, prohibit |  | live | Match routes of this type: unicast, blackhole, unreachable or prohibit. |
| `match-interface` | list of text, up to 15 characters, at most 64 |  | live | Match routes that leave through one of these interfaces. |
| `match-peer` | list of text, up to 64 characters, at most 64 |  | live | Match routes learned from one of these /routing/bgp/peer peers. |
| `match-ospf-metric` | text, up to 23 characters |  | live | Match OSPF external routes with this type 1 or type 2 metric, or within this range. |
| `match-ospf-tag` | int, 0 to 4294967295 |  | live | Match OSPF routes with this tag. |
| `match-rpki` | one of valid, invalid, unknown |  | live | Match the RPKI validation state of the route (valid, invalid or unknown), checked against every /routing/rpki cache. |
| `match-tag` | int, 0 to 4294967295 |  | live | Match routes carrying this tag, as set earlier by set-tag. |
| `match-invert` | yes or no | `false` | live | Make the row match exactly when its matches do not. |

### Set {#group-set}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `set-local-pref` | int, 0 to 4294967295 |  | live | Set the LOCAL_PREF. A higher value wins best-path selection. |
| `set-med` | int, 0 to 4294967295 |  | live | Set the MED. A lower value is preferred by the neighbour. |
| `set-prepend` | int, 1 to 16 |  | live | Add this box's own AS to the path this many times, to make the route less preferred. Export only. |
| `set-prepend-as` | list of int, 1 to 4294967295, at most 256 |  | live | Prepend these AS numbers to the path, in order. |
| `set-path-delete` | list of int, 1 to 4294967295, at most 256 |  | live | Remove these AS numbers from the path. |
| `add-community` | list of text, up to 32 characters, at most 256 |  | live | Add these standard communities. |
| `remove-community` | list of text, up to 32 characters, at most 256 |  | live | Remove these standard communities, with * for any half. |
| `set-community` | list of text, up to 32 characters, at most 256 |  | live | Replace all standard communities with these. An empty list clears them. |
| `add-large-community` | list of text, up to 40 characters, at most 256 |  | live | Add these large communities. |
| `remove-large-community` | list of text, up to 40 characters, at most 256 |  | live | Remove these large communities, with * for any part. |
| `set-large-community` | list of text, up to 40 characters, at most 256 |  | live | Replace all large communities with these. |
| `add-ext-community` | list of text, up to 64 characters, at most 256 |  | live | Add these extended communities. |
| `remove-ext-community` | list of text, up to 64 characters, at most 256 |  | live | Remove these extended communities, with * for any value. |
| `set-ext-community` | list of text, up to 64 characters, at most 256 |  | live | Replace all extended communities with these. |
| `remove-community-list` | list of text, up to 64 characters, at most 64 |  | live | Remove every community held in these /routing/community-list lists. |
| `set-next-hop` | address |  | live | Set the next hop: the BGP next hop on export, the gateway on import. |
| `set-pref-src` | address |  | live | Set the source address the kernel uses for traffic on the route. Must be an address on the box. |
| `set-distance` | int, 1 to 255 |  | live | Set the route's preference and kernel metric together, as the shared distance model does. Import only. |
| `set-origin` | one of igp, egp, incomplete |  | live | Set the BGP origin attribute. |
| `set-weight` | int, 1 to 256 |  | live | Set this path's share of traffic when the table has multipath on. |
| `set-route-type` | one of blackhole, unreachable, prohibit |  | live | Make the route a blackhole, unreachable or prohibit route. Used for a remotely triggered blackhole, chosen by community on import. |
| `set-tag` | int, 0 to 4294967295 |  | live | Attach a tag to the route, for a later chain to match with match-tag. |
| `set-ospf-metric1` | int, 1 to 16777215 |  | live | Set the OSPF type 1 external metric. |
| `set-ospf-metric2` | int, 1 to 16777215 |  | live | Set the OSPF type 2 external metric. |
| `set-ospf-tag` | int, 0 to 4294967295 |  | live | Set the OSPF route tag. |

### Kernel {#group-kernel}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `set-mtu` | int, 68 to 65535 bytes |  | live | Set the path MTU the kernel uses for the route, in bytes. |
| `set-advmss` | int, 64 to 65535 bytes |  | live | Set the advertised TCP MSS for connections on the route, in bytes. |
| `set-window` | int, 1 to 2147483647 bytes |  | live | Set the largest TCP window for connections on the route. |
| `set-rtt` | duration, 1ms to 1h |  | live | Set the initial round-trip time estimate for TCP on the route. |
| `set-rttvar` | duration, 1ms to 1h |  | live | Set the initial round-trip variance for TCP on the route. |
| `set-ssthresh` | int, 1 to 2147483647 packets |  | live | Set the initial TCP slow start threshold on the route. |
| `set-cwnd` | int, 1 to 2147483647 packets |  | live | Set the TCP congestion window cap on the route. |
| `set-reordering` | int, 1 to 2147483647 packets |  | live | Set how much reordering TCP tolerates on the route before it counts a loss. |
| `set-hoplimit` | int, 1 to 255 |  | live | Set the hop limit or TTL for this box's own packets on the route. |
| `set-rto-min` | duration, 1ms to 1h |  | live | Set the shortest TCP retransmit timeout on the route. |
| `set-initcwnd` | int, 1 to 2147483647 packets |  | live | Set the initial TCP congestion window, in segments, on the route. |
| `set-initrwnd` | int, 1 to 2147483647 packets |  | live | Set the initial TCP receive window, in segments, on the route. |
| `set-quickack` | yes or no |  | live | Turn delayed TCP acknowledgements off on the route. |
| `set-fastopen-no-cookie` | yes or no |  | live | Allow TCP Fast Open without a cookie on the route. |
| `set-congctl` | text, up to 16 characters |  | live | Set the TCP congestion control algorithm on the route, which must be loaded. |
| `set-ecn` | yes or no |  | live | Turn ECN for TCP on or off on the route. |
| `set-realm` | int, 0 to 65535 |  | live | Set the route's realm number, for classification. |
| `set-kernel-scope` | one of global, site, link, host |  | live | Set the kernel scope of the route: global, site, link or host. |
| `set-lock` | list of one of mtu, window, rtt, rttvar, ssthresh, cwnd, advmss, reordering, hoplimit, initcwnd, initrwnd, rto-min, no repeats, at most 12 |  | live | Lock these kernel metrics so the kernel does not change them, such as path MTU discovery changing the MTU. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `compiled` | list of text, up to 256 characters, at most 4096 | This row's compiled text, per family. |
| `bird-filter-name` | text, up to 256 characters | The name of the BIRD function the chain compiles to. |
| `used-by` | list of text, up to 256 characters, at most 4096 | The peers and instances that use the chain, with the direction. |
| `contains-raw` | yes or no | Whether the chain has a raw row. |
| `compile-error` | text, up to 256 characters | The error from the compiler or BIRD's syntax check, if the chain does not compile. |
| `route-counts` | list of text, up to 256 characters, at most 4096 | Routes accepted and filtered by this chain for each user, from its channel. |
| `runtime-errors` | counter | Errors the filter hit at run time, from BIRD's log. Each one rejects the route. |

## Actions

### `test` {#action-test}

Runs a candidate's chain in a throwaway BIRD over each peer's routes, and reports what it would accept, reject and change. Nothing live is touched. Each run is in the audit log; one runs at a time, it takes at most 500,000 routes of a peer and family and a million in all, and it is stopped after ten minutes.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | Which candidate config to test. The running config when unset. |
| `peer` | text, up to 64 characters |  | live | Test only this peer's routes. |
| `prefix` | prefix |  | live | Test only routes inside this prefix. |
| `examples` | int, 0 to 1000 | `10` | live | How many example routes to show for each outcome. |

### `show-compiled` {#action-show-compiled}

Shows the BIRD text generated for the chain.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/filter` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/routing/filter` | Stage a new row. `before` or `after`, a row's selector, in the query puts it in that place; without either it goes last. |
| `GET` | `/rest/routing/filter/{selector}` | Read one row. |
| `PATCH` | `/rest/routing/filter/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/filter/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/routing/filter/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/routing/filter/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/routing/filter/{selector}/move` | Stage a new position: `before` or `after` in the body, a row's selector. |
| `POST` | `/rest/routing/filter/{selector}/action/test` | Run `test`. |
| `POST` | `/rest/routing/filter/{selector}/action/show-compiled` | Run `show-compiled`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/filter/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/routing/filter` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "chain": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/routing/filter/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "raw": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `test` {#rest-action-test}

Every argument is optional; one is shown.

```json
{
  "candidate": "example"
}
```

#### `show-compiled` {#rest-action-show-compiled}

Takes no arguments: send no body, or `{}`.


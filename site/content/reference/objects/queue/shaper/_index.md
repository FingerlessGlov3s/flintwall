---
title: "Shapers"
description: "CAKE per interface and direction."
object: "/queue/shaper"
generated: true
---

Path: `/queue/shaper`

CAKE per interface and direction. egress is the interface's root qdisc. ingress is CAKE on an IFB the core makes, with the interface's arriving traffic redirected to it. An interface that goes and comes back, as a PPP session does, gets its shaping again with no commit.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `interface` | text, up to 15 characters |  | restart | **required** The interface. It needn't exist yet. |
| `direction` | one of egress, ingress |  | restart | **required** egress shapes what leaves, ingress what arrives. |
| `bandwidth` | rate, 1000 to 1000000000000 bit/s, or one of unlimited | `unlimited` | live | The rate, in bits a second. unlimited doesn't shape, and keeps CAKE's flow isolation. |
| `autorate-ingress` | yes or no | `false` | live | Estimate the capacity from arriving traffic, with bandwidth as the first estimate. |
| `rtt` | duration, 1ms to 1h, or one of datacentre, lan, metro, regional, internet, oceanic, satellite, interplanetary | `internet` | live | The round trip CAKE tunes for: a duration, or one of tc-cake(8)'s presets. |
| `target` | duration, 1ms to 1s, or one of auto | `auto` | live | CAKE's delay target, which tc doesn't set apart from rtt. auto is rtt / 20, as tc sets it. |
| `flow-mode` | one of flowblind, srchost, dsthost, hosts, flows, dual-srchost, dual-dsthost, triple-isolate | `triple-isolate` | live | How flows and hosts are kept apart. With NAT, usually dual-srchost on egress and dual-dsthost on ingress. |
| `nat` | yes or no | `false` | live | Look up NAT before isolating flows, so hosts behind it are told apart. |
| `wash` | yes or no | `false` | live | Clear DSCP after queuing, not ECN. |
| `split-gso` | yes or no | `true` | live | Split GSO super-packets. Off can raise throughput above 10 Gbit/s. |
| `ack-filter` | one of none, filter, aggressive | `none` | live | Drop TCP ACKs a later one makes redundant, for a slow upstream. |
| `ingress-mode` | yes or no |  | live | Count dropped packets as sent, and keep two packets a flow. Unset is yes on ingress and no on egress. |
| `diffserv` | one of besteffort, diffserv3, diffserv4, diffserv8, precedence | `diffserv3` | live | How DSCP picks a tin. |
| `memlimit` | size, 65536 to 4294967295 bytes, or one of auto | `auto` | live | The most memory CAKE's queue may use. auto is worked out from bandwidth and rtt. |
| `rate-by-check` | list of text, up to 96 characters, at most 16 |  | live | check=bandwidth entries: while a /routing/check is up, the first such entry's bandwidth is used in place of bandwidth, for two paths that share an interface. |
| `attach-to-lower` | yes or no | `false` | restart | Put the qdisc on the real device beneath a PPPoE or VLAN interface, which flow offload doesn't bypass. It then carries everything on that device. |
| `fwmark` | text, up to 10 characters, or one of tin-mark |  | live | A packet mark mask whose value, shifted down, picks the tin: 1 is the first. tin-mark is the mark's tin field, which a mangle row's mark-tin sets. |
| `ifb-name` | text, up to 15 characters, or one of auto | `auto` | restart | The IFB's name. auto is ifb- and the interface, or ifb and a hash when that's too long. The same across reconnects. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Overhead {#group-overhead}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `overhead-scheme` | one of none, raw, conservative, ethernet, docsis, pppoe-ptm, bridged-ptm, pppoa-vcmux, pppoa-llc, pppoe-vcmux, pppoe-llcsnap, bridged-vcmux, bridged-llcsnap, ipoa-vcmux, ipoa-llcsnap | `none` | live | One of tc-cake(8)'s keywords. none uses overhead and mpu alone, raw compensates nothing. |
| `ether-vlan` | int, 0 to 8 | `0` | live | VLAN tags on the link: 4 bytes each, added to the overhead. |
| `overhead` | int, -64 to 256 bytes |  | live | Bytes added to each packet's network-layer size, in place of the scheme's. |
| `mpu` | int, 0 to 256 bytes | `0` | live | Each packet counts as at least this many bytes. 0 leaves the scheme's. |
| `atm` | one of none, atm, ptm | `none` | live | Cell framing compensation. none leaves the scheme's. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | active, waiting (the interface isn't there), disabled or error, with the error. |
| `attached-to` | text, up to 65536 characters | The device the CAKE qdisc is on: the interface, its lower device with attach-to-lower, or for ingress the IFB. |
| `ifb` | text, up to 65536 characters | The IFB an ingress row's traffic is redirected to. Empty on egress. |
| `reattach-count` | counter | How often the qdisc was put back on an interface that went and came back, since the core started. |
| `last-reattach` | time | When that last happened. |
| `offload-state` | state | not-offloaded, or offload-bypass when the firewall's flowtable holds a device beneath a PPPoE or VLAN interface this shapes. |
| `sent-bytes` | counter | Bytes the qdisc has sent, from its own counters. Left out when it could not be read. |
| `sent-packets` | counter | Packets the qdisc has sent. Left out when it could not be read. |
| `dropped` | counter | Packets the qdisc has dropped, to keep delay down or because it was full. Left out when it could not be read. |
| `overlimits` | counter | Times the qdisc held a packet back because of its rate. Left out when it could not be read. |
| `requeues` | counter | Times a packet was handed back to the qdisc because the device wasn't ready. Left out when it could not be read. |
| `backlog-bytes` | gauge | Bytes waiting in the qdisc now. Left out when it could not be read. |
| `backlog-packets` | gauge | Packets waiting in the qdisc now. Left out when it could not be read. |
| `memory-used` | gauge | Bytes of memory CAKE's queues hold now. Left out when it could not be read. |
| `memory-limit` | gauge | Bytes of memory CAKE's queues may use, from memlimit. Left out when it could not be read. |
| `capacity-estimate` | gauge | Bits a second. With autorate-ingress, the estimate; otherwise the bandwidth. Left out when it could not be read. |
| `min-network-size` | gauge | The smallest packet seen, in bytes, before overhead is added. Left out when it could not be read. |
| `max-network-size` | gauge | The largest packet seen, in bytes, before overhead is added. Left out when it could not be read. |
| `min-adjusted-size` | gauge | The smallest packet seen, in bytes, with overhead and mpu applied. Left out when it could not be read. |
| `max-adjusted-size` | gauge | The largest packet seen, in bytes, with overhead and mpu applied. Left out when it could not be read. |
| `average-network-offset` | gauge | The average offset, in bytes, that CAKE's overhead and framing compensation added to a packet. Left out when it could not be read. |
| `drop-rate` | text, up to 65536 characters | Drops over packets sent, since the last read of this status. |
| `tin` | list of text, up to 65536 characters | Each tin's name, in tin order. The other tin- fields are lists in the same order. |
| `tin-threshold` | list of text, up to 65536 characters | The rate each tin is entitled to before it must yield to others, in bits a second. |
| `tin-target` | list of text, up to 65536 characters | Each tin's delay target, in microseconds. |
| `tin-interval` | list of text, up to 65536 characters | Each tin's control interval, in microseconds. |
| `tin-peak-delay` | list of text, up to 65536 characters | The longest recent queue delay in each tin, in microseconds. |
| `tin-average-delay` | list of text, up to 65536 characters | The average recent queue delay in each tin, in microseconds. |
| `tin-sparse-delay` | list of text, up to 65536 characters | The recent delay of each tin's sparse flows, in microseconds: the base delay. |
| `tin-backlog-bytes` | list of text, up to 65536 characters | Bytes waiting in each tin now. |
| `tin-backlog-packets` | list of text, up to 65536 characters | Packets waiting in each tin now. The kernel doesn't report this per tin on 6.18, so it is always empty. |
| `tin-packets` | list of text, up to 65536 characters | Packets sent from each tin since the qdisc was made. |
| `tin-bytes` | list of text, up to 65536 characters | Bytes sent from each tin since the qdisc was made. |
| `tin-drops` | list of text, up to 65536 characters | Packets each tin dropped to keep its delay down, since the qdisc was made. |
| `tin-marks` | list of text, up to 65536 characters | Packets each tin marked with ECN instead of dropping. |
| `tin-ack-drops` | list of text, up to 65536 characters | TCP ACKs each tin dropped as redundant, by ack-filter. |
| `tin-sparse-flows` | list of text, up to 65536 characters | Flows in each tin that send little and get served first. |
| `tin-bulk-flows` | list of text, up to 65536 characters | Flows in each tin that send a lot and take their turn. |
| `tin-unresponsive-flows` | list of text, up to 65536 characters | Flows in each tin that keep sending despite drops. |
| `tin-way-indirect` | list of text, up to 65536 characters | Times a flow found its slot taken and used another one in CAKE's flow hash table. |
| `tin-way-miss` | list of text, up to 65536 characters | Times a new flow had to be given a fresh slot in CAKE's flow hash table. |
| `tin-way-collision` | list of text, up to 65536 characters | Times two flows had to share a slot because the hash table was full of busy ones. A high count means flows aren't fully isolated. |
| `tin-max-length` | list of text, up to 65536 characters | The largest packet each tin has handled, in bytes. |
| `tin-quantum` | list of text, up to 65536 characters | Bytes each tin's flows may send per round, as CAKE worked it out for the rate. |

## Actions

### `reattach` {#action-reattach}

Put the qdisc, clsact and redirect back now.

### `reset-stats` {#action-reset-stats}

Replace the qdisc, which zeroes its counters and briefly flushes its queue.

### `compile` {#action-compile}

The tc commands the running config makes for this row, without applying them.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-QOS-01` | A duplicate `interface` and `direction` is an error, among shapers and among HTB roots. A shaper with `attach-to-lower` counts on the device beneath its interface, so two such rows under one parent, or one beside a shaper on that parent, are duplicates too. |
| `E-QOS-02` | `overhead-scheme=raw` with `overhead` or `ether-vlan` set is an error, because they contradict each other. So is `overhead` outside -64 to 256, or `mpu` outside 0-256 (the man page's limits), which the types refuse. |
| `E-QOS-03` | A conflict between `atm` and a keyword that fixes it, such as `pppoe-ptm` with `atm=atm`, is an error. |
| `E-QOS-04` | `interface` naming an IFB managed for another row is an error. |
| `E-QOS-05` | `ifb-name` longer than 15 characters, or already used by a different interface, is an error. |
| `E-QOS-14` | `attach-to-lower` on an interface with no PPPoE client or VLAN beneath it in the config is an error. |
| `E-QOS-15` | `rate-by-check` naming a check that isn't in `/routing/check` is an error. |
| `E-QOS-23` | A `rate-by-check` entry that isn't `check=rate`, or whose rate is outside 1 kbit to 1 Tbit (so `wan=0`), is an error that names the rate, rather than E-QOS-15 for a check called "". |
| `W-QOS-01` | Shaper on {if} ({direction}) has no bandwidth set, so it does not shape. The queue will build in the upstream device instead. |
| `W-QOS-02` | `autorate-ingress` on an egress row is a warning, because it estimates from arriving traffic. |
| `W-QOS-03` | `nat=yes` with `flow-mode` not host-aware is a warning. Also `nat=yes` where the interface's pairs are all stateless, because there is no conntrack entry to look up. |
| `W-QOS-04` | `fwmark` on an ingress row is a warning. The firewall has not run yet on IFB traffic, so the mark is unset, and `ingress-restore` is `Later`. The same warning appears for `fwmark` with flow offload on. |
| `W-QOS-05` | `wash=yes` with `diffserv` other than `besteffort` on an egress row is a warning, because downstream loses the markings. On ingress this is normal. |
| `W-QOS-06` | An ingress row with `ingress-mode=no` is a warning. |
| `W-QOS-07` | Hardware offload with a shaper is a warning. See Shaping and flow offload. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/queue/shaper` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/queue/shaper` | Stage a new row. |
| `GET` | `/rest/queue/shaper/{selector}` | Read one row. |
| `PATCH` | `/rest/queue/shaper/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/queue/shaper/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/queue/shaper/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/queue/shaper/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/queue/shaper/{selector}/action/reattach` | Run `reattach`. |
| `POST` | `/rest/queue/shaper/{selector}/action/reset-stats` | Run `reset-stats`. |
| `POST` | `/rest/queue/shaper/{selector}/action/compile` | Run `compile`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/queue/shaper/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/queue/shaper` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "interface": "eth0",
  "direction": "egress"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/queue/shaper/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "bandwidth": 1000
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `reattach` {#rest-action-reattach}

Takes no arguments: send no body, or `{}`.

#### `reset-stats` {#rest-action-reset-stats}

Takes no arguments: send no body, or `{}`.

#### `compile` {#rest-action-compile}

Takes no arguments: send no body, or `{}`.


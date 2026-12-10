---
title: "Interface queues"
description: "The qdisc on an interface no /queue/shaper egress row shapes: its type, one per hardware queue or one for the device, and the driver's byte queue limits."
object: "/queue/interface"
generated: true
---

Path: `/queue/interface`

The qdisc on an interface no /queue/shaper egress row shapes: its type, one per hardware queue or one for the device, and the driver's byte queue limits. With no row, an interface has /queue/settings default-qdisc.

Any number of rows. A row is named by `interface`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `interface` | text, up to 15 characters |  | restart | **required** The interface. Reapplied when it comes back, as a shaper is. |
| `type` | one of fq_codel, fq, cake, fq_pie, pie, codel, sfq, pfifo, bfifo, pfifo_fast, noqueue | `fq_codel` | flap | The qdisc. cake here is CAKE with no rate, for its flow isolation. Changing it replaces the qdisc, which drops what's queued. |
| `multiqueue` | yes or no | `true` | restart | With more than one transmit queue: an mq root with this qdisc on each queue. no puts one qdisc over the whole device. |
| `limit` | int, 1 to 4294967295 |  | live | The queue's limit: packets, or bytes for bfifo. Unset leaves the qdisc's. |
| `tx-queue-len` | int, 0 to 4294967295 packets |  | live | Packets the device queue holds, IFLA_TXQLEN: the same as the interface's own setting. Unset leaves it. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### FQ-CoDel {#group-fq-codel}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `fq-codel-flows` | int, 1 to 65536 |  | flap | Flow queues. Set when the qdisc is made, so a change replaces it. |
| `fq-codel-target` | duration, 1ms to 10s |  | live | Delay target. |
| `fq-codel-interval` | duration, 1ms to 1m40s |  | live | Window for the target. |
| `fq-codel-quantum` | size, 64 to 1048576 bytes |  | live | Bytes a flow sends each round. |
| `fq-codel-ecn` | yes or no |  | live | Mark ECN rather than drop. |
| `fq-codel-ce-threshold` | duration, 1ms to 10s |  | live | Mark CE above this delay, for DCTCP-style senders. |
| `fq-codel-ce-threshold-selector` | text, up to 9 characters |  | live | Limits ce-threshold to packets whose DS byte matches value/mask. |
| `fq-codel-memory-limit` | size, 65536 to 4294967295 bytes |  | live | Bytes the queue may use. |
| `fq-codel-drop-batch` | int, 1 to 65536 packets |  | live | Packets dropped at once when over the limit. |

### FQ {#group-fq}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `fq-maxrate` | rate, 1000 to 34359738352 bit/s |  | live | The most a flow may send, in bits a second, up to about 34 Gbit/s. |
| `fq-flow-limit` | int, 1 to 1048576 packets |  | live | Packets a flow may queue. |
| `fq-quantum` | size, 64 to 1048576 bytes |  | live | Bytes a flow may send each round, before the next flow's turn. |
| `fq-initial-quantum` | size, 64 to 16777216 bytes |  | live | Bytes a new flow may send on its first turn. |
| `fq-pacing` | yes or no |  | live | Pace flows at their socket's rate. |
| `fq-horizon` | duration, 1ms to 1h |  | live | How far ahead a timestamp may be. |
| `fq-horizon-drop` | yes or no |  | live | Drop a packet beyond the horizon, rather than cap its time. |
| `fq-buckets` | int, 16 to 262144 |  | flap | Hash buckets, a power of 2. Set when the qdisc is made. |
| `fq-ce-threshold` | duration, 1ms to 10s |  | live | Mark CE above this delay. |
| `fq-low-rate-threshold` | rate, 1000 to 34359738352 bit/s |  | live | Flows slower than this are paced per packet, up to about 34 Gbit/s. |
| `fq-orphan-mask` | int, 0 to 4294967295 |  | live | Mask applied to the hash of a packet with no local socket, such as forwarded traffic, to pick its flow. A lower mask puts more such flows in the same queue. |
| `fq-timer-slack` | int, 0 to 2147483647 us |  | live | Timer slack for pacing, in microseconds. |
| `fq-refill-delay` | duration, 1ms to 10s |  | live | How long a flow's credit waits before it refills. |
| `fq-priomap` | list of int, 0 to 2, at most 16 |  | live | Sixteen bands, 0 to 2, one for each packet priority. |
| `fq-weights` | list of int, 1 to 1073741824, at most 3 |  | live | Three weights, one for each band. |

### PIE and FQ-PIE {#group-pie-and-fq-pie}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `pie-target` | duration, 1ms to 10s |  | live | Delay target. |
| `pie-tupdate` | duration, 1ms to 10s |  | live | How often the drop probability is updated. |
| `pie-alpha` | int, 0 to 32 |  | live | How strongly the drop probability reacts to the delay being away from target. Higher reacts faster. |
| `pie-beta` | int, 0 to 32 |  | live | How strongly the drop probability reacts to the delay rising or falling. Higher reacts faster. |
| `pie-ecn` | yes or no |  | live | Mark ECN rather than drop. |
| `pie-bytemode` | yes or no |  | live | Scale the drop probability by packet size. |
| `pie-dq-rate-estimator` | yes or no |  | live | Estimate delay from the departure rate rather than timestamps. |

### FQ-PIE only {#group-fq-pie-only}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `pie-flows` | int, 1 to 65536 |  | flap | Flow queues. Set when the qdisc is made. |
| `pie-quantum` | size, 64 to 1048576 bytes |  | live | Bytes a flow sends each round. |
| `pie-memory-limit` | size, 65536 to 4294967295 bytes |  | live | Bytes the queue may use. |
| `pie-ecn-prob` | int, 0 to 100 percent |  | live | Above this drop probability, in percent, ECN packets are dropped too. |

### CoDel {#group-codel}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `codel-target` | duration, 1ms to 10s |  | live | Delay target. |
| `codel-interval` | duration, 1ms to 1m40s |  | live | Window for the target. |
| `codel-ecn` | yes or no |  | live | Mark ECN rather than drop. |
| `codel-ce-threshold` | duration, 1ms to 10s |  | live | Mark CE above this delay. |

### SFQ {#group-sfq}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `sfq-perturb` | duration, 1s to 1h |  | live | How often the hash changes. Unset never changes it. |
| `sfq-quantum` | size, 64 to 1048576 bytes |  | live | Bytes a flow sends each round. |
| `sfq-divisor` | int, 16 to 65536 |  | flap | Hash table size, a power of 2. Set when the qdisc is made. |
| `sfq-headdrop` | yes or no |  | live | Drop from the head of a full flow, not the tail. |
| `sfq-depth` | int, 1 to 127 packets |  | live | Packets a flow may queue. |

### Byte queue limits {#group-byte-queue-limits}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `bql-limit-max` | size, 0 to 1073741824 bytes, or one of auto | `auto` | live | The most bytes the driver may hold, on each transmit queue. auto is the kernel's own default, which a limit set before goes back to. |
| `bql-limit-min` | size, 0 to 1073741824 bytes, or one of auto | `auto` | live | The least. auto is the kernel's own default, 0. |
| `bql-hold-time` | duration, 1ms to 1m40s |  | live | How long the limit holds before it can shrink. Unset is the kernel's own default, a second. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `applied` | list of text, up to 65536 characters | The qdisc tree as the kernel has it, root and children, as kind, handle and parent. |
| `hardware-queues` | text, up to 65536 characters | How many transmit and receive queues the device has, from the kernel. |
| `sent-bytes` | counter | Bytes the device's root qdisc has sent. Left out when it could not be read. |
| `sent-packets` | counter | Packets the device's root qdisc has sent. Left out when it could not be read. |
| `dropped` | counter | Packets it has dropped. Left out when it could not be read. |
| `overlimits` | counter | Times it held a packet back because of its rate. Left out when it could not be read. |
| `requeues` | counter | Times a packet was handed back because the device wasn't ready. Left out when it could not be read. |
| `backlog` | gauge | Bytes waiting in the qdisc now. Left out when it could not be read. |
| `ecn-marks` | counter | Packets marked with ECN instead of dropped. Empty for a qdisc type that doesn't report it. Left out when it could not be read. |
| `new-flows` | counter | Flows served first as new ones. Empty for a qdisc type that doesn't report it. Left out when it could not be read. |
| `drop-overlimit` | counter | Packets dropped because the queue was over its limit. Empty for a qdisc type that doesn't report it. Left out when it could not be read. |
| `queues` | list of text, up to 65536 characters | Each hardware queue's qdisc and its counters, with multiqueue=yes. |
| `bql-limit` | list of text, up to 65536 characters | Each transmit queue's current byte limit: how many bytes the driver will hold before it stops taking more. |
| `bql-inflight` | list of text, up to 65536 characters | Each transmit queue's bytes handed to the driver and not yet sent. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-QOS-06` | A `/queue/interface` row on an interface with a `/queue/shaper` egress row, or an HTB root on egress, is an error, as that owns the root. A shaper with `attach-to-lower` owns the root of the device beneath its interface, not its own. |
| `E-QOS-07` | A setting for another `type`, such as `fq-maxrate` with `type=fq_codel`, is an error. |
| `E-QOS-16` | `fq-priomap` without 16 entries, `fq-weights` without 3, or `fq-buckets` or `sfq-divisor` that isn't a power of 2, is an error. |
| `E-QOS-17` | `tx-queue-len` here and on the interface's own row, different, is an error. |
| `W-QOS-13` | `noqueue` on a device with a transmit queue is a warning: packets can't wait, so a busy link drops rather than queues. |
| `W-QOS-14` | `multiqueue=no` on a device with many queues is a warning that one qdisc now serves every CPU's traffic, which can cost throughput. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/queue/interface` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/queue/interface` | Stage a new row. |
| `GET` | `/rest/queue/interface/{selector}` | Read one row. |
| `PATCH` | `/rest/queue/interface/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/queue/interface/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/queue/interface/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/queue/interface/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/queue/interface/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `interface`: `/rest/queue/interface/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/queue/interface` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "interface": "eth0"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/queue/interface/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


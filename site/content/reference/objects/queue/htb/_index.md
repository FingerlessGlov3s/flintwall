---
title: "HTB"
description: "A hierarchy of rate-limited classes, for guarantees CAKE doesn't give."
object: "/queue/htb"
generated: true
---

Path: `/queue/htb`

A hierarchy of rate-limited classes, for guarantees CAKE doesn't give. One root row per interface and direction, with class rows under it. Traffic picks a class by its packet mark, or by a mangle row's set-priority naming the class's handle.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `kind` | one of root, class |  | restart | **required** root is the qdisc, class a class under it. |
| `name` | text, up to 64 characters |  | live | **required** The row's name, which parent and default-class refer to. |
| `interface` | text, up to 15 characters |  | restart | Root: the interface. Reattached the same way as a shaper. |
| `direction` | one of egress, ingress | `egress` | restart | Root: ingress goes through an IFB, as a shaper's does. |
| `default-class` | text, up to 64 characters |  | flap | Root: the class unclassified traffic goes to. Unset sends it to HTB's direct queue, unshaped. |
| `r2q` | int, 1 to 65536 | `10` | flap | Root: divides a class's rate into its quantum. |
| `direct-qlen` | int, 1 to 4294967295 packets |  | flap | Root: packets the direct queue holds. Unset is the device's queue length. |
| `hw-offload` | yes or no | `false` | restart | Root: offload to the NIC, where the driver can. A driver that can't fails the commit with its error. |
| `parent` | text, up to 64 characters, or one of root |  | flap | Class: the class above it, or root. |
| `classid` | one of auto | `auto` | live | Allocated stably per row, never by position. Status shows it. |
| `rate` | rate, 1000 to 1000000000000 bit/s |  | live | Class: the guaranteed rate, in bits a second. |
| `ceil` | rate, 1000 to 1000000000000 bit/s |  | live | Class: the most it may borrow up to. Unset is rate. |
| `burst` | size, 1 to 1073741824 bytes, or one of auto | `auto` | live | Class: bytes it may send at once above rate. auto is tc's: rate over HZ plus an MTU. |
| `cburst` | size, 1 to 1073741824 bytes, or one of auto | `auto` | live | Class: the same above ceil. |
| `prio` | int, 0 to 7 | `0` | live | Leaf class: lower borrows spare rate first. Not on a class with classes under it, as the kernel keeps only a leaf's. |
| `quantum` | size, 1 to 1073741824 bytes |  | live | Leaf class: bytes it sends each round. Unset is rate / r2q. Not on a class with classes under it. |
| `overhead` | int, 0 to 1024 bytes | `0` | live | Class: bytes added to each packet for the rate. |
| `mpu` | size, 0 to 1024 bytes | `0` | live | Class: each packet counts as at least this many bytes. |
| `linklayer` | one of ethernet, atm, adsl | `ethernet` | live | Class: atm and adsl count 53-byte cells. |
| `packet-mark` | list of text, up to 64 characters, at most 64 |  | flap | Class: packets with these marks, from /firewall/mangle's mark-packet, go here, by a fw filter. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Leaf qdisc {#group-leaf-qdisc}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `leaf-qdisc` | one of fq_codel, cake, sfq, pfifo, bfifo | `fq_codel` | flap | Class with no children: the qdisc under it. cake has no rate here, as HTB shapes; its cake- settings are below. |
| `fq-codel-limit` | int, 1 to 1048576 packets | `10240` | live | Packets the leaf's fq_codel may hold. |
| `fq-codel-flows` | int, 1 to 65536 | `1024` | flap | Flow queues. Set when the qdisc is made, so a change replaces it. |
| `fq-codel-target` | duration, 1ms to 10s | `5ms` | live | Delay target. |
| `fq-codel-interval` | duration, 1ms to 1m40s | `100ms` | live | Window for the target. |
| `fq-codel-quantum` | size, 64 to 1048576 bytes | `1514` | live | Bytes a flow sends each round. |
| `fq-codel-ecn` | yes or no | `true` | live | Mark ECN rather than drop. |
| `fq-codel-ce-threshold` | duration, 1ms to 10s |  | live | Mark CE above this delay. |
| `fq-codel-ce-threshold-selector` | text, up to 9 characters |  | live | Limits ce-threshold to packets whose DS byte matches value/mask. |
| `fq-codel-memory-limit` | size, 65536 to 4294967295 bytes | `33554432` | live | Bytes the queue may use. |
| `fq-codel-drop-batch` | int, 1 to 65536 packets | `64` | live | Packets dropped at once when over the limit. |

### Leaf CAKE {#group-leaf-cake}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `cake-flow-mode` | one of flowblind, srchost, dsthost, hosts, flows, dual-srchost, dual-dsthost, triple-isolate | `triple-isolate` | live | Leaf with leaf-qdisc=cake: how flows and hosts are kept apart, as a shaper's flow-mode. With NAT, usually dual-srchost on egress and dual-dsthost on ingress. |
| `cake-nat` | yes or no | `false` | live | Look up NAT before isolating flows, so hosts behind it are told apart. |
| `cake-wash` | yes or no | `false` | live | Clear DSCP after queuing, not ECN. |
| `cake-split-gso` | yes or no | `true` | live | Split GSO super-packets. |
| `cake-ack-filter` | one of none, filter, aggressive | `none` | live | Drop TCP ACKs a later one makes redundant. |
| `cake-ingress-mode` | yes or no |  | live | Count dropped packets as sent, and keep two packets a flow. Unset is yes under an ingress root and no under an egress one. |
| `cake-diffserv` | one of besteffort, diffserv3, diffserv4, diffserv8, precedence | `diffserv3` | live | How DSCP picks a tin. |
| `cake-rtt` | duration, 1ms to 1h, or one of datacentre, lan, metro, regional, internet, oceanic, satellite, interplanetary | `internet` | live | The round trip CAKE tunes for: a duration, or one of tc-cake(8)'s presets. |
| `cake-target` | duration, 1ms to 1s, or one of auto | `auto` | live | CAKE's delay target. auto is cake-rtt / 20. |
| `cake-overhead-scheme` | one of none, raw, conservative, ethernet, docsis, pppoe-ptm, bridged-ptm, pppoa-vcmux, pppoa-llc, pppoe-vcmux, pppoe-llcsnap, bridged-vcmux, bridged-llcsnap, ipoa-vcmux, ipoa-llcsnap | `none` | live | One of tc-cake(8)'s overhead keywords. none uses cake-overhead and cake-mpu alone, raw compensates nothing. |
| `cake-ether-vlan` | int, 0 to 8 | `0` | live | VLAN tags on the link: 4 bytes each, added to the overhead. |
| `cake-overhead` | int, -64 to 256 bytes |  | live | Bytes CAKE adds to each packet's network-layer size, in place of the scheme's. Not the class's overhead, which is for HTB's rate. |
| `cake-mpu` | int, 0 to 256 bytes | `0` | live | CAKE counts each packet as at least this many bytes. 0 leaves the scheme's. |
| `cake-atm` | one of none, atm, ptm | `none` | live | Cell framing compensation. none leaves the scheme's. |
| `cake-fwmark` | text, up to 10 characters, or one of tin-mark |  | live | A packet mark mask whose value, shifted down, picks the tin: 1 is the first. tin-mark is the mark's tin field. |
| `cake-memlimit` | size, 65536 to 4294967295 bytes, or one of auto | `auto` | live | The most memory the leaf's CAKE may use. auto is CAKE's own default. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `handle` | text, up to 65536 characters | Root: the qdisc's handle. Class: its classid, which a mangle set-priority can name. |
| `state` | state | active, waiting (the interface isn't there), disabled or error. |
| `sent-bytes` | counter | Bytes this qdisc or class has sent. Left out when it could not be read. |
| `sent-packets` | counter | Packets this qdisc or class has sent. Left out when it could not be read. |
| `dropped` | counter | Packets it has dropped. Left out when it could not be read. |
| `overlimits` | counter | Times it held a packet back because of its rate. Left out when it could not be read. |
| `requeues` | counter | Times a packet was handed back because the device wasn't ready. Left out when it could not be read. |
| `rate-now` | gauge | Bits a second, from the kernel's rate estimator. Left out when it could not be read. |
| `packet-rate-now` | gauge | Packets a second. Left out when it could not be read. |
| `backlog-bytes` | gauge | Bytes waiting in it now. Left out when it could not be read. |
| `backlog-packets` | gauge | Packets waiting in it now. Left out when it could not be read. |
| `lended` | counter | Class: packets sent within its own rate. Left out when it could not be read. |
| `borrowed` | counter | Class: packets sent on its parent's spare rate. Left out when it could not be read. |
| `giants` | counter | Class: packets larger than the biggest size its rate table covers, which the kernel still sent but counted at the table's largest size, so its rate is slightly off. Left out when it could not be read. |
| `tokens` | gauge | Class: the rate bucket's tokens now, in the kernel's time units. Negative means it is over its rate. Left out when it could not be read. |
| `ctokens` | gauge | Class: the ceil bucket's tokens now, in the kernel's time units. Negative means it is over its ceil. Left out when it could not be read. |
| `fq-codel-new-flows` | counter | Leaf fq_codel: flows that started and were served first. Left out when it could not be read. |
| `fq-codel-old-flows` | counter | Leaf fq_codel: flows that had used up their first turn and wait in line. Left out when it could not be read. |
| `fq-codel-drop-overlimit` | counter | Leaf fq_codel: packets dropped because the queue was over limit or memory-limit. Left out when it could not be read. |
| `fq-codel-ecn-mark` | counter | Leaf fq_codel: packets marked with ECN instead of dropped. Left out when it could not be read. |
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

### `compile` {#action-compile}

The tc commands the running config makes for this row's hierarchy, without applying them.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `W-QOS-12` | A child's `rate` total above the parent's `rate` is a warning. HTB allows it, but the guarantee is then false. |
| `E-QOS-11` | `ceil` below `rate` is an error. |
| `E-QOS-12` | A `/queue/shaper` row and a `/queue/htb` root on one interface and direction is an error, because both want the root qdisc. With `attach-to-lower` the interface is the device beneath. |
| `E-QOS-13` | A `parent` cycle, a parent that isn't a row, or `root` with more than one root, is an error. A class's interface is its root's, so a parent on another interface can't be written. |
| `E-QOS-18` | A root with no `interface` is an error. |
| `E-QOS-19` | A class with no `rate` or no `parent` is an error. |
| `E-QOS-20` | `default-class` naming no class under that root is an error. |
| `E-QOS-21` | A root's setting on a class, a class's on a root, or a leaf's on a class with classes under it, is an error. A leaf's are `packet-mark`, `leaf-qdisc`, the `fq-codel-` and `cake-` settings, `prio` other than 0, and `quantum`. |
| `E-QOS-22` | A `cake-` setting on a leaf whose `leaf-qdisc` isn't `cake` is an error, because nothing would read it. `cake-nat` is refused on a `fq_codel` leaf, and fine on a `cake` one. |
| `E-QOS-24` | HTB keeps a burst as the time it takes at the rate, in 64 ns ticks of a 32-bit field, which ends at 274.8 seconds, and a longer one wrapped to a number the operator never typed, which the check then found and reverted the commit over. |
| `W-QOS-10` | No `default-class` is a warning, because unclassified traffic is not shaped as expected. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/queue/htb` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/queue/htb` | Stage a new row. |
| `GET` | `/rest/queue/htb/{selector}` | Read one row. |
| `PATCH` | `/rest/queue/htb/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/queue/htb/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/queue/htb/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/queue/htb/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/queue/htb/{selector}/action/compile` | Run `compile`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/queue/htb/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/queue/htb/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/queue/htb` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "kind": "root",
  "name": "example",
  "interface": "eth0"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/queue/htb/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "default-class": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `compile` {#rest-action-compile}

Takes no arguments: send no body, or `{}`.


# QoS settings

Shaping on Flintwall. `/queue/shaper` is CAKE per interface and per direction, with ingress through an automatically managed IFB. `/queue/htb` is a hierarchical shaper. `/queue/interface` sets the queue on an interface with no shaper, and `/queue/settings` the default for every interface.

Format and column meanings are in [README.md](README.md). Marks and flow offload are in [firewall.md](firewall.md).

**Evidence.** Sources are tc-cake(8), tc-htb(8), tc-fq_codel(8), tc-fq(8), tc-pie(8), tc-fq_pie(8), tc-codel(8), tc-sfq(8), tc-mirred(8), tc-ctinfo(8), tc-matchall(8), tc-fw(8), the kernel's `Documentation/networking/bql.rst` and `nf_flowtable` doc, `include/uapi/linux/pkt_sched.h` for the netlink attributes, and the reference docs of widely used routing platforms for the "Known as" names. `(code)` means confirmed by reading mainline kernel source on 2026-11-04, not by running it. `(measured)` means run on Alpine 3.24's `linux-lts` 6.18.60 with iproute2 7.0.0, read back with `tc -s -j`, in `TestQoS*` (A-490). `(unverified)` means no primary source was found.

## Shaping and flow offload

Does software flow offload bypass the shaper on Linux? On some platforms a software fast path bypasses queues entirely. On Linux **the answer depends on the path, and for PPPoE it is yes**. This matters directly for the reference deployment.

All of this is `(code)` from `nf_flow_table_ip.c`, `nf_flow_table_path.c`, `dev.c` and `ifb.c`, except where marked.

| Path | Egress root qdisc | Ingress through IFB |
|---|---|---|
| Plain Ethernet, or a tunnel such as WireGuard, in the flowtable | **Applies.** Offload transmits with `dev_queue_xmit` on the egress device, so that device's root qdisc still runs | **Applies**, and the shaped direction is **not offloaded.** tc ingress runs before the netfilter ingress hook, and a packet re-injected from the IFB skips that hook. The driver comment says: "Skip tc and netfilter to prevent redirection loop." It takes the normal forward path instead |
| PPPoE, with the real device in the flowtable | **Bypassed on the PPP device.** The path resolves to `DEV_PATH_PPPOE` with direct transmit, adds the PPPoE header, and calls `dev_queue_xmit` on the real Ethernet device. The qdisc on `ppp0` never sees the packet | **Bypassed on the PPP device.** The flowtable hook on the real device strips PPPoE and forwards the packet, so `ppp0` and its IFB never see it |
| PPPoE, with the real device **not** in the flowtable | **Applies.** `(measured)` with `flow-offload-devices=auto`, the PPP device itself is in the flowtable and its flows are offloaded on it: a CAKE shaper on `ppp0` held at 289 / 285 Mbit/s of 300 (IPv4 / IPv6) and an ingress policer of 300 Mbit/s at 206 / 217, with every flow `[OFFLOAD]` (scaling round 2, part C) | **Applies** `(measured)`, as egress |
| PPPoE, `(measured)` with the real device listed (`flow-offload-devices=eth1,eth2`, which E-FW-13 refuses beside a shaper, so set by hand) | A CAKE shaper on `ppp0` still held at 289 / 285 Mbit/s on linux-lts 6.18.60, with the flows offloaded: the bypass the code reading above predicts wasn't seen on egress | **Bypassed:** a 300 Mbit/s ingress policer on `ppp0` passed 5.8 / 7.1 Gb/s and saw 9 packets. E-FW-13 stands for this direction |
| L2TP | Its flows are never offloaded (A-842): offloaded, they lost most of their packets, all of them on IPv6, and skipped the session's shaper `(measured)` | The same |
| Bridge | Direct transmit to the port, so a qdisc on the bridge device is bypassed | Bypassed on the bridge device `(unverified: ingress detail)` |
| VLAN | `(unverified)`. The path code handles it differently from PPPoE, and this needs a test. Until it has one, Flintwall treats it as PPPoE: E-FW-13 applies, as failing closed asks | `(unverified)` |
| Hardware offload | **Bypassed.** The host never sees the packet once the flow is in hardware. Inferred from the kernel doc's description of flows moved to hardware | **Bypassed**, same reason |

Kernels older than this source may not fail the flow when the device is missing from the flowtable. They may offload it using neighbour transmit through `ppp0` instead, which would still apply the shaper `(unverified)`.

**What Flintwall does.**

- **The rule (E-FW-13 in [firewall.md](firewall.md)):** a shaper or HTB root on a PPPoE or VLAN interface, with a device beneath it in the flowtable, is a commit error. With `flow-offload-devices=auto`, the devices beneath are left out, and a notice says that flows on this path are not offloaded. Status shows `offload-state`.
- **Result for the reference deployment:** flows crossing a shaped PPPoE WAN run on the normal path. Other flows, such as between internal zones, can still be offloaded.
- **A shaper on the real device instead** stays in the path, offloaded or not, with `attach-to-lower=yes` (A-119). It also carries everything else on that device. `(code)` the PPPoE header counts as network-layer length there, because `nf_flow_pppoe_push` resets the network header to it. So the right `overhead` is 8 bytes less for offloaded traffic and it would need its own calibration.

**Marks under offload.** The flowtable path does not run mangle. A DSCP already in the packet is kept, but `fwmark` tin selection on an offloaded flow is unreliable `(unverified)`. Validation W-QOS-04 covers this.

**Classifying.** CAKE picks a tin from the DSCP, which a `/firewall/mangle` row's `change-dscp` can set, from the mark with `fwmark`, which `mark-tin` sets in the mark's tin field when `fwmark=tin-mark`, or from the packet's priority when its major is the qdisc's handle: Flintwall's root qdiscs are always handle `f1:`, so a mangle row's `set-priority` of `0xf10003` puts a packet in the third tin `(code)` `cake_select_tin`, counted in the order tc lists them `(measured)`: on diffserv4, 1 is bulk, 2 best effort, 3 video and 4 voice (A-491). HTB picks a class from a `fw` filter on `packet-mark`, or from a `set-priority` naming the class's handle, which status shows. These are the kernel's own rules, and `TestQoSClassifies` reads each from the tins' and classes' counters.

**IPv6 and host isolation.** `dual-srchost` and the other host modes isolate by address. A host with several IPv6 privacy addresses gets a share for each, and CAKE has no prefix grouping. `TestQoSHostFairness` measures it.

## /queue/shaper

One row per interface and direction. An `egress` row is CAKE as the root qdisc of the interface. An `ingress` row is CAKE on an automatically managed IFB, with the interface's ingress traffic redirected to it. Different rates per WAN path are simply different rows.

**Backend:** netlink, as `tc` would send it. The `compile` action prints the `tc` commands.

```text
# egress
tc qdisc replace dev <if> root handle f1: cake <options>

# ingress
ip link add <ifb> type ifb
ip link set <ifb> up
tc qdisc replace dev <ifb> root handle f1: cake <options>
tc qdisc add dev <if> clsact
tc filter add dev <if> ingress pref 51440 matchall action mirred egress redirect dev <ifb>
```

tc-mirred(8) shows this pattern with `clsact` and a `u32` match, and `matchall` is the simpler equivalent. A change to a setting marked `yes` is `tc qdisc change`, which keeps the qdisc and its counters `(measured)`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| interface | interface name | required | parent, target | `tc ... dev <if>` | MVP | restart | Interface need not exist yet |
| direction | egress, ingress | required | upload, download | Root qdisc, or IFB plus redirect | MVP | restart | One row per direction |
| disabled | yes, no | no | disabled | Removes the qdisc and redirect | MVP | flap | |
| comment | string | empty | comment | Control plane | MVP | yes | |
| bandwidth | bits per second with suffix, or `unlimited` | unlimited | cake-bandwidth, max-limit | `TCA_CAKE_BASE_RATE64`, `bandwidth RATE`, `unlimited` | MVP | yes | `(code)` Applied through `cake_change` |
| autorate-ingress | yes, no | no | cake-autorate-ingress | `autorate-ingress` | MVP | yes | Capacity estimated from arriving traffic. `bandwidth` is then the initial estimate. `(code)` CAKE then moves its own rate, which `tc` shows as its bandwidth: that isn't drift, and a change of another setting doesn't send the rate and reset the estimate. A new `bandwidth` is sent, as the new first estimate (A-495) |
| rtt | duration, or a preset: datacentre, lan, metro, regional, internet, oceanic, satellite, interplanetary | internet | cake-rtt, cake-rtt-scheme | `TCA_CAKE_RTT`, `rtt TIME`, or the keyword | MVP | yes | 100us, 1ms, 10ms, 30ms, 100ms, 300ms, 1000ms, 3600s. This is also CAKE's interval |
| target | duration, or `auto` | auto | - | `TCA_CAKE_TARGET`, which tc-cake(8) doesn't expose apart from `rtt` | MVP | yes | `auto` is `rtt` / 20, as tc sends it. `(measured)` the kernel honours it: it's the full-rate tin's `target_us`, read back |
| flow-mode | flowblind, srchost, dsthost, hosts, flows, dual-srchost, dual-dsthost, triple-isolate | triple-isolate | cake-flowmode | The keyword | MVP | yes | With NAT, usually `dual-srchost` on egress and `dual-dsthost` on ingress |
| nat | yes, no | no | cake-nat | `nat`, `nonat` | MVP | yes | NAT lookup before flow isolation. Traffic in a stateless pair has no conntrack entry to look up |
| wash | yes, no | no | cake-wash | `wash`, `nowash` | MVP | yes | Clears diffserv bits, not ECN, after queuing |
| split-gso | yes, no | yes | - | `split-gso`, `no-split-gso` | MVP | yes | Off can raise throughput above 10 Gbps |
| ack-filter | none, filter, aggressive | none | cake-ack-filter | `no-ack-filter`, `ack-filter`, `ack-filter-aggressive` | MVP | yes | Behaviour is not described in the man page, only listed. For a slow upstream |
| ingress-mode | yes, no | yes on ingress rows, no on egress rows | - | `ingress`, `egress` | MVP | yes | Counts dropped packets as transferred. Keeps at least two packets queued per flow. tc default is `egress`, so the default differs on ingress rows |
| diffserv | besteffort, diffserv3, diffserv4, diffserv8, precedence | diffserv3 | cake-diffserv | The keyword | MVP | yes | tc-cake(8) lists `diffserv8` in the synopsis only. `precedence` is legacy and not recommended |
| overhead-scheme | none, raw, conservative, ethernet, docsis, pppoe-ptm, bridged-ptm, pppoa-vcmux, pppoa-llc, pppoe-vcmux, pppoe-llcsnap, bridged-vcmux, bridged-llcsnap, ipoa-vcmux, ipoa-llcsnap | none | cake-overhead-scheme | The keyword | MVP | yes | Exact values are in the table below. `none` means use `overhead` and `mpu` alone |
| ether-vlan | int, 0-8 | 0 | - | `ether-vlan`, repeated | MVP | yes | Adds 4 bytes each, after `overhead`. Range limit is Flintwall's |
| overhead | int, -64 to 256 | none (raw) | cake-overhead | `overhead N` | MVP | yes | In place of the scheme's. See below for what it counts from |
| mpu | int, 0-256 | 0 | cake-mpu | `mpu N` | MVP | yes | Rounds each packet up to at least N bytes. 0 leaves the scheme's |
| atm | none, atm, ptm | none | cake-atm | `noatm`, `atm`, `ptm` | MVP | yes | `none` leaves the scheme's |
| fwmark | mask, 32-bit hex, or `tin-mark` | none | - | `fwmark MASK` | MVP | yes | `tin-mark` is `0x00f00000`, Flintwall's reserved tin field, which `/firewall/mangle` `mark-tin` sets. tc-cake(8): masked value, shifted right, used as the tin number, 1 for the first |
| memlimit | bytes, or `auto` | auto | cake-memlimit | `memlimit LIMIT` | MVP | yes | Default is calculated from bandwidth and RTT |
| ifb-name | string, up to 15 chars, or `auto` | auto | - | `ip link add <name> type ifb` | MVP | restart | Auto: `ifb-<interface>`, or `ifb` plus a stable hash when that is too long. Stays the same across reconnects. A device of that name which exists and is not an IFB, or is an IFB with an alias that is not Flintwall's, is not taken over: the step fails with the reason, and nothing is renamed or deleted (A-1201) |
| rate-by-check | list of `check=bandwidth` | none | - | `tc qdisc change` on check state change | MVP | yes | While a `/routing/check` is up, the first entry naming it gives the bandwidth. For two paths that share an interface. Control plane feature |
| attach-to-lower | yes, no | no | - | Attaches to the real device beneath PPPoE or VLAN | MVP | restart | Keeps shaping under offload. See [Shaping and flow offload](#shaping-and-flow-offload) |
| ingress-restore | none, dscp, cpmark | none | - | `action ctinfo dscp MASK STATEMASK`, or `action ctinfo cpmark MASK`, ahead of `mirred` | Later | yes | tc-ctinfo(8): DSCP mode was "designed to assist in restoring packet classifications on ingress". Needs `act_ctinfo`, which Alpine's kernel doesn't build (A-65), and saved DSCP in the connection mark, which is `Later` (A-53). `(measured)` 6.18.60 has no `act_ctinfo.ko` (A-491) |

**Overhead keywords** (tc-cake(8)).

| Keyword | Equals |
|---|---|
| raw | No compensation. Default |
| conservative | `overhead 48 atm` |
| pppoa-vcmux | `overhead 10 atm` |
| pppoa-llc | `overhead 14 atm` |
| pppoe-vcmux | `overhead 32 atm` |
| pppoe-llcsnap | `overhead 40 atm` |
| bridged-vcmux | `overhead 24 atm` |
| bridged-llcsnap | `overhead 32 atm` |
| ipoa-vcmux | `overhead 8 atm` |
| ipoa-llcsnap | `overhead 16 atm` |
| pppoe-ptm | `overhead 30 ptm` |
| bridged-ptm | `overhead 22 ptm` |
| docsis | `overhead 18 mpu 64 noatm` |
| ethernet | `overhead 38 mpu 84 noatm` |
| ether-vlan | Adds 4 bytes, may be repeated |

**What `overhead` counts from.** `(code)` `cake_overhead` in `sch_cake.c` subtracts the network offset first, when an overhead is set. So `overhead N` is added to the network-layer size. On `ppp0` that is the IP packet. A value measured for a PPPoE link goes in unchanged, on either direction, because the IFB receives the packet from `ppp0` with the same size view `(unverified on IFB)`.

**Interface that vanishes.** Config is by name, so a row stays valid when the PPP interface disappears. The control plane watches netlink `RTM_NEWLINK` and `RTM_DELLINK`.

1. PPP goes away. The kernel destroys `ppp0` with its root qdisc, clsact and filter. The row's status becomes `waiting`. The IFB and its CAKE stay up, unused.
2. PPP comes back. On `RTM_NEWLINK` for that name, the watcher's reconcile pass, after its 200 ms settle, reapplies the root qdisc and the clsact plus redirect.
3. Traffic in the moment between interface creation and reattach is unshaped. Status shows `reattach-count` and `last-reattach`.

No commit is involved, and no change to the row. The same logic covers a WireGuard or VLAN interface recreated for any reason. `TestQoSFollowsPPP` drops and redials a PPPoE session and measures the rate after.

**An interface the commit makes.** A link that a commit makes, or makes again because a setting such as a VLAN's tag can't change in place, has none of its qdiscs, clsact or filters. The links subsystem says so in its plan, and the shaping on it is planned onto the new link in the same commit, rather than found missing afterwards (A-495). `TestQoSOnALinkTheCommitMakes` does both on a VLAN.

**Different shapers per WAN path.** Each WAN path is its own interface, so each gets its own rows. Example, with interface names as placeholders:

```text
/queue/shaper
add interface=pppoe-wan0 direction=egress  bandwidth=100M overhead=46 mpu=84 flow-mode=dual-srchost nat=yes
add interface=pppoe-wan0 direction=ingress bandwidth=890M overhead=46 mpu=84 flow-mode=dual-dsthost nat=yes wash=yes
add interface=wan-backup direction=egress  bandwidth=8M   flow-mode=dual-srchost nat=yes
add interface=wan-backup direction=ingress bandwidth=20M  flow-mode=dual-dsthost nat=yes wash=yes
```

Failover between the two needs nothing from the shaper. Traffic takes whichever interface the route picks, and that interface's shaper applies. `rate-by-check` covers the case where two paths share one interface.

### Status (read-only)

From netlink, as `tc -s -j qdisc show dev <if or ifb>` reads it. The fields come from `TCA_STATS2` and `TCA_CAKE_STATS_*` and `TCA_CAKE_TIN_STATS_*`. The tin fields are lists, one value per tin.

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | Control plane | - | MVP | `active`, `waiting` (interface absent), `disabled`, `error` |
| attached-to | Control plane | - | MVP | Interface, its lower device, or the IFB for ingress |
| ifb | Control plane | - | MVP | Actual IFB name |
| reattach-count, last-reattach | Control plane | - | MVP | Since the core started |
| offload-state | Control plane | - | MVP | `not-offloaded` or `offload-bypass`, per [Shaping and flow offload](#shaping-and-flow-offload) |
| sent-bytes, sent-packets | tc `Sent` | bytes, packets | MVP | |
| dropped | tc `dropped` | dropped | MVP | |
| overlimits, requeues | tc | overlimits, requeues | MVP | |
| backlog-bytes, backlog-packets | tc `backlog` | queued-bytes, queued-packets | MVP | |
| memory-used, memory-limit | `TCA_CAKE_STATS_MEMORY_USED`, `TCA_CAKE_STATS_MEMORY_LIMIT` | - | MVP | |
| capacity-estimate | `TCA_CAKE_STATS_CAPACITY_ESTIMATE64` | - | MVP | Bits a second. Useful with `autorate-ingress` |
| min-network-size, max-network-size | `TCA_CAKE_STATS_MIN_NETLEN`, `TCA_CAKE_STATS_MAX_NETLEN` | - | MVP | Checks overhead setup |
| min-adjusted-size, max-adjusted-size | `TCA_CAKE_STATS_MIN_ADJLEN`, `TCA_CAKE_STATS_MAX_ADJLEN` | - | MVP | Network size plus overhead |
| average-network-offset | `TCA_CAKE_STATS_AVG_NETOFF` | - | MVP | |
| drop-rate | Control plane, delta of `dropped` over `sent-packets` | - | MVP | Calculated between reads |
| tin | Tin index and name | - | MVP | Bulk, Best Effort, Video, Voice, per `diffserv` |
| tin-threshold | `TCA_CAKE_TIN_STATS_THRESHOLD_RATE64` | - | MVP | Rate for the tin |
| tin-target, tin-interval | `TCA_CAKE_TIN_STATS_TARGET_US`, `TCA_CAKE_TIN_STATS_INTERVAL_US` | - | MVP | |
| tin-peak-delay, tin-average-delay, tin-sparse-delay | `TCA_CAKE_TIN_STATS_PEAK_DELAY_US`, `_AVG_DELAY_US`, `_BASE_DELAY_US` | - | MVP | Main check that shaping works. Man page does not define these fields in detail |
| tin-backlog-bytes, tin-backlog-packets | `TCA_CAKE_TIN_STATS_BACKLOG_*` | - | MVP | `(measured)` 6.18.60 sends no `BACKLOG_PACKETS`, so that one is always empty, and says so |
| tin-packets, tin-bytes | `TCA_CAKE_TIN_STATS_SENT_PACKETS`, `_SENT_BYTES64` | - | MVP | |
| tin-drops, tin-marks, tin-ack-drops | `_DROPPED_PACKETS`, `_ECN_MARKED_PACKETS`, `_ACKS_DROPPED_PACKETS` | - | MVP | Marks are ECN |
| tin-sparse-flows, tin-bulk-flows, tin-unresponsive-flows | `_SPARSE_FLOWS`, `_BULK_FLOWS`, `_UNRESPONSIVE_FLOWS` | - | MVP | |
| tin-way-indirect, tin-way-miss, tin-way-collision | `_WAY_INDIRECT_HITS`, `_WAY_MISSES`, `_WAY_COLLISIONS` | - | MVP | Hash collision view |
| tin-max-length, tin-quantum | `_MAX_SKBLEN`, `_FLOW_QUANTUM` | - | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| print stats | Show status once, or with `interval` as a repeating view | MVP |
| reattach | Reapply qdisc, clsact and redirect now | MVP |
| reset-stats | Replace the qdisc to zero counters. Briefly flushes the queue | MVP |
| compile | Show the exact `tc` commands from the running config, without applying | MVP |

### Validation
- **E-QOS-01:** a duplicate `interface` and `direction` is an error, among shapers and among HTB roots. A shaper with `attach-to-lower` counts on the device beneath its interface, so two such rows under one parent, or one beside a shaper on that parent, are duplicates too.
- **E-QOS-02:** `overhead-scheme=raw` with `overhead` or `ether-vlan` set is an error, because they contradict each other. So is `overhead` outside -64 to 256, or `mpu` outside 0-256 (the man page's limits), which the types refuse.
- **E-QOS-03:** a conflict between `atm` and a keyword that fixes it, such as `pppoe-ptm` with `atm=atm`, is an error.
- **E-QOS-04:** `interface` naming an IFB managed for another row is an error.
- **E-QOS-05:** `ifb-name` longer than 15 characters, or already used by a different interface, is an error.
- **E-QOS-14:** `attach-to-lower` on an interface with no PPPoE client or VLAN beneath it in the config is an error.
- **E-QOS-15:** `rate-by-check` naming a check that isn't in `/routing/check` is an error.
- **E-QOS-23:** a `rate-by-check` entry that isn't `check=rate`, or whose rate is outside 1 kbit to 1 Tbit (so `wan=0`), is an error that names the rate, rather than E-QOS-15 for a check called "".
- **E-FW-13** (in [firewall.md](firewall.md)): a shaper on an upper device with its lower device in the flowtable is an error.
- **N-QOS-01:** with `flow-offload-devices=auto` and a shaper on a PPPoE or VLAN interface, the devices beneath it are left out of the flowtable, and this notice says so: a VLAN's flows aren't offloaded, and a PPP session's are offloaded on the session's own interface, which keeps them in its shaper `(measured)`.
- **W-QOS-01:** `bandwidth=unlimited` without `autorate-ingress` or `rate-by-check` is a warning. `Shaper on {if} ({direction}) has no bandwidth set, so it does not shape. The queue will build in the upstream device instead.`
- **W-QOS-02:** `autorate-ingress` on an egress row is a warning, because it estimates from arriving traffic.
- **W-QOS-03:** `nat=yes` with `flow-mode` not host-aware is a warning. Also `nat=yes` where the interface's pairs are all stateless, because there is no conntrack entry to look up.
- **W-QOS-04:** `fwmark` on an ingress row is a warning. The firewall has not run yet on IFB traffic, so the mark is unset, and `ingress-restore` is `Later`. The same warning appears for `fwmark` with flow offload on.
- **W-QOS-05:** `wash=yes` with `diffserv` other than `besteffort` on an egress row is a warning, because downstream loses the markings. On ingress this is normal.
- **W-QOS-06:** an ingress row with `ingress-mode=no` is a warning.
- **W-QOS-07:** hardware offload with a shaper is a warning. See [Shaping and flow offload](#shaping-and-flow-offload).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Global shaper across interfaces | A global queue on the parent | Linux queues per device. An IFB shared across WAN links would hide per-path overhead |
| Shared per-address queue type | Per-connection queueing with a shared rate | CAKE host isolation covers the common case. See `/queue/htb` for explicit classes |
| Queues on bridge ports through firewall hooks | Bridge traffic in IP queues | L2 is out of the zone model |
| interval | CAKE's interval, `TCA_CAKE_INTERVAL` in the first catalogue | `(code)` there's no such attribute: `TCA_CAKE_RTT` is the interval, which `rtt` sets, so a second setting would be the same knob twice (A-491) |
| variant | `cake_mq`, one CAKE per hardware queue | `(measured)` 6.18.60 answers "Specified qdisc kind is unknown": `cake_mq` came after it. Back when the shipped kernel has it (A-491) |

## /queue/interface

The queue on an interface with no `/queue/shaper` row: which qdisc, whether there's one per hardware queue, and the driver's byte queue limits (A-119). With no row, an interface gets `/queue/settings default-qdisc`. Needed where a driver's multiqueue or offloads misbehave, or to pick a qdisc for a link no shaper sits on.

**Backend:** netlink, as `tc qdisc replace dev <if> root handle f1: ...`. With `multiqueue=yes` on a device with more than one transmit queue, `mq` is the root with this qdisc as the child of each queue. With `no`, this qdisc is the root of the whole device, so every queue's traffic goes through one qdisc. BQL is `/sys/class/net/<if>/queues/tx-<n>/byte_queue_limits/`. A type-specific setting that's unset leaves the kernel's default, which status's `applied` shows. A change can't take an option back to its default, so a setting set before and unset since makes the qdisc again: the core remembers what it last sent each qdisc since it started, as the kernel reports every option, set or not. After a restart of the core, what the kernel has is taken as it is (A-495). With no row, a device's byte queue limits and queue length are left as they are.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| interface | interface name | required | interface | `dev <if>` | MVP | restart | Reapplied when the interface comes back, as a shaper is |
| type | fq_codel, fq, cake, fq_pie, pie, codel, sfq, pfifo, bfifo, pfifo_fast, noqueue | fq_codel | queue type | the qdisc | MVP | flap | `cake` here is CAKE with no rate, for its flow isolation. A change replaces the qdisc, which drops what's queued |
| multiqueue | yes, no | yes | only-hardware-queue, multi-queue | `mq` root with children, or one root | MVP | restart | `no` for a driver whose hardware queues misbehave |
| limit | int: packets, or bytes for `bfifo` | none | queue-size | `limit` | MVP | yes | Unset leaves the qdisc's. Not for `pfifo_fast`, `noqueue` or `cake` |
| fq-codel-flows | int, 1-65536 | none | - | `TCA_FQ_CODEL_FLOWS` | MVP | flap | `type=fq_codel`. Fixed once the qdisc is made: `(measured)` a change is refused with EINVAL, so the qdisc is replaced |
| fq-codel-target | duration | none | - | `TCA_FQ_CODEL_TARGET` | MVP | yes | `type=fq_codel` |
| fq-codel-interval | duration | none | - | `TCA_FQ_CODEL_INTERVAL` | MVP | yes | `type=fq_codel` |
| fq-codel-quantum | bytes | none | - | `TCA_FQ_CODEL_QUANTUM` | MVP | yes | `type=fq_codel` |
| fq-codel-ecn | yes, no | none | - | `TCA_FQ_CODEL_ECN` | MVP | yes | `type=fq_codel` |
| fq-codel-ce-threshold | duration | none | - | `TCA_FQ_CODEL_CE_THRESHOLD` | MVP | yes | `type=fq_codel` |
| fq-codel-ce-threshold-selector | value/mask | none | - | `TCA_FQ_CODEL_CE_THRESHOLD_SELECTOR`, `_MASK` | MVP | yes | `type=fq_codel` |
| fq-codel-memory-limit | bytes | none | - | `TCA_FQ_CODEL_MEMORY_LIMIT` | MVP | yes | `type=fq_codel` |
| fq-codel-drop-batch | int, 1-65536 | none | - | `TCA_FQ_CODEL_DROP_BATCH_SIZE` | MVP | yes | `type=fq_codel` |
| fq-maxrate | bits per second, up to 34359738352 | none | - | `maxrate` | MVP | yes | `type=fq`. Pacing only matters for the box's own sockets and paced flows. `(code)` 32 bits of bytes a second, all ones being no limit, so the range is one byte a second less |
| fq-flow-limit | int, 1-1048576 | none | - | `flow_limit` | MVP | yes | `type=fq` |
| fq-quantum | bytes | none | - | `quantum` | MVP | yes | `type=fq` |
| fq-initial-quantum | bytes | none | - | `initial_quantum` | MVP | yes | `type=fq` |
| fq-pacing | yes, no | none | - | `pacing`, `nopacing` | MVP | yes | `type=fq` |
| fq-horizon | duration | none | - | `horizon` | MVP | yes | `type=fq` |
| fq-horizon-drop | yes, no | none | - | `horizon_drop`, `horizon_cap` | MVP | yes | `type=fq` |
| fq-buckets | int, 16-262144 | none | - | `buckets`, a power of 2 | MVP | flap | `type=fq`. The kernel takes its log |
| fq-ce-threshold | duration | none | - | `ce_threshold` | MVP | yes | `type=fq` |
| fq-low-rate-threshold | bits per second, up to 34359738352 | none | - | `low_rate_threshold` | MVP | yes | `type=fq`. 32 bits of bytes a second, as `fq-maxrate` |
| fq-orphan-mask | int | none | - | `orphan_mask` | MVP | yes | `type=fq` |
| fq-timer-slack | int, microseconds | none | - | `timer_slack` | MVP | yes | `type=fq` |
| fq-refill-delay | duration | none | - | `refill_delay` | MVP | yes | `type=fq` |
| fq-priomap | list of 16 ints, 0-2 | none | - | `TCA_FQ_PRIOMAP` | MVP | yes | `type=fq`. `(measured)` 6.18.60 has the bands |
| fq-weights | list of 3 ints | none | - | `TCA_FQ_WEIGHTS` | MVP | yes | `type=fq` |
| pie-target | duration | none | - | `target` | MVP | yes | `type=pie` and `fq_pie` |
| pie-tupdate | duration | none | - | `tupdate` | MVP | yes | `type=pie` and `fq_pie` |
| pie-alpha | int, 0-32 | none | - | `alpha` | MVP | yes | `type=pie` and `fq_pie` |
| pie-beta | int, 0-32 | none | - | `beta` | MVP | yes | `type=pie` and `fq_pie` |
| pie-ecn | yes, no | none | - | `ecn` | MVP | yes | `type=pie` and `fq_pie` |
| pie-bytemode | yes, no | none | - | `bytemode` | MVP | yes | `type=pie` and `fq_pie` |
| pie-dq-rate-estimator | yes, no | none | - | `dq_rate_estimator` | MVP | yes | `type=pie` and `fq_pie` |
| pie-flows | int, 1-65536 | none | - | `flows` | MVP | flap | `type=fq_pie`. Set when the qdisc is made |
| pie-quantum | bytes | none | - | `quantum` | MVP | yes | `type=fq_pie` |
| pie-memory-limit | bytes | none | - | `memory_limit` | MVP | yes | `type=fq_pie` |
| pie-ecn-prob | int, 0-100 | none | - | `ecn_prob` | MVP | yes | `type=fq_pie` |
| codel-target | duration | none | - | `target` | MVP | yes | `type=codel`. The kernel's is 5ms |
| codel-interval | duration | none | - | `interval` | MVP | yes | `type=codel`. The kernel's is 100ms |
| codel-ecn | yes, no | none | - | `ecn` | MVP | yes | `type=codel` |
| codel-ce-threshold | duration | none | - | `ce_threshold` | MVP | yes | `type=codel` |
| sfq-perturb | duration | none | - | `perturb` | MVP | yes | `type=sfq` |
| sfq-quantum | bytes | none | - | `quantum` | MVP | yes | `type=sfq` |
| sfq-divisor | int, 16-65536 | none | - | `divisor` | MVP | flap | `type=sfq`. A power of 2. Set when the qdisc is made |
| sfq-headdrop | yes, no | none | - | `headdrop` | MVP | yes | `type=sfq` |
| sfq-depth | int, 1-127 | none | - | `depth` | MVP | yes | `type=sfq` |
| bql-limit-max, bql-limit-min | bytes, or `auto` | auto | - | `limit_max`, `limit_min` per transmit queue | MVP | yes | `auto` is the kernel's own default, `(code)` `DQL_MAX_LIMIT` 1879048192 and 0, so a limit set before goes back to it. A device with no byte queue limits, such as a veth, takes only the default: another value fails the commit |
| bql-hold-time | duration | none | - | `hold_time` | MVP | yes | Unset is the kernel's own default, `HZ`, which sysfs shows as 1000 ms |
| tx-queue-len | int | none | tx-queue-length | `IFLA_TXQLEN` | MVP | yes | The same knob as the interface's own `tx-queue-len`. Both set and different is E-QOS-17 |
| comment | string | empty | comment | control plane | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| applied | `tc -j qdisc show dev <if>` | - | MVP | The qdisc tree as the kernel has it, root and children |
| hardware-queues | `/sys/class/net/<if>/queues` | - | MVP | Transmit and receive queue count |
| sent-bytes, sent-packets, dropped, overlimits, requeues, backlog | `tc -s -j qdisc show` | - | MVP | Whole device |
| queues | `tc -s -j qdisc show` | - | MVP | Per hardware queue with `multiqueue=yes` |
| ecn-marks, new-flows, drop-overlimit | `tc -s -j` for the qdisc | - | MVP | Where the qdisc reports them |
| bql-limit, bql-inflight | `byte_queue_limits/limit`, `inflight` | - | MVP | Per transmit queue |

### Validation
- **E-QOS-06:** a `/queue/interface` row on an interface with a `/queue/shaper` egress row, or an HTB root on egress, is an error, as that owns the root. A shaper with `attach-to-lower` owns the root of the device beneath its interface, not its own.
- **E-QOS-07:** a setting for another `type`, such as `fq-maxrate` with `type=fq_codel`, is an error.
- **E-QOS-16:** `fq-priomap` without 16 entries, `fq-weights` without 3, or `fq-buckets` or `sfq-divisor` that isn't a power of 2, is an error.
- **E-QOS-17:** `tx-queue-len` here and on the interface's own row, different, is an error.
- **W-QOS-13:** `noqueue` on a device with a transmit queue is a warning: packets can't wait, so a busy link drops rather than queues.
- **W-QOS-14:** `multiqueue=no` on a device with many queues is a warning that one qdisc now serves every CPU's traffic, which can cost throughput.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| sfq's RED mode | tc-sfq(8) `redflowlimit`, `min`, `max`, `probability`, `ecn`, `harddrop` | RED has no use case here. SFQ's fair queueing is kept |
| CAKE's settings on `type=cake` | A rate-less CAKE | It's there for flow isolation. A CAKE that shapes is `/queue/shaper` |

## /queue/settings

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| default-qdisc | fq_codel, fq, cake, pfifo_fast, sfq, fq_pie, pie, codel | fq_codel | - | `net.core.default_qdisc` | MVP | yes | For interfaces with no row, and for each hardware queue under `mq`. Applies to interfaces created after it changes, so the core puts it on the config's interfaces that exist, have no row and have the kernel's own root (handle `0:`), by deleting their root so the kernel attaches its default. A root with any other handle is somebody's choice and is left (A-494). `(measured)` the sysctl is in the first network namespace only |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| kernel-default-qdisc | `net.core.default_qdisc` | - | MVP | Or that this namespace has none |

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Ingress policing without an IFB | `tc filter ... ingress ... police` | It drops bursts rather than queueing them, which a shaper on IFB does better. `/queue/shaper direction=ingress` covers it |

## /queue/htb

A hierarchy of rate-limited classes, for explicit per-class guarantees that CAKE does not do. MVP, built in M7 with the shaper (A-119). One qdisc row per interface, plus class rows under it, on the same path. The README's path tree lists only `/queue/htb`, so `kind` selects the row type and no new path is added.

**Backend:** netlink, as `tc qdisc replace dev <if> root handle f1: htb`, `tc class replace`, a leaf qdisc under each class with no children, and a `fw` filter on the mark for `packet-mark`. A mangle row's `set-priority` naming a class's handle reaches it with no filter `(code)` `htb_classify`. Ingress uses the same IFB as `/queue/shaper`. Rates go as the kernel's `tc_ratespec` with the link layer set, so no rate table is sent `(code)` `htb_change_class`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| kind | root, class | required | - | Selects qdisc or class | MVP | restart | |
| name | string | required | name | Control plane | MVP | yes | |
| comment | string | empty | comment | Control plane | MVP | yes | |
| disabled | yes, no | no | disabled | Removes the class | MVP | flap | |
| interface | interface name | required on root | parent | `dev <if>` | MVP | restart | Reattached the same way as a shaper |
| direction | egress, ingress | egress | - | Root qdisc, or IFB | MVP | restart | |
| default-class | class name | none | default | `default minor-id` | MVP | flap | Unclassified traffic. Without one, it goes to the direct queue, unshaped `(code)` |
| r2q | int | 10 | - | `r2q` | MVP | flap | Divisor for `quantum`. `(measured)` HTB has no change for its qdisc, so the root is replaced |
| direct-qlen | int | device queue length | - | `direct_qlen` | MVP | flap | |
| hw-offload | yes, no | no | - | `offload` | MVP | restart | Only if driver and device support it. One that can't fails the commit with the kernel's error |
| parent | class name, or root | required on class | parent | `parent major:minor` | MVP | flap | The name of a root or class row. `root` is the one root row, when there's one |
| classid | auto | auto | - | `classid major:minor` | MVP | yes | Allocated stably per row, never by position. Status `handle` shows it |
| rate | bits per second | required on class | limit-at | `rate` | MVP | yes | Guaranteed |
| ceil | bits per second | equal to rate | max-limit | `ceil` | MVP | yes | |
| burst | bytes, or `auto` | auto | - | `burst` | MVP | yes | `auto` is tc's: rate over HZ, plus an MTU; at most 270 seconds of `rate`, as HTB keeps it as a time (E-QOS-24) |
| cburst | bytes, or `auto` | auto | - | `cburst` | MVP | yes | At most 270 seconds of `ceil` (E-QOS-24) |
| prio | int, 0-7 | 0 | priority | `prio` | MVP | yes | Lowest is tried first. Other platforms use 1-8. Leaf classes only: `(code)` `htb_change_class` sets it only on a class with nothing under it, and an inner class keeps the one it had as a leaf, so E-QOS-21 refuses it there |
| quantum | bytes | rate / r2q | - | `quantum` | MVP | yes | Overrides `r2q` for this class. Leaf classes only, as `prio` |
| overhead | int, 0-1024 | 0 | - | `tc_ratespec.overhead` | MVP | yes | |
| mpu | bytes | 0 | - | `tc_ratespec.mpu` | MVP | yes | |
| linklayer | ethernet, atm, adsl | ethernet | - | `tc_ratespec.linklayer` | MVP | yes | `adsl` is `atm` |
| packet-mark | list of mark names | none | packet-marks | `tc filter ... fw`, on mark and mask | MVP | flap | Named marks from `/firewall/mangle`. A class with classes under it can't have one |
| leaf-qdisc | fq_codel, cake, sfq, pfifo, bfifo | fq_codel | queue | `tc qdisc add ... parent <class>` | MVP | flap | Leaf classes only. `cake` is rate-less, as HTB shapes, and takes the `cake-` settings below (A-831) |
| cake-flow-mode | flowblind, srchost, dsthost, hosts, flows, dual-srchost, dual-dsthost, triple-isolate | triple-isolate | cake-flowmode | The keyword | MVP | yes | Leaf with `leaf-qdisc=cake`. The `cake-` settings are `/queue/shaper`'s, less `bandwidth`, `autorate-ingress`, `rate-by-check`, `attach-to-lower` and `ifb-name`, which move a rate or place the qdisc (A-831). With NAT, a per-host cap inside a WAN's total wants `dual-srchost` on egress and `dual-dsthost` on ingress |
| cake-nat | yes, no | no | cake-nat | `nat`, `nonat` | MVP | yes | As `/queue/shaper` `nat` |
| cake-wash | yes, no | no | cake-wash | `wash`, `nowash` | MVP | yes | |
| cake-split-gso | yes, no | yes | - | `split-gso`, `no-split-gso` | MVP | yes | |
| cake-ack-filter | none, filter, aggressive | none | cake-ack-filter | `no-ack-filter`, `ack-filter`, `ack-filter-aggressive` | MVP | yes | |
| cake-ingress-mode | yes, no | follows the root's direction | - | `ingress`, `egress` | MVP | yes | Unset is yes under an ingress root and no under an egress one, as a shaper's |
| cake-diffserv | besteffort, diffserv3, diffserv4, diffserv8, precedence | diffserv3 | cake-diffserv | The keyword | MVP | yes | |
| cake-rtt | duration, or a preset: datacentre, lan, metro, regional, internet, oceanic, satellite, interplanetary | internet | cake-rtt | `TCA_CAKE_RTT`, `rtt TIME` | MVP | yes | As `/queue/shaper` `rtt` |
| cake-target | duration, or `auto` | auto | - | `TCA_CAKE_TARGET` | MVP | yes | `auto` is `cake-rtt` / 20 |
| cake-overhead-scheme | none, raw, conservative, ethernet, docsis, pppoe-ptm, bridged-ptm, pppoa-vcmux, pppoa-llc, pppoe-vcmux, pppoe-llcsnap, bridged-vcmux, bridged-llcsnap, ipoa-vcmux, ipoa-llcsnap | none | cake-overhead-scheme | The keyword | MVP | yes | |
| cake-ether-vlan | int, 0-8 | 0 | - | `ether-vlan`: 4 bytes a tag, added to the overhead | MVP | yes | |
| cake-overhead | int, -64 to 256 | none (raw) | cake-overhead | `overhead N` | MVP | yes | CAKE's own. The class's `overhead` is for HTB's rate |
| cake-mpu | int, 0-256 | 0 | cake-mpu | `mpu N` | MVP | yes | CAKE's own. The class's `mpu` is for HTB's rate |
| cake-atm | none, atm, ptm | none | cake-atm | `noatm`, `atm`, `ptm` | MVP | yes | |
| cake-fwmark | mask, 32-bit hex, or `tin-mark` | none | - | `fwmark MASK` | MVP | yes | |
| cake-memlimit | bytes, or `auto` | auto | cake-memlimit | `memlimit LIMIT` | MVP | yes | |
| fq-codel-limit | int, packets | 10240 | fq-codel-limit | `limit` | MVP | yes | |
| fq-codel-flows | int | 1024 | fq-codel-flows | `flows` | MVP | flap | Fixed once the qdisc has been created `(measured)` |
| fq-codel-target | duration | 5ms | fq-codel-target | `target` | MVP | yes | |
| fq-codel-interval | duration | 100ms | fq-codel-interval | `interval` | MVP | yes | |
| fq-codel-quantum | bytes | 1514 | fq-codel-quantum | `quantum` | MVP | yes | |
| fq-codel-ecn | yes, no | yes | fq-codel-ecn | `ecn`, `noecn` | MVP | yes | |
| fq-codel-ce-threshold | duration | none | fq-codel-ce-threshold | `ce_threshold` | MVP | yes | |
| fq-codel-ce-threshold-selector | value/mask | none | - | `ce_threshold_selector` | MVP | yes | Limits `ce_threshold` to marked packets |
| fq-codel-memory-limit | bytes | 32 MiB | fq-codel-memlimit | `memory_limit` | MVP | yes | |
| fq-codel-drop-batch | int, packets | 64 | - | `drop_batch` | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| handle | Control plane | - | MVP | The root's handle, or the class's classid |
| state | Control plane | - | MVP | `active`, `waiting`, `disabled` or `error` |
| sent-bytes, sent-packets, dropped, overlimits, requeues | `tc -s -j class show` | bytes, packets, dropped | MVP | Per class |
| rate-now, packet-rate-now | `TCA_STATS_RATE_EST64` | rate, packet-rate | MVP | The kernel's own estimator, which HTB runs for each class |
| backlog-bytes, backlog-packets | tc | queued-bytes, queued-packets | MVP | |
| lended, borrowed, giants, tokens, ctokens | `tc_htb_xstats` | - | MVP | |
| fq-codel-new-flows, fq-codel-old-flows, fq-codel-drop-overlimit, fq-codel-ecn-mark | `tc_fq_codel_xstats` of the leaf | - | MVP | |
| tin | Tin index and name | - | MVP | Bulk, Best Effort, Video, Voice, per `diffserv` |
| tin-threshold | `TCA_CAKE_TIN_STATS_THRESHOLD_RATE64` | - | MVP | Rate for the tin |
| tin-target, tin-interval | `TCA_CAKE_TIN_STATS_TARGET_US`, `TCA_CAKE_TIN_STATS_INTERVAL_US` | - | MVP | |
| tin-peak-delay, tin-average-delay, tin-sparse-delay | `TCA_CAKE_TIN_STATS_PEAK_DELAY_US`, `_AVG_DELAY_US`, `_BASE_DELAY_US` | - | MVP | Main check that shaping works. Man page does not define these fields in detail |
| tin-backlog-bytes, tin-backlog-packets | `TCA_CAKE_TIN_STATS_BACKLOG_*` | - | MVP | `(measured)` 6.18.60 sends no `BACKLOG_PACKETS`, so that one is always empty, and says so |
| tin-packets, tin-bytes | `TCA_CAKE_TIN_STATS_SENT_PACKETS`, `_SENT_BYTES64` | - | MVP | |
| tin-drops, tin-marks, tin-ack-drops | `_DROPPED_PACKETS`, `_ECN_MARKED_PACKETS`, `_ACKS_DROPPED_PACKETS` | - | MVP | Marks are ECN |
| tin-sparse-flows, tin-bulk-flows, tin-unresponsive-flows | `_SPARSE_FLOWS`, `_BULK_FLOWS`, `_UNRESPONSIVE_FLOWS` | - | MVP | |
| tin-way-indirect, tin-way-miss, tin-way-collision | `_WAY_INDIRECT_HITS`, `_WAY_MISSES`, `_WAY_COLLISIONS` | - | MVP | Hash collision view |
| tin-max-length, tin-quantum | `_MAX_SKBLEN`, `_FLOW_QUANTUM` | - | MVP | |
| (tin fields) | | | | On a class whose `leaf-qdisc` is `cake`, read from the leaf's own qdisc as a shaper's are (A-865); lists of one value per tin. Empty lists on a class with any other leaf, and on a root |

### Actions
| Action | What it does | Tier |
|---|---|---|
| print stats | Show class status | MVP |
| compile | Show the exact `tc` commands from the running config, without applying | MVP |

### Validation
- **W-QOS-12:** a child's `rate` total above the parent's `rate` is a warning. HTB allows it, but the guarantee is then false.
- **E-QOS-11:** `ceil` below `rate` is an error.
- **E-QOS-12:** a `/queue/shaper` row and a `/queue/htb` root on one interface and direction is an error, because both want the root qdisc. With `attach-to-lower` the interface is the device beneath.
- **E-QOS-13:** a `parent` cycle, a parent that isn't a row, or `root` with more than one root, is an error. A class's interface is its root's, so a parent on another interface can't be written.
- **E-QOS-18:** a root with no `interface` is an error.
- **E-QOS-19:** a class with no `rate` or no `parent` is an error.
- **E-QOS-20:** `default-class` naming no class under that root is an error.
- **E-QOS-21:** a root's setting on a class, a class's on a root, or a leaf's on a class with classes under it, is an error. A leaf's are `packet-mark`, `leaf-qdisc`, the `fq-codel-` and `cake-` settings, `prio` other than 0, and `quantum`.
- **E-QOS-22:** a `cake-` setting on a leaf whose `leaf-qdisc` isn't `cake` is an error, because nothing would read it. `cake-nat` is refused on a `fq_codel` leaf, and fine on a `cake` one.
- **E-QOS-24:** a class's `burst` more than 270 seconds of its `rate`, or its `cburst` more than 270 seconds of its `ceil` (its `rate` with no `ceil`), is an error that names the most the rate allows (A-2982). HTB keeps a burst as the time it takes at the rate, in 64 ns ticks of a 32-bit field, which ends at 274.8 seconds, and a longer one wrapped to a number the operator never typed, which the check then found and reverted the commit over
- **E-QOS-02, E-QOS-03, W-QOS-03 to W-QOS-06** apply to a leaf's `cake-` settings as they do to a shaper's, with `cake-` names: `cake-overhead-scheme=raw` with `cake-overhead` or `cake-ether-vlan`, `cake-atm` against the scheme's, `cake-nat` with `flowblind` or `flows` or on stateless zone pairs, `cake-fwmark` under an ingress root or with flow offload, `cake-wash` under an egress root, and `cake-ingress-mode=no` under an ingress root. A leaf's direction and interface are its root's.
- **W-QOS-10:** no `default-class` is a warning, because unclassified traffic is not shaped as expected.
- `leaf-qdisc=cake` with `bandwidth` set can't arise: a leaf's CAKE has no bandwidth here, and `bandwidth` is not a `cake-` setting (A-831), so two shapers never compete.
- Offload rule: same as for `/queue/shaper`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| burst-limit, burst-threshold, burst-time | Time-averaged burst allowance on a queue | HTB `burst` and `cburst` are byte buckets and have no average-rate trigger. Emulating it means rewriting `tc` state on a timer |
| bucket-size | Token bucket ratio in a queue | Same purpose as `burst` and `cburst`, in a different unit |
| Target-based simple queues | One queue per host or subnet, with an implicit tree | Requires a matching classifier per target. Rebuild with classes and marks, or use CAKE's host isolation |
| Per-address dynamic queues with shared rate | Sub-stream per classifier value | No direct `tc` equivalent. CAKE's `dual-*` modes and `fq_codel` cover fairness |
| RED | A queue kind | RED has no use case here. SFQ and the FIFOs are in `/queue/interface` and as a leaf |
| A leaf CAKE's bandwidth, autorate-ingress and rate-by-check | `/queue/shaper` | HTB shapes the leaf's class, and a second rate would make two shapers compete (W-QOS-11). `autorate-ingress` moves a rate the leaf doesn't have (A-831) |
| A leaf CAKE's attach-to-lower and ifb-name | `/queue/shaper` | They place a root qdisc. The leaf sits in its HTB root's tree, on that root's device and IFB (A-831) |
| Captive portal per-user queues | Dynamic queues for portal users | No captive portal feature |

# Throughput baseline: client, Flintwall, server, in VMs

A baseline, not a pass or fail: a client VM sends through a VM running Flintwall, routing between its two test ports, to a server VM. The numbers include the real compiled ruleset, configured through `flint` as an operator would. Results are measurements; each case also has a sanity check that can fail (below).

The suite is [test/lab/throughput/](../../test/lab/throughput/). The raw results (`results.tsv`, one row per run) are kept by the suite's `OUT` directory, outside the repo.

## The test setup's shape

```
client VM ── VLAN A ── eth1 [router VM: Flintwall] eth2 ── VLAN B ── server VM
192.0.2.2                192.0.2.1    198.51.100.1                    198.51.100.2
2001:db8:a::2            2001:db8:a::1  2001:db8:b::1                 2001:db8:b::2
```

- Three VMs on one hypervisor host with a desktop-class CPU (`cpu=host`), Alpine 3.24, linux-lts 6.18.60, iperf3 3.20 (multi-threaded).
- Every test NIC is virtio-net on a Linux bridge, each network its own VLAN. The client and server have 6 vCPUs and 4 queues each; the router 4 vCPUs and 4 queues by default, changed for the scaling runs.
- The router runs `flintwalld` with its own state (`--root`), a first config that keeps the management port in a `management` zone with SSH, `--no-dhcp`, and a dead-man timer that flushes the firewall if the session is lost. Each case starts from an empty root, so every number is a fresh commit of that case's config.
- The server keeps no route back to the client's network in the NAT cases, so a NAT case only carries traffic if the router really translates.

## Method

- **TCP:** `iperf3 -c <server> -P 8 -t 10`, client to server, 5 runs per case and family (3 in the per-packet and scaling runs). The number is iperf3's receiver sum. iperf3's UDP mode failed in this lab earlier ([the forwarding spike](../../test/spikes/README.md#forwarding)), so it isn't used. That spike's method (4 TCP flows, CPU from `/proc/stat`) is kept, with more flows and runs; its reference box was limited by its 1 Gb/s port, about 910 Mb/s in every case, so it couldn't show the firewall's own cost, and flow offload made no visible difference there.
- **Router CPU:** from `/proc/stat` on the router, over the middle of each run (from 3 s to 8 s): `busy` is the share of all CPUs' time not idle, iowait or steal; `max1` is the busiest single CPU, which is what saturates first; `core` is `flintwalld`'s own CPU as a share of one CPU, which includes the connection log's reader. Packets per second are the router's `rx_packets` on its client port.
- **Small packets:** the kernel's `pktgen` on the client (4 threads, one per queue, 64 UDP flows each, 60-byte frames on IPv4 and 78 on IPv6, pktgen's minimum there) sends to the server's port 9 through the router as fast as it can; the server's NIC counts what arrives and a raw rule drops it. One-way UDP never becomes established, so every packet takes the full path through the pair's rules to its accept, and flow offload never applies (by design: offload needs a reply).
- **Per-packet TCP:** GRO, GSO and TSO off on all four test NICs, so every 1500-byte packet is handled one at a time, as a router in front of real NICs does after their receive offload; and again with `-M 536` for ~590-byte packets. With the offloads on, virtio carries 64 KB GSO segments end to end (about 42,000 packets a second carry 21 Gb/s), so the router's work per byte is tiny and its CPU isn't the limit.

## Cases

Each is a fragment list from `conf/`, applied in one commit. The typical rule set (`rules.flint`) has five zones (three on interfaces that don't exist on this VM), four aliases including a 19-prefix bogon list, four custom services and the built-ins, 33 rules across ten pairs (14 in LAN to WAN, the test's port second to last), and pair defaults with `log-default` on one; it compiles to about 2,050 lines in `table inet flintwall`.

| Case | What the router runs | Sanity check |
|---|---|---|
| pair | No router in the path: the client to the router itself, which terminates TCP. The VM pair with no firewall | - |
| kernel | Kernel forwarding, no ruleset, no core | no conntrack entries |
| stateless | Flintwall, `LAN` and `WAN` zones, both pairs `tracking=stateless` accept, connection log off | no conntrack entries |
| rules | The typical rule set, stateful, connection log **on** (the default) | conntrack entries, none NATed or offloaded |
| rules-nolog | The same, `connection-log=off` | the same |
| nat | rules, plus `masquerade family=both` on the WAN port (IPv4 and NAT66) | entries, each NATed; the server saw the router's address |
| nat-nolog | The same, connection log off | the same |
| offload | nat, plus `flow-offload=software` and `offload=on` on LAN to WAN | entries NATed and `[OFFLOAD]` |
| offload-nolog | The same, connection log off | the same |

Every check passed in every run: the kernel and stateless cases held no entry for the test's port; rules held them, none translated; nat translated every entry and the server logged the router's address on both families; offload showed every live flow `[OFFLOAD]` in `conntrack -L` while it ran.

## Results: 4 vCPUs, 4 queues

### TCP, NIC offloads on (GSO end to end)

Mb/s, mean and standard deviation over 5 runs of 10 s, 8 streams. CPU is the router's.

| Case | IPv4 | IPv6 | busy | max1 | core |
|---|---|---|---|---|---|
| pair (no router) | 40,241 ± 1,454 | 39,793 ± 677 | 33% | 34% | - |
| kernel | 21,477 ± 647 | 21,053 ± 445 | 28-30% | 45-48% | - |
| stateless | 20,870 ± 736 | 20,590 ± 401 | 31-35% | 44-50% | 1.3-1.7% |
| rules | 20,858 ± 661 | 20,013 ± 405 | 30-32% | 40-41% | 1.2-1.6% |
| rules-nolog | 21,151 ± 853 | 20,895 ± 678 | 32-33% | 45-47% | 1.7-1.8% |
| nat | 21,707 ± 912 | 21,028 ± 717 | 32-33% | 43% | 1.4-1.6% |
| nat-nolog | 21,083 ± 333 | 21,070 ± 366 | 32-33% | 45-50% | 1.7-1.8% |
| offload | 21,888 ± 603 | 21,348 ± 687 | 29-30% | 40-43% | 1.6-1.7% |
| offload-nolog | 21,514 ± 409 | 20,848 ± 487 | 30% | 39-43% | 1.6-1.7% |

**Read this as: the firewall isn't what limits these.** Every routed case lands at 20 to 22 Gb/s on both families, the spread between cases smaller than the spread between runs, with the router at about a third of its CPU and no core saturated. Routing with no firewall at all (kernel) is no faster than the full rule set with NAT. The limit is the virtual path: two bridge hops and the host's vhost threads per packet, against one hop for the VM pair, which reaches 40 Gb/s. The core's own CPU is 1 to 2% whether the connection log is on or off: at these rates the log sees a few dozen connections.

### TCP, per packet (NIC offloads off)

GRO, GSO and TSO off on every test NIC, so each packet is handled alone. 3 runs each.

| Case | IPv4 Mb/s | IPv6 Mb/s | kpps in (v4, v6) | busy | max1 |
|---|---|---|---|---|---|
| pair (no router) | 10,385 ± 2,153 | 9,965 ± 1,831 | 871, 858 | 42-45% | 44-46% |
| kernel | 9,622 ± 73 | 7,867 ± 1,019 | 836, 673 | 31-38% | 54-59% |
| rules | 7,357 ± 866 | 7,697 ± 1,271 | 578, 672 | 45-53% | 70-77% |
| nat | 8,164 ± 391 | 7,245 ± 1,048 | 699, 619 | 56-60% | 70-96% |
| offload | 8,554 ± 1,312 | 8,695 ± 782 | 707, 751 | 33-37% | 51% |
| kernel, `-M 536` | 3,506 ± 297 | 3,123 ± 166 | 858, 729 | 34-38% | 66-76% |
| nat, `-M 536` | 3,303 ± 165 | 3,180 ± 42 | 786, 774 | 66-74% | 92-96% |
| offload, `-M 536` | 3,691 ± 103 | 3,804 ± 28 | 890, 930 | 43-47% | 68-77% |

Here the router's CPU matters. Rules and NAT cost 8 to 24% of kernel forwarding's throughput (within the spread on IPv6) and about 1.7 times its CPU, with one CPU at 92 to 96% in three of the four NAT runs (a flow's packets stay on one queue, so one CPU, as RSS spreads flows, not packets). **Flow offload takes most of that back:** at the same or better throughput than NAT, the router's busy share falls from 56-74% to 33-47%, and its busiest CPU from 70-96% to 51-77%. It engaged on every flow (`[OFFLOAD]` on each live entry). This is the 10G design's mechanism working in software; how far it goes on real NICs is for hardware runs to show.

### Small packets (pktgen)

Minimum-size UDP, 256 flows, one way, as fast as the client can send (about 1.7 to 2.2 Mpps). kpps the server received, mean of 3 runs of 10 s; the router's CPU.

| Case | IPv4 kpps | IPv6 kpps | busy | max1 | core |
|---|---|---|---|---|---|
| kernel | 1,183 ± 52 | 1,107 ± 23 | 47-50% | 52-53% | - |
| stateless | 1,101 ± 9 | 946 ± 42 | 85% | 87-90% | 3-5% |
| rules-nolog | 648 ± 37 | 565 ± 27 | 82-87% | 86-90% | 6-7% |
| rules | 416 ± 19 | 399 ± 22 | 85-87% | 88-93% | 7-8% |
| nat-nolog | 531 ± 11 | 534 ± 13 | 83-87% | 87-92% | 7-8% |
| nat | 384 ± 15 | 365 ± 23 | 87-89% | 92% | 6-11% |
| offload | 370 ± 12 | 346 ± 6 | 86-87% | 89-90% | 6-8% |

Kernel forwarding isn't CPU-bound at 1.1 to 1.2 Mpps (half the router's CPU; the rest is lost before the router, in the virtual path). Everything with a ruleset is: the router's CPUs are 85 to 90% busy. A stateless pair costs little; connection tracking and the rule walk take forwarding to 530-650 kpps; the connection log's record rows take it to 370-420 kpps. Offload doesn't help, as expected: one-way UDP is never established. These flows are the worst case for the rule walk, as a flow with no reply stays `new` and walks the pair's rules to its accept on every packet; a flow with replies takes the established shortcut after its first packet.

**A defect this found, fixed (A-745).** The first small-packet runs, on the commit before this one, gave rules at 247 kpps (IPv4) and 276 (IPv6), with the core at 22 to 24% of a CPU. A connection record's log line matched `ct state new`, which holds for every packet until a reply is seen, so every packet of these flows went whole to the connection log, and the reader wrote each flow again as a "lost event" every few seconds (4 flows made 37 records). Records now match `ct state new ct status ! confirmed`, the first packet only: the same runs give 416 and 399 kpps, the core 7 to 8%, and 4 flows make their 4 records, plus any packets of a flow's first burst that raced its first packet (their own connections, which lose the insert). `TestARecordLogsOnlyTheFirstPacket` covers it, and fails on the old compiler. The rest of the log's cost here is rule evaluation: each accept has a record row beside it, which a `new` packet walks too. Mangle rows logged the same way: TP-1, [A-754](../spec/14-decisions.md), (see [Logging cost](#logging-cost-2026-11-11) below).

## Scaling: vCPUs and queues

The router VM's vCPUs (`cores`) and the queues on both its test NICs (`queues=` on the virtio NIC, 1 when unset), changed through the hypervisor's API with a reboot between shapes; the client and server stayed at 6 vCPUs and 4 queues. 3 runs each, IPv4 / IPv6; per-packet means NIC offloads off. Small packets are the pktgen runs above, NAT case.

| Router | TCP GSO, nat (Mb/s) | Per packet, nat (Mb/s) | Per packet, offload (Mb/s) | Small, kernel (kpps) | Small, nat (kpps) | busiest CPU, per-packet nat |
|---|---|---|---|---|---|---|
| 2 vCPU, 1 queue | 20,561 / 20,958 | 4,238 / 3,865 | 6,063 / 5,770 | 566 / 546 | 112 / 108 | 100% |
| 4 vCPU, 1 queue | 20,910 / 20,435 | 4,264 / 3,843 | 6,031 / 5,831 | 561 / 552 | 113 / 107 | 100% |
| 6 vCPU, 1 queue | 20,745 / 20,237 | 4,520 / 4,179 | 5,941 / 5,750 | 557 / 546 | 115 / 110 | 100% |
| 2 vCPU, 2 queues | 21,395 / 20,285 | 6,878 / 6,321 | 8,413 / 7,035 | 927 / 904 | 217 / 200 | 99% (both CPUs) |
| 4 vCPU, 4 queues | 21,707 / 21,028 | 8,164 / 7,245 | 8,554 / 8,695 | 1,183 / 1,107 | 384 / 365 | 70-96% |
| 6 vCPU, 6 queues | 20,348 / 21,583 | 8,292 / 8,534 | 9,912 / 7,440 | 1,295 / 1,248 | 423 / 405 | 80-84% |

- **Queues decide it, not vCPUs.** With one queue per NIC, all receive work lands on one CPU: the busiest CPU sits at 100% and the others idle, so 2, 4 and 6 vCPUs give the same numbers (NAT per packet about 4.2 Gb/s, small packets about 110 kpps through NAT). Each queue added with a vCPU behind it scales: small packets through NAT go 112, 217, 384, 423 kpps for 1, 2, 4, 6 queues, and per-packet NAT 4.2, 6.9, 8.2, 8.3 Gb/s.
- **The scaling flattens past 4.** From 4 to 6 queues small-packet NAT gains 10%, with the router's CPUs 70-73% busy and none above 79%, not saturated: the client sends on 4 queues, so its 256 flows land unevenly on the router's 6, and the VMs share the host's cores. A single flow can never use more than one CPU.
- **Flow offload helps most where CPU is short:** with one queue it lifts per-packet throughput from 4.2 to 6.0 Gb/s (+40%) at two thirds of the busiest CPU instead of all of it; with 2 queues from 6.9 to 8.4 Gb/s.
- With GSO on, every shape gives 20 to 22 Gb/s: the virtual path, not the router, is the limit there.
- **For the real box:** give each port as many RSS queues as there are cores to serve them, and keep flow offload available for the pairs that carry bulk traffic. Small packets through the full rule set scale about linearly with queues up to 4, at roughly 100 kpps per queue on this host.

## CPU use, in short

- With GSO end to end (offloads on), forwarding 21 Gb/s takes about a third of 4 vCPUs whatever the ruleset, and the core 1 to 2% of one.
- Per packet, NAT and the rule set take a CPU to saturation at about 8 Gb/s of 1500-byte packets; flow offload brings the busiest CPU down to about half.
- Small one-way packets saturate every CPU that has a queue once there's a ruleset; with one queue, one CPU is at 100% and the rest idle.
## Caveats

- **VMs on one host.** virtio-net between VMs on one bridge, with vhost on the host: no wire, no NIC, no PHY. The numbers show the kernel's path (routing, nftables, conntrack, the flowtable) on this CPU, not a NIC's: no driver offloads, no RSS hardware, no interrupt moderation, no hardware flow offload.
- **GSO hides per-packet cost.** With the offloads on, virtio moves 64 KB segments, so 21 Gb/s is 42,000 packets a second. A real router sees wire-size packets after GRO, so the per-packet tables are the closer guide.
- **A desktop-class host,** shared with other VMs: run-to-run spread is up to 15% in the per-packet runs. Treat differences smaller than the standard deviation as none.
- The client and server are VMs on the same host, so they compete with the router for the host's cores, and the sender can be the limit (kpps sent by pktgen varies by case for that reason).
- `/proc/stat` is sampled for 5 s in the middle of each run; steal is excluded from `busy`.
- One direction only, client to server; NAT66 is masquerade on the WAN port, which the product supports but is the exception on IPv6.

## Logging cost, 2026-11-11

Asked for: profile first, then TP-1, the NFLOG copy, lost events, the IP database, anything else that lowers the cost per packet, and drop logging under attack, each measured. Same VMs, same shape: the router at **4 vCPUs and 4 queues** per virtio NIC, client and server at 6 vCPUs and 4 queues; linux-lts 6.18.60. Each number is the mean of 3 runs of 10 s unless it says otherwise. The suite now also runs `flintwall-logd` beside the core, as on a box, and records its CPU; a test build of the core takes `--pprof-listen` (loopback only; the shipped build has no such flag), and `KPERF=1` adds the kernel's `perf` profile. New commands: `connflood` (new TCP connections from many clients, at fixed rates) and `dropflood` (a flood at the WAN zone's dropping, logging default, while allowed traffic runs), with `flood.c` as the generator; `rules-geo` loads a country and an AS database of documentation ranges only.

### Which process reads what

- **The core (`flintwalld`)** builds connection records (`internal/recon/fw/connlog.go`). It reads the connection log's NFLOG group, 65534, and conntrack's events. Before this work: through a library, a 256-byte copy range (the library's `Bufsize` is the copy range, not whole packets), no sequence numbers, a receive buffer asked as 16 MiB but capped by `rmem_max` at 208 KiB, and conntrack's new, update and destroy events through a second library, which on any error stopped and redialled after two seconds.
- **`flintwall-logd`** reads the operator's group (`log-group`, 0 by default: `log=yes`, `log-default`, invalid, untracked, unzoned), whole packets, with sequence numbers and an 8 MiB buffer. It also receives every connection record from the core, as the `connection` topic. Without logd (a development run) the core reads the operator's group itself.

### Profile first: where the CPU goes

| Load | Router busy | Core (pprof) | Where |
|---|---|---|---|
| Small packets, rules (one-way UDP, 256 flows, ~420 kpps) | 87-89% softirq | about 1% | The kernel: `nft_do_chain` 17%, set lookups (`pipapo_get_avx2`, `nft_lookup_eval`, `nft_set_do_lookup`) 26%, meta and ct reads 6%. The core is idle; records are first packets only (A-745) |
| Small packets, mangle row (before TP-1) | 92% | 7% | `queued_spin_lock_slowpath` 30% (NFLOG's per-group lock, every CPU logging every packet twice), netlink building (`__nla_reserve`, `nfulnl_log_packet`, `ctnetlink_glue_build`) 9% |
| 10,000 new connections a second (before) | 24% | 59% of a CPU | conntrack's events through the library 32% (updates included), records turned into JSON and back for logd 15-19%, garbage collection 16-20%, NFLOG through its library 9-12%, sending to logd 9% |
| 25,000 a second (after steps 1-3) | 41% | 83% | JSON both ways 28%, moving the history up one per record 14% plus memmove 11%, logd's field quoting 13%, GC 19%, the readers 8% |

**CPU per process.** Everything else on the router is idle; HA, DHCP, DNS and the other daemons aren't running in this lab. `core` and `logd` are each process's CPU as a share of one CPU from `/proc`, which includes softirq time charged to whatever was running, so under a packet flood a few percent of it isn't theirs (pprof put the core at about 1% in the small-packet runs where `/proc` said 4 to 9%).

| Load (router 4 vCPU, 4 queues) | busy (all CPUs) | softirq | core | logd |
|---|---|---|---|---|
| Small packets, rules, after | 88% | 87% | 5-9% (pprof ~1%) | 0-1% |
| Small packets, mangle, before / after TP-1 | 87% / 86% | 85% | 18-22% / 7-10% | 0-1% |
| 10k new connections/s, before (tp1) / after (all steps) | 24% / 13% | 7% / 6% | 59% / 16-19% | 8% / 10% |
| 25k new connections/s, before / after | 69% (IPv4) / 32% | 18% / 15% | 180% / 42-44% | 20% / 25% |
| 50k new connections/s, before / after | 61% / 65% | 29% / 29% | 111% (losing events) / 95% (losing nothing) | 18% / 49% |
| Drop flood, about 1.2 Mpps sent at the WAN zone plus allowed traffic, after | 86-91% | 85-90% | 6-10% (18-21% with 65,536 spoofed IPv6 sources) | 1-3% |
| Idle, after | 0.1% | 0% | 0.1% (87 MB resident) | 0% (18 MB) |

Nothing else scales with traffic: the conntrack event stream and the log group are read inside the core (the rows above), stats are polled on request, and logd's CPU follows the records it's sent, about 1% per 1,000 records a second.

### Step 1: TP-1, mangle logging (A-754)

A mangle row with `connection-log-mangle` now logs the first packet only (`ct state new ct status ! confirmed`), changes a new flow's later packets on a line of its own with no log, and the rest on a third. `TestAMangleRowLogsOnlyTheFirstPacket` reads each line's conntrack conditions independently and checks every class of packet (first, later-new, established, untracked; both families; with and without passthrough) takes exactly one line, and only the first logs: it fails on the two-line form. MSS clamping matches only SYN and SYN-ACK (`tcp flags & (syn | rst) == syn`), so it logs and rewrites those alone, in both directions: `TestAClampLogsOnlySynAndSynAck`.

| Small packets, mangle case (NAT plus a DSCP row) | IPv4 kpps | IPv6 kpps | core |
|---|---|---|---|
| Before | 150 ± 1 | 155 ± 6 | 18-22% |
| TP-1 | 344 ± 16 | 320 ± 14 | 7% |
| For comparison, the same with no mangle row | 398 ± 8 | 363 ± 19 | 8-9% |

The spinlock contention went from 30% of the router's CPU to nothing; a record still says `mark-discard dscp 0>10`.

### Step 2: the copy range (A-757)

The connection log's group never copied whole packets: the library's `Bufsize` is NFLOG's copy range, and it was 256 bytes. `parsePacket` reads at most IPv4's 60-byte header and 60 bytes of TCP, or IPv6's 40 bytes, its extension headers (a hop-by-hop and destination options together come to 72 bytes in the test, more is possible) and TCP's 60. The group sees first packets only, which are SYN-sized, so there's nothing to cut: no change, and no measurable gain was there to find. The copy stays at 256, now set by the core's own reader (`nflogHeaderNeeds`), and `TestAHeaderCopyKeepsTheRecord` holds the records equal from the copy and from whole 1,400-byte packets, both families, TCP with a full set of options, UDP, ICMP, and IPv6 with extension headers in front of TCP; its control shows a 120-byte copy loses the MSS behind those headers. The operator's group, read by logd, copies whole packets at most `log-rate` a second each.

### Step 3: lost events (A-756)

The core reads both sockets itself now: 32 MiB receive buffers forced past `rmem_max` (status shows the 64 MiB the kernel gives), NFLOG's sequence numbers on, its messages batched up to 64 or 10 ms, and conntrack's new and destroy events only. A sequence gap is counted exactly (`lost-log-messages`) and said once per tick in the records as a `messages-lost` record with the count, so a missing record is never silent; a full event socket is counted (`event-overruns`) and reading carries on. A message for a connection already recorded no longer starts it again (`late-messages`), and a race loser is counted (`first-packet-races`) rather than written a second time as a lost event: before, one flow of the small-packet flood was written up to 8 times. `connflood`, rules case, many clients (256 addresses on IPv4, 65,536 on IPv6, random source ports), both families:

| New connections/s | Before: core | Before: what went wrong | After: core | After: what went wrong |
|---|---|---|---|---|
| 10,000 IPv4 | 59% | nothing | 30% | nothing |
| 25,000 IPv4 | 180% | 24 lost events | 83% | nothing |
| 50,000 IPv4 | 111% | 226,000 events lost (the reader stopping and redialling), 65,000 connections never recorded (`lost-starts`, the pending limit) | 116%, saturated | events behind by more than 5 s: written from the log message (`lost-events` 256,000, still recorded), 4,200 not recorded |
| 100,000 IPv4 | 60% | 438,000 lost events | 59% | the kernel dropped 591,000 log messages: counted exactly and said in the records |
| 10,000 to 100,000 IPv6 | 35-104% | after the IPv4 floods the old reader had stopped seeing destroy events at all: every IPv6 connection was written as a lost event | 36-116% | as IPv4 |

`TestALostMessageGapIsSaidOnce`, `TestSeqGap`, `TestAFloodWritesEachConnectionOnce` (fails if a late message starts a connection again), `TestARaceLoserIsCountedNotWritten` (its control: a connection whose event really was lost is still written) and `TestNetlinkParsers` (both families, new and destroy events packed together, an update left out) cover it.

### Step 4: the IP database (A-759)

Lookups take the lock for reading, a cache of 65,536 answers is emptied at every swap under the write lock, `AS<n>` is made once and organisations interned, and country and AS are read in whole and locked (`MAP_POPULATE`, `mlock`) before they replace the old ones; city stays on demand. MaxMind's real files couldn't be measured here (the lab has no licence key, and none is wanted): GeoLite2 Country is about 9 MB and ASN about 10 MB per MaxMind's own listings, `(unverified)` on a box; the lab used a generated database of documentation ranges, 3.4 MB and 5.9 MB, 65,536 IPv6 networks and 768 IPv4 ones. GeoLite2 is released on Tuesdays and Fridays, and `check-interval`'s 12-hour default picks a release up within 12 hours: no change.

| | Before | After |
|---|---|---|
| One lookup, cached (benchmark) | 244 ns, 4 allocations | 57 ns, 1 allocation |
| Lookups from 32 threads at once | 315 ns each | 95 ns each |
| Core at 10k connections/s, IPv4 / IPv6, database loaded | 37% / 46% | 37% / 39% |
| Core at 25k connections/s, IPv4 / IPv6 | 105% / 103% | 99% / 102% |
| Geo's share of the core's profile at 25k/s, IPv6 | 3.6% of a CPU | 1.6% |

Plainly: the lookups weren't what limited the connection log, only a few percent of it, so the end-to-end gain is small; the change is kept for the swap (a new release no longer stalls records while it's read in, and an answer can't come from the old one), and for lookups from more than one thread. `TestGeoCacheAnswersAsTheDatabase`, `TestADatabaseSwapEmptiesTheCache`, `TestLookupsDontWaitForEachOther` and `BenchmarkGeo`.

### Step 5: anything else (A-758, A-761, and options)

**Built, A-761: records to logd without JSON.** At 25,000 connections a second the core spent a quarter of its time turning each record into JSON and back for logd, a quarter moving its 50,000-record history up by one for every record, and a fifth quoting fields for logd. A record now lists its own fields (held equal to its JSON by `TestConnectionEntryWithoutJSON`), the history is trimmed an eighth at a time, and logd's fields quote plain ASCII directly (byte for byte `encoding/json`'s, `TestFieldsJSONIsEncodingJSONs`):

| New connections/s, database loaded | Core before (A-759 only) | Core after A-761 | Lost after |
|---|---|---|---|
| 10,000 IPv4 / IPv6 | 37% / 39% | 15% / 17% | nothing |
| 25,000 IPv4 / IPv6 | 99% / 102% | 44% / 46% | nothing |
| 50,000 IPv4 / IPv6 | saturated, events behind | 95% / 97% | nothing: 498,000 records for 500,000 connections, the rest `first-packet-races` and late events still recorded |

**Built, A-758: record lines test the state first. No clear gain.** Measured back to back, alternating the build before and after twice, 6 runs each, small packets through the rule set: IPv4 510 → 554 kpps (+9%), IPv6 519 → 493 (−5%), each with a spread of about ±25. The same build with the connection log off gives 630 / 613, so the record lines still cost 10 to 20%, but not in their set lookups: nft's fixed cost per rule (a `new` packet still walks every record line, now failing at its first expression) is what's left. Kept, as it's only the order of the same test, and can't be slower; the real saving would be not walking them at all (below). The sessions differed too: the same `rules` case gave 444 kpps in the first session of the day and 558 in a later one, so only back-to-back numbers are compared here.

**Options, not built**, with what the profile says they'd save:

- *One set per rule, not one per service.* In the typical rule set `pair_LAN.WAN` is 62 lines with 46 set lookups; a rule with `dst-service=dns,dot` is a line per service. A rule's services in one concatenated set would cut LAN to WAN's lookups for a new packet by about a third. Set lookups are 26% of the router's CPU in the small-packet runs, so roughly 8 to 10% more small-packet throughput, at the cost of a set per rule and losing the shared, live-updated service sets.
- *A verdict map on `l4proto . dport` per pair*, jumping to each rule's own chain: one lookup instead of a walk, for pairs whose rules match on services. The biggest gain (the walk is most of the 450 against 1,100 kpps gap between the rule set and a stateless pair) and the biggest change; it needs the rule order kept where rules overlap.
- *Conntrack's table:* `nf_conntrack_buckets` was 262,144 and `max` 1.5 million on this 24 GB VM; the connection floods peaked at 420,000 entries, well inside both. Both are settings already (`/firewall/connection-tracking`); nothing to change.
- *Flowtable per zone pair:* already per pair (`offload=on`); it helps bulk TCP (the baseline's per-packet tables above), never one-way floods.
- *Queues:* `channels` on an interface sets combined queues and is unset by default, leaving the driver's. The baseline showed small-packet forwarding scales with queues up to 4; the image could default `channels` to the CPU count on NICs that allow it. Not built: it's per-NIC, the hardware decides, and the setting exists.
- *Record lines out of the walk:* the connection log off is still 10 to 20% faster for one-way small packets (630 / 613 against 554 / 493 kpps). A record line per accept could become one line per pair ahead of the rules, `ct state new ct status ! confirmed` jumping to a chain of record lines, so a later packet of a new flow tests the state once instead of once per rule. Worth about that 10 to 20% in this worst case and nothing for flows with replies; it reorders when a record's rule is decided, so it needs its own tests that the record still names the rule that accepted.

### Step 6: drop logging under attack (A-760)

`dropflood`, rules case: from the server's side, which is the WAN zone (`WAN -> LAN default-action=drop log-default=yes`, the log at `log-rate`'s 10 a second, burst 5), a flood of minimum-size SYNs or UDP to the client's network, 4 threads, about 1.0 to 1.3 Mpps sent, from one source or spoofed (256 sources on IPv4, inside 198.51.100.0/24; 65,536 on IPv6, inside 2001:db8:b::/64); at the same time pktgen sends allowed one-way UDP from the client on 2 threads (about 1.2 Mpps offered), and a second WAN source sends 64 packets the pair also drops, to see whether another source's drops still reach the log. One run of 10 s per row; core and logd from `/proc`.

| Flood (IPv4 / IPv6) | Allowed forwarded, before counters | After counters (A-760) | Router busy | Lines logged | Reached the log statement (`log-seen`) | The other source's 64 drops, logged |
|---|---|---|---|---|---|---|
| SYN, one source | 345 / 316 kpps | 341 / 324 | 89% | 105 | 3.9 / 3.5 million | 0 / 0 |
| SYN, spoofed | 329 / 333 | 306 / 334 | 87-90% | 105 | 3.9 / 3.7 million | 0 / 5 |
| UDP, one source | 340 / 344 | 347 / 325 | 86-90% | 105 | 3.9 / 3.6 million | 0 / 0 |
| UDP, spoofed | 329 / 342 | 283 / 337 | 88-91% | 105 | 4.1 / 3.8 million | 0 / 0 |

- **The log statement holds the line**: 105 lines in 10 s every time (10 a second, plus the burst), whatever the flood. logd's CPU stays at 1 to 3%, the core's at 6 to 10% (18 to 21% in two runs with 65,536 spoofed IPv6 sources, not profiled), and forwarding of the allowed traffic is what the router has left: about 280 to 350 kpps while it drops 350 to 400 kpps of flood, against 490 to 560 kpps for the same rule set with no flood (4 sending threads rather than 2).
- **The new counters cost nothing measurable.** Allowed forwarding averaged 335 kpps before them and 325 after, inside the run-to-run spread (the spoofed IPv4 UDP run at 283 is one run). Two named counters per packet that reaches a log line, against the rule walk each packet already makes.
- **Status now says what was suppressed**: the pair's `log-lines` and `log-suppressed`, here 105 lines and about 3.8 million suppressed a run. Before, nothing counted it.
- **One attacker hides everyone else's drops.** The limit is one bucket per log line, so a flood from one address uses all of it: the second source's 64 drops were logged 0 times out of 64 in seven runs of eight. That was LOG-1, which step 8 answers (A-763).
- **A per-source budget, tried by hand** (a dynamic set per family, `update @logsrc4 { ip saddr limit rate 1/second burst 2 packets }`, 65,536 entries, 60 s timeout, ahead of the shared limit; the core's reconcile held off so it stayed): with one attacker the log took 14 lines from it and 2 of the other source's drops (its burst), so the other source is seen; with 256 spoofed IPv4 sources, 55 lines and 0 of the other's; with 65,536 spoofed IPv6 sources, 105 lines (the shared limit again) and 0. Allowed forwarding with the meter: 300 to 354 kpps, no measurable cost. So it protects against a few sources, not against a spoofed flood, unless its key is a prefix (a /24 or /64) rather than an address.

**Allowed connections' records under a flood (step 3 and A-761).** A connection's record line has no rate limit: one record per connection, by design. The connection floods above are the measure: with everything built, the core keeps up with **50,000 new connections a second on both families with nothing lost**, at 95% of one CPU, plus 49% for logd; at 25,000 a second it uses 44%. Memory: the core's resident size reached 500 to 600 MB during the 50,000-a-second floods (750 MB before A-761), from about 75 MB idle: the live connection join (`byConn`) at its 200,000 limit, the pending table, the 50,000-record history and the garbage collector's headroom; `lost-joins` counts what the join's limit pushed out (those connections' live view, and with `connection-log-send=both` their end records). Disk: about 450 bytes a record, so 50,000 a second is about 22 MB/s, and the default 512 MiB quota turns over in under 30 s: under such a flood the history is minutes long, and the oldest records go first, as the quota says. Above 50,000 a second the reader saturates; the kernel then drops log messages, which are counted and said in the records as `messages-lost`.

### Step 7: what the connection log costs now, for the Rust question

After steps 1 to 5, with the database loaded: **16-19% of one CPU at 10,000 new connections a second, 42-46% at 25,000, 95% at 50,000**, losing nothing on either family up to 50,000 (about 1% of a CPU per 1,000 records a second), with logd taking another 10%, 25% and 49% to receive them. The core's profile at 25,000 a second is now garbage collection 38%, writing records to disk as JSON 15%, the two readers 15%, sending to logd 12%, building records 9%. A connection flood above 50,000 a second saturates the reader's goroutine; the kernel then drops log messages, which are counted and said in the records. On the box, records were never the small-packet limit: at 420 kpps of one-way UDP the core is about 1%. A Rust reader would take out the GC share (about a third), not the rest; the cheaper next steps in Go would be the disk write without `encoding/json` (as A-761 did for logd) and fewer allocations per record. Step 9 took them.

### Step 8: a per-source budget for drop logging (A-763), 2026-11-11

LOG-1, answered with option 3: a pair setting `log-default-per-source` (off by default, or a rate; burst 2 unless given) gives each source network, its /24 or /64, a budget of its own on the pair's `log-default` line and its rules' `log=yes` lines, ahead of the line's shared limit, in a dynamic set per family of at most 65,536 networks kept 60 s. What a network's budget holds is counted (`log-per-source-held`), as is anything from a network a full set has no room for (`log-per-source-set-full`), which then has the shared limit alone; status shows the networks tracked (`log-per-source-networks`).

Same lab and shape as step 6, in one session: `dropflood rules` (the budget off) and `dropflood rules-budget` (`1/second`), alternated twice, so 16 runs of 10 s each way. The suite's victim changed for this: it now sends from another network than the attacker's (203.0.113.77 and 2001:db8:b:1::77, where it was inside the attacker's /24 and /64), and one packet at a time at 5 a second, 50 in a run (`flood.c` sent its 64 as one burst at the start before, which is why step 6 caught it once: the burst raced the flood's start). The attacker sends about 1.0 to 1.1 Mpps from one address, or spoofed across a /24 (IPv4, 256 sources) or the low 16 bits of a /64 (IPv6, 65,536 sources).

| Flood, IPv4 / IPv6 | Allowed forwarded, budget off | Budget on | Lines a run, off / on | The victim's 50 drops logged, off | On |
|---|---|---|---|---|---|
| One source | 354 ± 9 / 332 ± 11 kpps | 348 ± 12 / 329 ± 15 | 105-110 / 22-23 | 0 to 5, and none in 8 runs of 16 | 7 to 11, in every run |
| Spoofed inside one /24 or /64 | 347 ± 19 / 325 ± 13 | 336 ± 16 / 318 ± 14 | 105-110 / 22-23 | the same | the same |

- **The second network's drops reach the log during a flood**, in all 16 runs with the budget on: 10 or 11 of its 50 a run (its burst of 2, then 1 a second), against 0 to 5 with it off, and those only in the flood's first instant. The attacker's own lines went from the shared limit's 105 to 12 (its burst, then 1 a second).
- **A spoofed flood inside one /24 or /64 counts as one source**: the same 22 or 23 lines and the same victim lines as one address, with `log-per-source-networks` at 2 per family (the attacker's network and the victim's). Nothing came near filling the set, and `log-per-source-set-full` stayed 0.
- **Forwarding isn't measurably worse**: the allowed traffic's means differ by 1 to 3% between off and on, inside the spread of either (± 9 to 19 kpps); the same as the hand-made meter in step 6. The core stayed at 5 to 10% of a CPU, and logd fell from 2-3% to about 1%, as it receives a fifth of the lines.
- What's held is counted exactly: a run's `log-seen` (3.3 to 4.0 million) less its `log-held` is its lines.
- Not covered by a lab run: sources spread over more networks than the shared limit's rate, which no per-source key can tell apart from many real sources, and a set filled to 65,536 (needs 65,536 networks in 60 s; IPv4's documentation ranges have 3 /24s). The unit test `TestAFullBudgetSetIsCounted` covers the full set on IPv6, reading the compiled lines independently.

### Step 9: the connection log's own CPU, again (A-764), 2026-11-11

What step 7 left: garbage collection 38% of the core's profile at 25,000 new connections a second, each record turned into JSON for the disk 15%, the submits to logd through `encoding/json` 12%. Changed, with nothing a record holds or says changed:

- **A record's line on disk is written by hand** (`Record.AppendJSON`), byte for byte `encoding/json`'s (`TestRecordJSONIsEncodingJSONs`, 5,000 random records with every field set and unset and strings JSON escapes), into space kept from tick to tick, with one write a tick where each record had its own buffer and write.
- **A submit to logd is written by hand** (`appendRequest`), byte for byte `encoding/json`'s (`TestRequestJSONIsEncodingJSONs`), into space the client keeps: a batch of 500 entries went from 764 µs and 2,028 allocations to 127 µs and none (`BenchmarkSubmitJSON`). The shipper sends its queue's own entries instead of a copy, and uses the queue's space again once it's sent.
- **Less garbage per connection**: a pending connection's space is reused once it's a record (`TestAReusedPendingStartsEmpty`), its map for mangle rows made only by a mangle row, addresses and ports formatted in one piece (`TestHostPortIsJoinHostPorts`), a translated address only formatted when NAT changed it (`TestNameTuplesComparesAsStrings`), and the record handed to the logd topic by pointer, not copied. `BenchmarkConnLogFlood` (the log's own work for 1,000 connections, without the sockets): 3.0 ms, 1.9 MB and 19,000 allocations before, 1.35 ms, 0.82 MB and 6,000 after.
- **Found on the way, fixed:** the kernel can give a new connection the id of one that has just ended, and the new one's log message can be read before the old one's destroy event, which comes on the other socket. The message was taken as a late one for the old record and the new connection went unrecorded, counted only as `late-messages` and `events-with-no-message`. A record now keeps its tuple, and a message or destroy event whose tuple differs is another connection's, counted as `reused-ids` (`TestAReusedIDIsANewConnection`, both families): 45 connections in one round of these floods.

`connflood rules-geo` (the IP database loaded), the router at 4 vCPUs and 4 queues, in one session: the build before and after alternated twice, then the after build with the reused-id fix once. Core and logd are `/proc`'s share of one CPU over the run's middle 5 seconds; the profile is pprof over the same 5 seconds.

| New connections/s | Core before (2 runs), IPv4 / IPv6 | Core after (3 runs) | pprof before / after, IPv4 | logd, before and after | Records, before / after |
|---|---|---|---|---|---|
| 10,000 | 15-16% / 16-17% | 7-7.4% / 7.6-9.4% | 16% / 7% | 10% | the same: 100,010 to 100,100 for 100,096 sent |
| 25,000 | 41-42% / 45-46% | 17-19% / 19-21% | 40% / 16% | 23-27% | the same |
| 50,000 | 98-102% / 99-101% | 44-48% / 44-49% | 97% / 47% | 48-52% | the same: 497,350 to 498,350 IPv4 and 500,212 to 500,222 IPv6 for 500,224 |

- **Down by more than half at every rate, on both families**, with the same records, and nothing lost on either side: no `lost-events`, `lost-log-messages`, `lost-starts` or `write-failures` in any run. Resident memory under the floods is a little lower (450 to 540 MB at 50,000 a second, against 455 to 575).
- **Where the time goes now**, 25,000 a second, IPv4, as CPU-seconds of the 5-second profile: before 2.01 (garbage collection 0.72, the tick that makes and writes records 0.60, the shipper 0.31, the readers 0.30); after 0.80 (the readers 0.36, of which the receive system calls 0.16; the tick 0.20; garbage collection 0.13; the shipper 0.08). The readers are now the largest part, and most of them is the kernel's.
- **IPv4's floods lose about 1% of their records, before and after alike**, counted as `late-messages` with as many `events-with-no-message` (2,500 of 250,000 at 25,000 a second; a few dozen on IPv6). The generator's 256 IPv4 sources with random ports repeat a tuple within conntrack's close timeout about that often (250,000² / 2 / 16.7 million is about 1,900), and the kernel reopens the same tuple, so the new connection's message finds the old one's record under the same id and tuple, and can't be told from a late message. It's counted, never silent, and an artefact of the generator's narrow source range; the IPv6 runs, with 65,536 sources, don't show it. Telling the two apart would need the connection's start time on the message; not built.

**For the Rust question: no, the connection log is no longer well above 10% of a CPU at 10,000 new connections a second.** It's 7 to 8% (9% in one IPv6 run), from 15 to 17%. A Rust reader would save the remaining garbage collection, about a sixth of what's left, and none of the system calls; on these numbers a prototype isn't worth building.

### Step 10: a Rust connection log, A/B against Go (A-765), 2026-11-11

Asked for after step 9: any gain is worth having, and real rates are unknown and may pass 50,000 new connections a second. So a prototype was built and measured against the Go log under the same floods, back to back.

**What was built.** `rust/connlog` is `flintwall-connlog`, a helper process that does the connection log's whole hot path: both netlink sockets (the log group and conntrack's new and destroy events, with the same forced 32 MiB buffers, batching, sequence numbers and copy range as A-756 and A-757), the join (pending connections, the live join, late messages, races, reused ids, lost events, denied attempts counted into one record, `messages-lost`), the country and AS lookups from the IP database's own files, and each record's line for the disk and its entry for logd, which it ships to logd's socket itself. The core keeps the file, its rotation and retention, the history, and every action and status; the two talk over a socket pair in length-prefixed frames, and the core writes the helper's lines to disk as they come and reads them as records only when asked. Why this shape: a Rust library through cgo would end the core's static `CGO_ENABLED=0` cross-build, and a helper that only captured and handed the core events would leave the core the GC and encoding, which is what Rust might save. It's opt-in twice over: `--connection-log-helper` exists in the test build only (the `flintwall_test` tag, as `--pprof-listen`), and Go's log is what runs without it. No crates: the system calls (`socket`, `recv`, `recvmmsg`, `if_indextoname`) are declared by hand against the C library Rust's std already links, and the MaxMind file format is read by about 300 lines of its own.

**The records are the Go log's.** `TestConnLogTraceGolden` replays a trace of both sockets' datagrams through the Go readers and join, both families and every kind of record (rules with end records, source NAT with a changed port, a port forward, mangle with DSCP, a connection mark and a reply's MSS clamped, ICMPv6, denied attempts counted, a lost event, a race, a late message, a reused id, an unknown prefix, three lost log messages, names JSON must escape, a byte that isn't UTF-8), checks Go's output against what the scenario means, and keeps it in `rust/connlog/testdata`. `cargo test` replays the same trace and must write the same: disk lines and logd entries byte for byte, and the same counters, each line's sequence number set aside, as Go numbers a tick's records in its map's order. Its control: a changed country, a missing line or a moved number fails it. In the lab, `recordcheck.sh` checked the floods' records against what the flood and the generated database mean, independently of either log (rule, zones, protocol, NAT, interfaces, destination, and both ends' country, AS and organisation); its control, one record's country changed, was caught. Every Go and Rust run below had 0 wrong (every 20th line checked, 30,000 to 50,000 a run), and the same line layout from both. Those runs write more than the 512 MiB quota keeps, so what was left to check was IPv6; a third pair of runs at 50,000 only, which keeps everything, checked both families: 0 wrong of about 25,000 lines each, for Go and Rust, with Go at 43.0% / 51.0% of a CPU and Rust at 37.8% / 38.2% (IPv4 / IPv6), and logd receiving every entry from both.

`connflood rules-geo`, the router at 4 vCPUs and 4 queues, linux-lts 6.18.60, in one session: Go, the Rust helper, and the Rust helper reading with `recvmmsg`, alternated, two runs each, 10 s a rate. CPU is `/proc`'s share of one CPU over the middle 5 s; for Rust, the helper plus what's left in the core (taking the helper's lines and writing them, 1 to 4%). Records are what the log wrote for the connections sent (100,096 to 1,000,192).

| New connections/s | Go: core, IPv4 / IPv6 | Rust: helper and core | Rust with `recvmmsg` | Records, Go / Rust |
|---|---|---|---|---|
| 10,000 | 6.8-7.4% / 10.0-11.2% | 7.0-7.4% / 8.8-9.2% | 6.2-6.8% / 8.4-8.6% | the same: 100,016 to 100,104 |
| 25,000 | 18.8-19.4% / 21.2-22.0% | 16.4-17.0% / 18.6% | 17.8-20.0% / 19.4-20.0% | the same |
| 50,000 | 42.2-45.4% / 46.2-49.6% | 35.8-36.0% / 38.8-39.4% | 35.8-36.8% / 40.8-43.4% | the same: 498,600 to 499,000 IPv4, 500,220 to 500,228 IPv6 |
| 75,000 | 81.2-81.4% / 78.8-79.6% | 56.0-57.0% / 58.4-59.2% | 52.8-54.2% / 55.8-56.8% | Go about 742,000 / 750,040, of which 64,000 to 72,000 / 159,000 written late from the log message (`lost-events`); Rust 747,200 / 750,077, 6 or fewer late |
| 100,000 | 52.8-54.0% / 51.2% (saturated) | 46.6-47.8% / 46.8-47.4% (saturated) | 44.4-45.6% / 43.8-44.4% | Go 465,000-552,000 / 409,000-459,000; Rust 818,000-858,000 / 806,000-863,000 |

- **At 50,000 a second the helper saves about 18% of the log's CPU** on both families (8 to 9 points of one CPU), and 13 to 14% at 25,000; at 10,000 the two are within the spread. Neither lost anything up to 50,000, and both wrote the same records.
- **Above 50,000 the Rust helper keeps up further.** At 75,000 it writes every connection on time where Go writes 9 to 21% of them from the log message after the 5-second wait (still recorded, as A-756 says, but without the event's tuple after NAT), at 70% of Go's CPU; at 100,000 both saturate and the kernel drops, and the helper records 1.5 to 2 times as many.
- **But logd gets less from the helper above 50,000.** Its shipper has the Go shipper's shape (batches of 500, one at a time, at most 10,000 waiting), and at 75,000 a second logd took 290,000 to 480,000 of a run's 750,000 entries from it, against 564,000 from the Go core (IPv6; logd's `received-core` and `dropped-core`, counted from the second Go run on). Up to 50,000 logd received every entry from both, and logd's own CPU was the same either way.
- **`recvmmsg` gained nothing measurable**: the readers' cost is mostly the kernel's work per message, not the calls themselves, as step 9's profile said.
- **Memory**: at 50,000 a second Go's core held 445 to 555 MB; with Rust, the core 146 to 169 MB and the helper 265 to 295 MB, about the same in all (the helper reads its own copy of the country and AS files, 9 MB here).
- **The first Rust build read both sockets and did the join on one thread**, and saturated around 75,000 a second, losing events Go didn't. Readers on threads of their own, handing datagrams to the join through a bounded queue (so a join that falls behind still fills the kernel's queue, and that's counted), are what the table measures. That first round's numbers aren't used: a record check left running from the run before took a CPU during it. The check now runs synchronously, on a sample.
- **Without the sockets**, the same flood's datagrams (20,000 connections, the IP database loaded, no logd): Go 1.79 µs a connection and 14 allocations, Rust 1.24 µs (`BenchmarkConnLogTrace` and `bench_flood_trace`, on a developer machine). Most of the log's cost under a flood is the kernel's, which neither language changes.

**What it would cost to keep**, for A-765: a second toolchain (rustup's stable 1.99.1 and its `x86_64-unknown-linux-musl` target, 1.1 GB, where none was installed before; the builder would need Rust too, and Alpine 3.24 has `rust` and `cargo` 1.96.1 in main), a static binary of 640 KB that cross-builds from a non-Linux host with the toolchain's own `rust-lld` in 6 s, reproducibly, no crates to vendor and no package in the image. And a second implementation of the log's rules to keep equal to the Go one, which the trace test holds only for what the trace covers.

**For the Rust question: not clearly better, so not adopted.** A-765 says what clearly would have been: at least 30% less CPU at 50,000 new connections a second on both families, the same records, and logd receiving at least what it does from Go at every rate. 18% and a worse logd delivery above 50,000 aren't that. What the prototype showed is worth taking into Go instead: readers on goroutines of their own handing batches to the join, rather than each taking the log's lock per message, is what kept the helper on time at 75,000; and logd's delivery above 50,000 is the next limit for both.

### Step 11: the Rust connection log, shipped (A-765), 2026-11-12

The helper was adopted (A-765), for every bit of CPU, accepting the second toolchain. What changed from step 10's prototype, and what's been checked so far.

**logd's delivery.** Step 10's helper sent logd one submit of 500 entries at a time and waited for the answer, as the core's shipper does; above 50,000 a second logd sat idle a round trip per batch while the queue's 10,000 overflowed. logd answers a connection's requests one after another, in order, so the helper now keeps up to four submits on their way on one connection, each up to 2,000 entries or 1 MiB, with at most 32 MiB waiting; past that the oldest go, each counted in `logd-dropped` and said to logd in a `dropped` line, never silently. A broken connection puts what was on its way back at the front, in order (`a_broken_connection_loses_nothing_that_fits`). A tick's entries are one buffer with their ends, not an allocation per record, and the readers receive straight into a batch's space, which the join hands back to be used again.

**The IP database, as A-759 did for Go.** The join is the only thread that looks up, so no lock is taken at all; a cache of the last 65,536 addresses, least recently used out first (it was emptied when full); `AS<n>` and the organisation made once a network; country and AS read in whole and locked in memory (`mlock`) before they replace what's loaded; a new release is a new cache. The core sends the files themselves whenever its database moves (its own refresh, `check-interval`), so the helper needs no access to them. Private, loopback, link-local and unique-local addresses aren't looked up (A-451). Tests, each with a control: `the_geo_cache_answers_as_the_database`, `the_geo_cache_keeps_what_was_used_last`, `a_database_swap_empties_the_geo_cache`, `private_addresses_are_not_looked_up`.

| One lookup, a developer machine (16 cores, 32 threads), four runs each | Go (A-759, `BenchmarkGeo`) | Rust (`bench_geo`) |
|---|---|---|
| Cached, one thread | 55-76 ns, 1 allocation | 21.8-23.4 ns, none |
| Cached, 32 threads at once (wall time over lookups) | 48-110 ns | 1.5-2.4 ns |
| Not cached, one thread | 240-245 ns, 4 allocations | 183-188 ns |
| Not cached, 32 threads | 60-110 ns | 15.1-15.3 ns |

The Go numbers move between runs (its cache is in locked shards, and its first run that day was slower); Rust's threads each have their own cache over the shared files, as the helper's one join thread does, so they don't meet. A-759's figures (57 ns cached, 95 ns at 32 threads) are within Go's range here.

**Supervision and privilege**, checked on the router VM as functions, not timed (the core started by `router.sh` as in the suite, logd in one process with `--connlog-id 992:992`):

- The helper ran as uid 992 with `CapEff`, `CapPrm` and `CapAmb` all 0 and `NoNewPrivs` 1, its parent the core, fds 4 and 5 the core's sockets; logd's socket for it `srw-rw---- root 992`; 9.3 MB of the IP database locked.
- Killed with SIGKILL (by its own pid): started again in 1 s, `helper-restarts` 1, `helper-last-exit` the signal, the alarm raised; three SSH connections made while no helper ran were all recorded, from the core's sockets' queue, with no loss counted.
- `connection-log-engine=go` committed: the helper stopped, the Go log took over, numbering unbroken; `rust` again, a new helper, numbering unbroken.
- The binary renamed away and the helper killed: `helper-state` `failed`, the alarm saying no records are being made, retries backing off; the binary back, running again at the next try.
- A 10,000-a-second flood, both families, through the helper: `recordcheck.sh` 0 wrong of 5,001 and 5,005 lines checked; logd received every entry (`logd-sent` equal to records).

**The suite's whole-box view.** `boxview.sh` now samples every task on the router (each thread and process, kernel threads such as `ksoftirqd` and `kworker` included) and each CPU's user, system, irq and softirq time, three times in each timed run, beside `KPERF=1`'s kernel profile; `run.sh` saves it as `boxview-<label>-<run>.txt`, so anything else using the CPU shows.

**The A/B against Go.** `connflood rules-geo` at 10,000, 25,000, 50,000, 75,000 and 100,000 new connections a second, both families, the router at 4 vCPUs and 4 queues (linux-lts 6.18.63), with the OS tests' VMs stopped: Go and the helper alternated twice (`ENGINE=go|rust`), `KPERF=1` on the second pair, `boxview.sh` in every run. CPU is `/proc`'s share of one CPU over the run's middle 5 s: for Go the core, for Rust the helper plus the core (1.8 to 4.6%). Records are what the log wrote for the connections sent (100,096 to 1,000,192); logd's are its `received-core`. A-765's bar: at least 30% less CPU at 50,000 a second on both families, and logd receiving at least what it does from Go at every rate.

*First round: logd took no more than about 50,000 a second.* With the helper as built, CPU at 50,000 a second was 37 to 41% below Go's on IPv4 and 33 to 34% on IPv6, but logd's delivery above 50,000 wasn't fixed: at 75,000 it received 475,000 to 535,000 of the helper's 747,000 records on IPv4 (448,000 to 518,000 of 750,000 on IPv6), less than from Go (512,000 to 553,000), with the helper's 32 MiB full and its oldest entries dropped, counted. The helper wasn't the limit (its shipper had four submits on their way, its join thread at 45% of a CPU); logd was. Its profile under the flood was `encoding/json`'s decoder and the allocation and garbage collection behind it, on one goroutine per connection that read a submit, decoded it, served it, and only then read the next, so it took about 50,000 entries a second on one connection whatever the sender did. Go's core has the same ceiling (553,000 at 75,000 a second), hidden behind its own shipper's one submit at a time.

*The fix, in logd (`internal/logd/server.go`).* Submits on a connection are decoded ahead, up to 4 at once, each on a goroutine of its own, and served one after another in the order they came, so replies and entries stay in order. Anything other than a submit waits until every submit before it has been answered, and is then read and served as before, so a `follow` still takes the connection over with nothing read past it. `TestSubmitsDecodedAheadAreServedInOrder` sends 30 submits, a status between them, a broken submit and one more, all at once, and checks the replies' order, every entry in order by its own numbering, the status counting the 15 submits ahead of it, and the submit after the broken one never served; both break checks (the status not waiting, a submit served after the failure) fail it. On the router, a quick check at 75,000 a second took delivery from 559,000 / 484,000 to every one of 747,210 / 750,075 records; then the whole A/B again, which the table is:

| New connections/s | Go: core, IPv4 / IPv6 | Rust: helper and core | Less CPU, by mean | logd's CPU, Go / Rust | Records, Go / Rust | logd received, Go / Rust |
|---|---|---|---|---|---|---|
| 10,000 | 7.6-8.0% / 9.8-10.2% | 6.0-6.4% / 7.8-8.0% | 21% / 21% | 10% / 10% | the same: 100,022 to 100,102 | every record, from both |
| 25,000 | 20.0-20.6% / 21.6-23.0% | 13.6-14.6% / 16.6-17.8% | 31% / 23% | 24-26% / 25-29% | the same: 247,791 to 250,118 | every record, from both |
| 50,000 | 44.8-48.2% / 49.8-52.8% | 29.8-30.8% / 34.0-34.4% | **35% / 33%** | 49-53% / 56-60% | the same: 498,564 to 498,891 IPv4, 500,224 to 500,230 IPv6 | every record, from both, but 2,348 of one Go IPv6 run (`dropped-core`) |
| 75,000 | 70.2-75.8% / 64.8-77.4% | 50.4-51.0% / 52.6-53.2% | 31% / 26% | 43-46% / 87-99% | Go 718,000-741,000 / 681,000-750,044, of which 88,000-198,000 late, from the log message (`lost-events`); Rust 747,109 / 750,075, 6 or fewer late | Go 532,000-582,000 (72 to 79% of its records); Rust every record in the run without `perf`, 97% with it (719,000 / 726,000) |
| 100,000 | 42.6-50.2% / 40.6-48.8% (saturated) | 35.6-43.2% / 34.2-42.2% (saturated) | 15% / 15% | 22-29% / 55-74% | Go 332,000-488,000; Rust 789,000-856,000 | Go 192,000-298,000; Rust 701,000-816,000 (89 to 98% of its records) |

- **A-765's bar is met.** At 50,000 a second the helper and core together use 33 to 35% less CPU than Go's core on both families (each pair, run against run: 33.5% and 36.1% on IPv4, 30.9% and 35.6% on IPv6), with the same records and nothing lost on either. And logd receives at least what it does from Go at every rate, every record up to 75,000. The first round, before logd's change, gave 39% and 34% at 50,000: the run-to-run spread is a few points.
- **Records.** Every record check found 0 wrong (every 20th line, 29,000 to 45,000 a run; as in step 10 the quota keeps only the IPv6 half of a full round). Up to 50,000 both write the same. At 75,000 the helper writes every connection on time, Go writes 12 to 29% of them late from the log message, and in the `perf` run left 19,000 / 132,000 unrecorded (`lost-starts`). At 100,000 both saturate; the helper records 1.7 to 2.4 times as many.
- **The price is logd's CPU.** It now does the work it used to skip: at 75,000 a second 87 to 99% of a CPU against Go's 43 to 46%, which only received about three quarters. Up to 50,000 logd costs about the same either way (Rust's a few points more at 50,000: logd decodes on more goroutines at once). Per record it's about as much as the helper, and nearly all of it is `encoding/json` decoding the submits. That is the next limit, for both engines: a hand-written decoder for a submit's entries, as A-761 and A-764 did for the encoding, would cut most of it.
- **Memory** at 50,000 a second: Go's core 444 to 534 MB; the core 153 to 166 MB and the helper 282 to 333 MB with Rust.

**What else uses the CPU.** `boxview.sh`'s three 1-second samples in each run, averaged, as a share of one CPU (each process's figure includes the softirq time the kernel charged to it while it ran), and each CPU's time by class:

| IPv4, run without `perf` | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | Softirq, each of the 4 CPUs |
|---|---|---|---|---|---|---|---|---|---|
| 50,000, Go | logd 56 | core 50 | `ksoftirqd` 5 | the sampler's shell 2 | `qemu-ga` 0.3 | | | | 29% |
| 50,000, Rust | logd 61 | helper 31 | `ksoftirqd` 5 | core 3 | the sampler's shell 2 | `jbd2` 0.3 | | | 28-29% |
| 75,000, Go | core 98 | logd 57 | `ksoftirqd` 11 | the sampler's shell 1 | | | | | 44-45% |
| 75,000, Rust | logd 136 | helper 65 | `ksoftirqd` 11 | core 4 | the sampler's shell 2 | `rcu_preempt` 0.3 | `jbd2` 0.3 | | 44-46% |

In the `perf` runs, `perf` itself took 3 to 9%, and the suite's own conntrack count (`conntrack` and `awk`, from `sample.sh`) 18% at 75,000 a second. Nothing else showed: every other task on the router was at 0.3% or less. So the box's CPU under a connection flood is the kernel's packet path and netlink, as softirq spread evenly over the four CPUs (116% of a CPU in all at 50,000, 180 to 190% at 75,000, the same with either engine), plus the connection log and logd; nothing besides kernel, core, helper and logd matters. The kernel's profile at 75,000 (IPv4, `perf` over every CPU, the top 60 symbols) is the same with either engine: `nft_do_chain` 5.0-5.5%, interrupt entry 5%, `queued_spin_lock_slowpath` 2.9-3.1% (NFLOG's group lock), the rule set's set lookups (`pipapo_get_avx2`, `nft_lookup_eval`) 3.7-4.0%, netlink building (`__nla_reserve`) 1.6-1.8%, conntrack's lookups 2.4-2.6%; with Go the core's `ConnLog.Tick`, `evictJoins` and garbage collection are next, with Rust logd's `encoding/json` decoding and allocation.

### Step 14: flintwall-logd in Rust, A/B against the last Go logd (A-801), 2026-11-12

logd was rewritten in Rust (A-801). The A/B: `connflood rules` (one rule, the connection log on, logd as on a box with `--connlog-id`, its defaults, which route no `connection` entry anywhere, so logd's work is reading each submit, routing it and counting it) at 50,000 and 75,000 new connections a second, both families, router at 4 vCPUs and 4 queues (linux-lts 6.18.63), the core and helper the same in every run, and logd alternated: the Rust one, then the last Go one (`cmd/flintwall-logd` as it was, with A-770's hand decoder), twice. logd's CPU is `/proc`'s share of one CPU over each run's middle 5 s; "received" is logd's `received-core` over the run against the helper's records.

*First round.* The Rust logd as first built read each submit into new entries, a string apiece and their fields as strings, and static musl's allocator is slow: a 500-entry submit took 1.13 ms in a Linux container against A-770's 0.54 ms for Go (`bench_submit`). logd took 14.2-14.6% at 50,000 and 23.2-24.0% at 75,000, against Go's 10.2-12.0% and 18.0-19.8%: more CPU, though every record was received by both. *The change:* a connection reads each submit into the last one's entries, which keep their strings' space, with an entry's fields in one buffer, so reading allocates next to nothing once a connection is going: 0.54 ms a submit, static musl in WSL. The whole A/B again:

| New connections/s | logd, Rust, IPv4 / IPv6 | logd, Go, IPv4 / IPv6 | Less CPU, by mean | Received, both | Router busy, Rust / Go |
|---|---|---|---|---|---|
| 50,000 | 8.6-8.8% / 9.4-11.2% | 10.4-11.4% / 11.4-12.6% | 20% / 14% | every record (498,737 to 500,231 a run), none dropped (`dropped-core` 0) | 36.7-43.2% / 36.8-41.6% |
| 75,000 | 14.4-16.2% / 14.2-15.0% | 17.6-19.8% / 17.8-18.8% | 18% / 20% | every record (746,737 to 750,080 a run), none dropped | 53.1-58.4% / 53.9-59.4% |

- **The Rust logd uses 14 to 20% less CPU than the Go one** at both rates and families, and delivers the same: every record the helper made, in both rounds. The helper and the core are the same build either way (helper 23 to 47%, core 1.2 to 4.0%), so the difference is logd's.
- What logd costs per entry is now mostly the kernel's: reading the socket. The rule walk for an entry no rule takes is a few comparisons.
- The router's own busy share moves with run-to-run spread (±3 points), as logd is a small part of it at these rates.

## Scaling: rule counts and the rest of the firewall, 2026-11-12

Asked for: at 75,000 new connections a second, make sure nothing else slows the box down, look for other limits (the kernel, and rule shapes that are Flintwall's and not the operator's), and get numbers for how rule counts change throughput, the first connection's cost most of all (new connections a second and setup time), not only steady traffic; then the other parts of the firewall, mixed realistic rule bases, geo and AS sets, both families.

**In short.** The kernel walks a rule at about 20 ns for each new connection (and each packet of one-way traffic); steady traffic never walks the rules. Flintwall's own shape was the larger cost: a rule's record line repeated its match, doubling the walk, and logged mangle rows tripled theirs, so 1,000 rules held the box to 25,000 new connections a second, at 87 µs of router CPU each, and one-way traffic to 66 kpps. Fixed: a rule's match is tested once (A-767), a run of port rules is one verdict map (A-769), a mangle row's match is tested once (A-773), and the others this found: the connection log's readers ran with the log off (A-768), logd decoded each record with `encoding/json` (A-770, 65% of a CPU at 75,000 a second, now 18%), empty raw and mangle chains cost every packet a hook (A-771), and a `buckets` value the kernel rounds was rewritten, rehashing the whole conntrack table, every 30 seconds (A-772); a `flint` script line over 64 KiB stopped the script. After: 1 to 1,000 port rules cost the same, 32 to 34 µs a connection with the log on and 18 with it off, a ceiling of 150,000 new connections a second (over 200,000 with the log off), one-way traffic at about 1,050 kpps, and the router at 51 to 53% at 75,000 a second, where the connection log (helper and logd) is now the largest userspace cost and the kernel's packet path the rest. Still costly, and not Flintwall's shape: NAT when its ports toward one destination fill (the lab's floods all go to one server), a rate-limited rule (one lock), and rules that aren't port rules alone (still one line each, 20 ns).

### Step 12: method

Same lab and shape as steps 9 to 11: the router at **4 vCPUs and 4 queues** per virtio port, client and server at 6 vCPUs and 4 queues, linux-lts 6.18.60, the Rust connection log (A-765) and logd running. New in the suite ([test/lab/throughput/](../../test/lab/throughput/)):

- **`connrate <case>`**: new TCP connections at fixed rates from the many clients (256 addresses on IPv4, 65,536 on IPv6, random ports), and `flood.c` now reads the answers: each SYN carries its send time in microseconds as its sequence number, which the SYN-ACK acknowledges plus one, so the round trip through the router (the SYN's first-packet path, the SYN-ACK's reply path) comes from the answer alone. Four reader threads on one fanout group; their own drops are counted, so a slow reader isn't taken for loss in the router. Per rate: connections answered (of those sent), setup time p50, p90, p99, p99.9, and the router's CPU, softirq and each process. conntrack is emptied between rates. One row a rate in `connrate.tsv`.
- **Ceiling** is the highest rate with at least 99.5% answered. **µs/conn** is the router's CPU per new connection, busy share times 4 CPUs over the rate, at 25,000 a second, which every case answers in full: a connection is a SYN through the rules, a SYN-ACK and the client's RST on the established path. **Setup time** at 2,000 a second is one SYN at a time; at 25,000 and up the generator sends bursts of 64 per thread, so its p50 includes queueing behind the burst, which grows with the router's cost per SYN: read it as relative.
- **Small packets** are the baseline's pktgen run: one-way UDP, 256 flows, every packet still `new` and walking the pair's rules to its accept, the worst case for a rule walk.
- **`scalegen.sh`** writes each case from words, on top of `base.flint`: `n<N>` filler rules on LAN to WAN, each its own TCP port, that the test's traffic walks past; `hit`, the rule that accepts the test's TCP 5201 and UDP 9, last unless `first`, `mid` or `default` (no hit, the pair's default accepts); `fdrop` for dropping fillers; `log` for `log=yes` on every rule; `nolog` for `connection-log=off`; `list` (the fillers as one rule of N ports) and `svc` (each filler its own service); and the other parts of the firewall (NAT, mangle, zones, sets, geo, AS, limits, offload, stateless, policy routing, conntrack's size). Every case sets `/firewall/conntrack max-entries=4000000` (buckets 1,000,000), so the floods' closing entries (10 s each) never fill the table, except the case that measures a small table.
- **`kshape <shape> <n>`**: no core, a hand-written table of n rules in one shape, to separate the kernel's cost per rule from the shape Flintwall writes (`kshape.sh`).
- Numbers are one run per rate and family (two runs of 8 s for small packets, one in step 12's second half); the run-to-run spread is about ±5% for CPU and ±10% for small packets on this shared host.

### Step 12a: the kernel's own cost per rule, apart from Flintwall's shape

`kshape`: no core, a table of its own with `ct state established,related accept`, `ct state invalid drop` and then n rules, each its own TCP port, that the test's SYNs and UDP walk past to the last, which accepts them. Both families; µs/conn at 25,000 a second; small packets are one-way UDP through the same rules.

| Shape | Rules | Ceiling (new conns/s), IPv4 / IPv6 | Router µs per connection | Setup p50 at 25k (µs) | Small packets (kpps) |
|---|---|---|---|---|---|
| Conntrack and one rule | 1 | over 300,000 / 200,000 | 14.7 / 15.2 | 746 / 770 | 1,186 / 1,097 |
| One line a rule (`plain`) | 100 | 200,000 | 17.1 / 17.1 | 826 / 841 | 896 / 920 |
| One line a rule | 1,000 | 100,000 | 34.2 / 34.9 | 2,003 / 2,034 | 197 / 175 |
| Flintwall's shape before A-767 (`fw`): a record line, then the verdict line, both with the match | 100 | 150,000 / 200,000 | 23.4 / 23.8 | 1,192 / 1,212 | 450 / 430 |
| The same | 1,000 | **25,000** | **70.1 / 71.5** | 5,168 / 5,279 | **69 / 71** |
| A-767's shape (`fwchain`): the match once, going to a chain with the record and the verdict | 1,000 | 100,000 | 34.7 / 34.7 | 2,046 / 2,061 | 194 / 178 |
| The 1,000 ports in one set (`set`) | 1,000 | 200,000 | 15.0 / 14.7 | 743 / 770 | 1,145 / 1,108 |
| One verdict map to a chain a rule (`vmap`, A-769's shape) | 1,000 | over 300,000 / 200,000 | 15.0 / 16.2 | 818 / 830 | 1,080 / 1,139 |

- **The kernel's rule walk is about 20 ns a rule for a new connection** on this host (1,000 one-line rules add 19.5 µs to the 14.7 µs a connection costs with one), and the same per packet for one-way traffic, which is every packet of it: 1,000 rules take small-packet forwarding from 1.1 to 0.19 Mpps. A set or a map of the same 1,000 ports costs nothing measurable over one rule.
- **Flintwall's own shape doubled it.** A record line ahead of each verdict line, each with the rule's match, made a first packet test every rule twice, and the record line's two conntrack tests on top: 87 ns a rule where a plain line costs 20. At 1,000 rules that was 70 µs a connection, a ceiling of 25,000 new connections a second and 70 kpps of one-way traffic, against 34 µs, 100,000 and 190 kpps for the same rules as plain lines. A-767's shape is exactly the plain lines' cost; A-769's map is the set's.
- Empty base chains, as a table with no mangle or NAT rows has (filter at raw and mangle priority on prerouting, forward and postrouting, and nat on prerouting and postrouting): 16.0 / 16.6 µs a connection against 14.7 / 15.2 without, and at 100,000 a second 31.4% of the router against 27.4%. See step 12b.

### Step 12b: rule counts on one pair, before and after

`connrate` and small packets through Flintwall, LAN to WAN, the test's rule after n fillers (each its own TCP port, accepting), the pair's default a drop; the connection log on (the default) or off. *Before* is the build as of A-765; *after* is the build with A-767 to A-772. Ceiling is the highest rate at least 99.5% answered of 25k, 50k, 100k, 150k, 200k and 300k before, and 2k, 25k, 75k, 150k and 200k after; µs/conn at 25,000 a second. IPv4 / IPv6 throughout.

| Rules on LAN to WAN | Log | Ceiling before | Ceiling after | µs/conn before | µs/conn after | Small packets before (kpps) | After |
|---|---|---|---|---|---|---|---|
| 1 | on | 150,000 | 150,000 | 37.4 / 38.4 | 32.3 / 33.4 | 1,043 / 1,064 | 1,035 / 1,073 |
| 10 | on | | 150,000 | | 32.0 / 33.9 | | 1,099 / 1,078 |
| 100 | on | 100,000 | 150,000 | 44.8 / 44.2 | 32.3 / 33.4 | 389 / 393 | 1,047 / 1,091 |
| 250 | on | 50,000 | 150,000 | 52.0 / 52.6 | 32.6 / 32.6 | 202 / 180 | 1,071 / 1,085 |
| 1,000 | on | **25,000** | **150,000** | **86.6 / 86.7** | **34.1 / 33.0** | **66 / 69** | **1,100 / 1,001** |
| 1 | off | 200,000 | over 200,000 | 24.2 / 24.6 | 18.2 / 17.8 | 1,048 / 1,070 | 1,055 / 1,077 |
| 10 | off | 200,000 / 150,000 | | 23.7 / 24.8 | | 1,094 / 1,029 | |
| 100 | off | 150,000 / 200,000 | | 26.6 / 27.2 | | 785 / 714 | |
| 250 | off | 150,000 | | 29.4 / 30.1 | | 488 / 468 | |
| 1,000 | off | 50,000 | over 200,000 | 42.4 / 42.9 | 18.6 / 18.4 | 176 / 173 | 1,095 / 1,083 |

**Each change's part**, measured with a build of A-767 and A-768 alone (the old logd, no rule maps, the empty chains), in the same session as *after*:

| 1,000 rules, IPv4 / IPv6 | Ceiling | µs/conn | Small (kpps) | At 75,000 a second: router busy, logd |
|---|---|---|---|---|
| Log on, before | 25,000 | 86.6 / 86.7 | 66 / 69 | saturated |
| Log on, A-767 and A-768 | 75,000 | 53.9 / 54.1 | 175 / 174 | 95.5 / 96.1%, logd 63 / 64% |
| Log on, after (with A-769 to A-772) | 150,000 | 34.1 / 33.0 | 1,100 / 1,001 | 53.3 / 52.2%, logd 18.5 / 18.0% |
| Log off, before | 50,000 | 42.4 / 42.9 | 176 / 173 | saturated |
| Log off, A-767 and A-768 | 75,000 | 39.7 / 40.5 | 180 / 182 | 59.7 / 59.9% |
| Log off, after | over 200,000 | 18.6 / 18.4 | 1,095 / 1,083 | 25.7 / 27.8% |
| 250 rules, log on: before, A-767 and A-768, after | 50,000, 75,000, 150,000 | 52.0, 43.7, 32.6 | 202, 476, 1,071 | |

A-767 took a first packet's walk from two lines a rule to one, which is all of its gain with the log on and none of it with the log off (the record lines aren't compiled then). A-768 took the helper's 25% of a CPU at 100,000 a second away with the log off. A-769's map took the walk out altogether for port rules. A-770 is logd's: at 75,000 a second, 63 to 68% of a CPU with `encoding/json` and 17 to 19% after, the same records delivered.

**At 75,000 new connections a second**, after: the router at 51 to 53% of its 4 CPUs whatever the rule count, 1 to 1,000 (softirq 33%, the connection log's helper 35 to 40% of a CPU, logd 17 to 19%, the core 2 to 4%), every connection answered, setup p99 1.7 to 2.9 ms in the generator's bursts. Before, 75,000 wasn't one of the rates: at 50,000 the router was at 43% with one rule, 52% with 100, 61% with 250, and saturated (86% answered) with 1,000; at 100,000, 87% with one rule (logd 92 to 97% of a CPU, the helper 52%), saturated with 250.

**Setup time** for a connection on its own (2,000 a second, one SYN at a time): 134 to 163 µs p50, 194 to 322 µs p99, after, with any number of rules, both families. Before, only the burst numbers exist: p50 1,249 µs with one rule and 5,630 with 1,000 at 25,000 a second, which is the burst queueing behind a SYN that cost 87 µs of CPU; after, 1,183 to 1,246 at any count.

The rest, after, 1,000 rules, the log on:

| Case | Ceiling | µs/conn | Small (kpps) | At 75,000 a second: router busy |
|---|---|---|---|---|
| The test's rule first | 150,000 | 32.6 / 33.3 | 1,078 / 1,067 | 52.5 / 51.9% |
| last (the table above) | 150,000 | 34.1 / 33.0 | 1,100 / 1,001 | 53.3 / 52.2% |
| no rule matches; the pair's default accepts | 150,000 | 33.1 / 33.9 | 1,132 / 1,041 | 52.3 / 51.8% |
| the 999 fillers drop | 150,000 | 32.5 / 36.0 | 1,115 / 993 | 52.8 / 51.1% |
| `log=yes` on every rule | 150,000 | 32.3 / 34.1 | 1,100 / 988 | 51.7 / 51.8% |
| each filler its own service (`dst-service`, a set a rule) | 150,000 | 33.6 / 47.0 | 1,107 / 1,034 | 53.2 / 51.9% |

- **Position, action and logging no longer matter** for port rules: a run of them is one map lookup (A-769) wherever the matching rule is, and a rule's log, record and verdict are in its own chain, met only by what it matches (A-767). The 47.0 µs is one run; its 75,000 row is as the rest.
- **The deny check**: with the fillers dropping, 2 s of SYNs to a filler's port (10005) through the map got no answer, and the test's port, the positive control, every one, both families, on the lab's kernel.
- What's still linear is a run of rules that aren't port rules alone (an address, an alias, a time, a source port): those stay a line each, at about 20 ns a rule for a new connection (step 12a), so 1,000 of them cost what plain lines do, 34 µs a connection, not the 70 they cost before A-767.
- A rule's `dst-port` takes at most 256 entries, so the case of one rule holding 1,000 ports was refused at commit (`must have 0 to 256 elements`). **One rule of 249 ports** behind the test's rule: before, ceiling 150,000, 38.4 / 38.9 µs, 1,092 / 1,013 kpps; after, 150,000, 33.3 / 33.4 µs, 1,027 / 1,109 kpps. A list in one rule is one set lookup, so it was already cheap before: what A-769 does for a run of rules is what an operator could do by hand with one rule, without losing a rule each.

**Steady traffic doesn't walk the rules.** Established TCP, 8 streams, NIC offloads off so each packet is handled alone (the baseline's per-packet case), 2 runs of 10 s, through 1 rule and through 1,000:

| Rules, IPv4 / IPv6 | 1,500-byte packets, before (Mb/s) | after | 590-byte packets (`-M 536`), before | after |
|---|---|---|---|---|
| 1 | 8,480 / 6,819 | 7,708 / 8,579 | 3,304 / 3,042 | 3,454 / 3,196 |
| 1,000 | 8,078 / 7,094 | 8,481 / 8,548 | 3,276 / 3,276 | 3,292 / 3,098 |

The same within the run-to-run spread (about ±15% here): an established packet takes the pair's established line, its first after the pair's counter, and never reaches a rule, before as after. What rule count costs is new connections and one-way traffic, which every packet of is still `new`.

### Step 12c: the rest of the firewall

After (A-767 to A-772), each case on top of one rule on LAN to WAN, the log on, both families, one run a rate. Ceiling, µs/conn at 25,000 a second, the router's CPU at 75,000, and small packets as above. The reference is *one rule* (`n0`): 150,000, 32.3 / 33.4 µs, 51.2 / 51.6%, 1,035 / 1,073 kpps.

| Case | Ceiling | µs/conn | Router at 75k | Small (kpps) |
|---|---|---|---|---|
| 12 more zones, a policy for each of their 196 pairs (`zones12`) | 150,000 | 36.6 / 33.8 | 52.2 / 52.2% | 961 / 969 |
| A 10-entry alias dropped ahead (`set10`) | 150,000 | 33.3 / 33.1 | 52.2 / 52.3% | 1,034 / 904 |
| An AS alias of 20 AS numbers rejected ahead (`asn-block`) | 150,000 | 36.5 / 35.7 | 55.8 / 57.0% | 1,068 / 1,040 |
| `limit=1000000/second` on the test's rule (`limit`) | 150,000 | 32.3 / 32.5 | 50.9 / 51.0% | **372 / 392** |
| Flow offload on LAN to WAN (`offload`) | 150,000 | 34.1 / 34.1 | 52.3 / 52.3% | 1,055 / 1,051 |
| Both pairs `tracking=stateless` (`stateless`) | over 200,000 | 17.9 / 20.3 | 24.0 / 27.4% | 1,071 / 948 |
| conntrack at 262,144 entries, 65,536 buckets, overflowing at 75k (`ct262144`) | 150,000 | 33.6 / 33.9 | 57.0 / 58.0% | |
| **One masquerade on WAN, both families** (`nat1`) | **75,000** | **55.5 / 61.1** | **91.1 / 91.1%** | 1,086 / 995 |
| 99 source NAT rows for other sources, then the masquerade (`nat100`) | 25,000 | 60.0 / 60.2 | 99.1 / 99.3% | 1,013 / 979 |
| **100 mangle rows in forward, before A-773** (`mangle100`) | **25,000** | **79.4 / 77.1** | **99.4 / 99.7%** | **136 / 134** |
| The same, after A-773 | 75,000 | 49.0 / 48.3 | 80.2 / 81.5% | 446 / 414 |

- **Late in the session the host got slower** (one rule went from 32.3 to 40.6 µs a connection and from 51 to 64% of the router at 75,000 a second, with nothing changed on the router), so the cases run then were measured again back to back with one rule as their reference, in the same session:

  | Same session, IPv4 / IPv6 | µs/conn | Router at 75k | Small (kpps) |
  |---|---|---|---|
  | One rule (the reference, run first and last) | 40.8, 40.6 / 40.2, 39.0 | 65.5, 64.4 / 62.5, 63.2% | 636 / 788 |
  | A 10-entry alias dropped ahead | 41.9 / 39.2 | 65.8 / 65.2% | 546 / 690 |
  | 250 interface names on the LAN zone (a zone takes at most 256) | 41.3 / 38.6 | 65.5 / 62.5% | 601 / 708 |
  | 100 policy routing rules ahead of main, both families (`prt100`) | 41.3 / 39.4 | 66.1 / 62.3% | 598 / 804 |
  | 100 dest-NAT rows on WAN in (`dnat100`), for LAN to WAN traffic | 44.0 / 39.4 | 70.1 / 64.4% | 728 / 732 |

  None of them costs anything that shows beside the reference; 100 dest-NAT rows add perhaps 3 µs on IPv4, within two runs' spread.
- **Alias size**, the same way (one rule first and last as the reference, then a blocklist of each size dropped ahead of the test's rule; past 4,096 entries an alias's own `entries` won't take them, so 10,000 and 100,000 came as a blocklist does, by URL from the router's loopback, `url-refresh`, loaded in 4 s; the IPv4 half stops at 65,536, the non-neighbouring addresses 198.18.0.0/15 holds):

  | IPv4 / IPv6 | µs/conn | Router at 75k | Small (kpps) |
  |---|---|---|---|
  | One rule (first, last) | 41.1, 40.8 / 38.6, 38.7 | 68.1, 66.2 / 62.2, 62.2% | 619, 634 / 746, 765 |
  | 10 entries | 42.7 / 39.4 | 66.0 / 62.2% | 532 / 776 |
  | 2,000 | 41.6 / 39.0 | 64.7 / 63.6% | 562 / 717 |
  | 10,000 | 43.7 / 40.3 | 65.9 / 63.1% | 565 / 626 |
  | 65,536 / 100,000 | **45.1 / 49.4** | **79.4 / 76.2%** | **517 / 640** |

  Up to 10,000 entries a set is free; at 100,000 (and 65,536 on IPv4) it costs about 4 to 10 µs a connection, 14 points of the router at 75,000 a second, and 15% of one-way small packets: an interval set's lookup grows with it.
- **Zones, pairs and sets cost nothing that shows.** The dispatch is two verdict maps whatever the zone count, and a set lookup is one expression however many entries; an AS alias is a set of the networks the database gives for its AS numbers.
- **A rate limit is one lock.** The kernel's `limit` keeps one bucket per line, under a spinlock every CPU takes for every packet that reaches it: one-way small packets through a limited rule stop at 372 / 392 kpps on 4 CPUs whatever the rate set, where the same rule without one passes 1,035 / 1,073. New connections don't notice (one packet each reaches it). The kernel's, not Flintwall's shape; a limit belongs on what's meant to be limited, which is what a rule's `limit` is for, and is said in the catalogue now.
- **A full conntrack table** costs about 5 points of the router at 75,000 a second (early drop finding room), and every connection was still answered.
- **NAT is the dearest part of the firewall for new connections here, and most of that is the test's shape.** One masquerade halves the ceiling and adds 23 to 28 µs a connection, nearly all in softirq (80% of the router at 75,000, against 33% without). The kernel's profile at 50,000 a second has `nf_conntrack_tuple_taken` at 20% of all CPU time and the hashing under it (`__siphash_unaligned` 12%, `hash_conntrack_raw` 3%): the translation looking for a free source port. Every connection of the flood goes to one server address and port from one masquerade address, which has 65,535 ports, while conntrack holds each closed connection 10 s: at 25,000 a second that's 250,000 connections wanting a port toward the same destination, so nearly every new one has to search. `static-port=no` (random ports) changes nothing (56.6 to 58.6 µs). Holding closed connections 1 s instead of 10 (`tcp-close-timeout=1`, both runs back to back): at 25,000 a second, 25,000 connections want a port toward the server and fit, and NAT's extra softirq is 7.4 µs a connection (32.8 against 25.4 without NAT); at 75,000, which overfills the ports again, it's 18 µs. So the search follows how full that one destination's ports are, and a translation itself costs about 7 µs, the second log message included. Real traffic goes to many destinations, each with a port space of its own; but a box masquerading a busy client population to one server (a proxy, a single cloud endpoint) would meet the same search. At 75,000 a second the router saturates, and the connection log falls behind (340,000 to 510,000 log messages lost of 600,000, counted and said in the records), as each connection is two log messages with NAT (the rule's record and the translation's). 99 more source NAT rows ahead of the masquerade, for other sources, add about 5 µs.
- **Mangle rows are walked by every packet of every flow**, and before A-773 each logged row was three lines with its match on each, per family: 100 rows were 600 lines, a sixth of the ceiling and an eighth of the small-packet rate. A-773 tests a row's match once and keeps the three lines in a chain of the row's own: the ceiling went from 25,000 to 75,000 and small packets from 135 to 430 kpps. What's left (49 µs against 32 for one rule, about 57 ns a row for each of a connection's three packets) is the walk itself: a passthrough row applies with every other that matches, so mangle rows can't be one first-match map as port rules are (A-769). A hundred is many for mangle rows; ten cost about 1.7 µs a connection.

### Step 12d: what uses the box at 75,000 new connections a second

`boxview.sh` in every timed run, three 1-second samples, each process as a share of one CPU, and each CPU's softirq; after, IPv4 / IPv6:

| Case at 75,000 a second | 1 | 2 | 3 | 4 | Softirq, each of the 4 CPUs |
|---|---|---|---|---|---|
| 1 rule, the log on | helper 42 / 42 | logd 22 / 17 | core 2 / 2 | `ksoftirqd` 1 | 33% |
| 1,000 rules, the log on | helper 47 / 42 | logd 22 / 21 | core 2 / 3 | `ksoftirqd` 2 / 1 | 33-34% |
| 1,000 rules, the log off | core 0.3 / 2 | `ksoftirqd` 0.3 | | | 21-22% |
| The realistic base (geo and AS sets), `perf` running | helper 55 / 67 | logd 34 / 38 | `perf` 10 / 8 | core 4 / 5 | 39-42% |

- **Nothing else uses the box.** Besides the kernel's packet path, which is softirq spread evenly over the four CPUs, there's the connection log (the helper and logd) and the core at 2 to 5%; every other task was at 2% or less, `kworker` and `ksoftirqd` included. The suite's own tools are in the samples too and aren't the box's: `sample.sh`'s conntrack count (`conntrack -L` into `awk`, 15 to 25% of a CPU at 75,000 a second, run after the timed window, so not in the *router busy* figures) and the sampler's shell (2%).
- **The connection log is now most of what new connections cost in userspace**: at 75,000 a second the helper takes 42 to 47% of a CPU (55 to 67% with geo and AS lookups for each record) and logd 17 to 22% (A-770; 63 to 68% before). With the log off the box's whole cost is the kernel's: 26 to 28% of the router at 75,000, 18.6 µs a connection, the same with 1 rule or 1,000.
- **The kernel's profile** (`perf record -a`, `KPERF=1`) wasn't useful for the rule walk in these VMs: with the router saturated by 1,000 rules before the fixes, `nft_do_chain` was 3% of the samples, as softirq time is mostly attributed to the interrupt entry here. The kernel shapes of step 12a, measured A against B, are what separates the rule walk's cost.

### Step 12e: the real-box load at 75,000 new connections a second

The realistic rule base (bogons, a dozen service rules, a country blocked, 20 AS numbers rejected, the test's rule only to two countries, as an operator might write it) at 75,000 a second, after, both families, in one session: alone, and then with what a box runs beside the firewall (`conf/realbox.flint`): Kea's DHCPv4 server on LAN, HA as a lone primary whose peer isn't there (keepalived with an instance on each test port, holding their VIPs, and conntrackd syncing to a peer on a link of its own), and the DNS resolver. No `perf`. The box view's top 8, as a share of one CPU, averaged over its three samples:

| 75,000 a second | Router busy | Softirq, each CPU | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
|---|---|---|---|---|---|---|---|---|---|---|
| Realistic, IPv4 | 65.5%\* | 46-47% | helper 59 | logd 37 | `ksoftirqd/1` 5 | `ksoftirqd/3` 5 | `ksoftirqd/0` 4 | `ksoftirqd/2` 4 | core 4 | the suite's shell 2 |
| Realistic, IPv6 | 65.6% | 41-42% | helper 54 | logd 32 | core 4 | `ksoftirqd` ×4, 3 each | | | | the suite's shell 2 |
| With DHCP, HA and DNS, IPv4 | 78.8% | 54-55% | helper 65 | logd 40 | `ksoftirqd` ×4, 9 to 10 each | | | | core 6 | the suite's shell 2 |
| With DHCP, HA and DNS, IPv6 | 75.8% | 44-46% | helper 60 | logd 36 | **conntrackd 21** | core 6 | `ksoftirqd` ×4, 3 to 4 each | | | |

\* step 12d's session, with `perf` running; this session's IPv4 row without the services is the same case.

- **Every connection was answered** in all four, and the records kept up (the helper's geo and AS lookups are its extra 10 to 20 points over the one-rule cases).
- **The services add 10 to 13 points of the router at 75,000 a second**, nearly all softirq and conntrackd, not DHCP or VRRP: Kea and keepalived were idle (no clients, adverts every second). conntrackd is HA's connection sync, which takes every connection's events from the kernel and sends them to the peer: 21% of a CPU while it ran. It didn't stay up: it exited at start and the core started it again at each reconcile, which is the open M12 item (conntrackd and Alpine's library, [roadmap](../spec/13-roadmap.md)), and each start resyncs the table (the cause, found since: Alpine's `libnetfilter_conntrack` without our patch aborts conntrackd at the first timestamped entry; the image now carries the patched one, and the core paces restarts and says why, A-774). So this row is an HA box with a sync daemon that keeps restarting; what a working conntrackd costs at 75,000 a second is the 21% seen while it ran, plus the kernel building every event for it.
- **The resolver didn't start** in the test core (no unbound process), so DNS isn't in these numbers; with no clients asking it, it would only have been idle. The cause was the suite's, not the product's: `router.sh` started the core without `--dns-dir`, which the image's init script always gives, and with none the core runs no resolver. It said nothing about it, which was the product's fault: `/ip/dns` now says `not run` and why (A-776), and `router.sh` gives `--dns-dir` for the real-box case. Its load is measured on its own in step 13.
- So at 75,000 new connections a second the box's consumers are, in order: the kernel's packet path (softirq on every CPU), the connection log's helper, logd, HA's conntrackd when it runs, and the core at 4 to 6%. Nothing else showed.

### Step 13: the DNS resolver under query load, 2026-11-12

The resolver as the core configures it (`/ip/dns` forwarding to an upstream, the firewall on, DNS from the LAN zone accepted), measured on its own, since the real-box run had none (step 12e). `TestDNSResolverLoad` in [test/net/dns_load_linux_test.go](../../test/net/dns_load_linux_test.go), with `FLINTWALL_DNS_LOAD=1`: the box, a LAN client and an upstream unbound are namespaces on one lab VM (6 vCPUs, linux-lts 6.18.60, unbound 1.25.2), joined by veth; unbound is pinned to CPUs 0 to 3, as the router's 4 vCPUs, and the load generator ([dnsload](../../test/lab/throughput/dnsload/main.go), UDP, each socket keeping its queries in flight, matched by id) to the other two. The upstream answers any name under the test's zone. 8 s a case, both families to the box (the upstream over IPv4), A and AAAA. Its CPU is its process's own, from `/proc`; softirq for the packets isn't in it.

| Case, IPv4 / IPv6 to the box | Answered a second | Lost | p50 / p99 | unbound, share of one CPU | unbound CPU a query |
|---|---|---|---|---|---|
| Cache hits, 1,000 names, 16 in flight | 196,906 / 210,130 (A); 198,200 / 204,607 (AAAA) | 0 | 35 to 39 µs / 101 to 219 µs | 76 to 79% | 3.8 to 3.9 µs |
| Cache hits, 512 in flight | 222,064 / 209,213 (A); 220,939 / 206,463 (AAAA) | about 2,420 each run (0.1%) | 0.7 to 0.8 ms / 3.3 to 5.4 ms | 75 to 77% | 3.4 to 3.8 µs |
| Misses, every name new, forwarded to the upstream, 512 in flight | 36,744 / 37,014 | 1,102 / 1,059 | 9.8 to 10.0 ms / 13.8 to 14.0 ms | 84 to 85% (the upstream 16%) | 22.8 to 23.2 µs |
| One query at a time | 47,406 / 45,694 | 0 | 20 µs / 39 to 45 µs | 29% | 6.0 to 6.3 µs |

- **unbound runs one thread**: the generated config sets no `num-threads`, so it's unbound's default, 1 (`num-threads` is `Later` in the catalogue, default 1). One thread answered about 200,000 cached queries a second at three quarters of a CPU, and the generator's two CPUs were as much the limit as unbound. The losses at 512 in flight are a burst overrunning one socket's receive queue, at the queue depth, not the rate.
- **Misses** cost about 23 µs of unbound's CPU each with an upstream that answers at once, and 37,000 a second filled one thread; with a real upstream's tens of milliseconds, a miss's cost is waiting, not CPU, and unbound's 1,024 queries in flight a thread (`num-queries-per-thread`'s default for one thread) bound them, at about 50,000 a second for a 20 ms upstream.
- **Not a bottleneck candidate.** A network of a few thousand hosts asks some hundreds to a few thousand queries a second, which is 1 to 2% of one CPU at these costs, against the hundreds of thousands one thread answers; the box's forwarding (step 12) runs out long before. A box that serves DNS to a very large population would want more than one thread, which is `num-threads` and `max-concurrent-queries` built (both `Later` now): a choice for the operator, not a defect.
- **Sanity:** every answer in the hit cases was NOERROR with no other code; the miss case moved the upstream's own CPU and unbound's miss counter (595,812 misses, 14.1 million hits in the run, `requests-exceeded` 0).
- **Caveats:** one run a case; generator, box and upstream on one VM, so the shares are of a VM's vCPU and nothing crossed a NIC; the 4-CPU pinning stands in for the router's shape, but unbound used one CPU of it.

### Step 12: caveats

- **One run a rate**, on a shared host: CPU figures move by about ±5% and small packets by ±10% between runs; a single 25,000-a-second CPU figure can be off by a few µs (one IPv6 run of 47 µs among 33s is that). Before and after were measured in one session where they're compared.
- **`buckets` was rewritten every 30 seconds in most runs** (A-772, found on the way): every case set `buckets=1000000`, which the kernel keeps as 1,000,448, so the core rehashed the conntrack table each reconcile. That was in the before runs and in the after runs up to step 12c's first part alike; the fix went in for the later ones. It adds a spike every 30 s, not a cost a connection, and both sides of each comparison had it.
- **The suite's own tools run on the router**: the conntrack count after each timed window, and the box sampler, are in the box view, not in *router busy*.
- **The connection floods aren't real traffic**: one server address and port, SYN, SYN-ACK and the client's reset, the conntrack entry closing for 10 s. That's what makes NAT search for ports (step 12c); a real box's connections carry data, last longer and go to many places.
- **The VM's `perf`** attributes softirq mostly to the interrupt entry, so it can't show the rule walk's share; the kernel shapes (step 12a) do that.
- **Commit time** through `flint` from a script, one command a row, the router at 4 vCPUs: 1,000 rules 6.1 to 8.8 s, before and after alike; 1,000 rules each with a service of its own (2,016 commands) 16.6 s; 250 rules 1.1 s. A 100,000-entry blocklist comes by URL: see step 12c.

## Repeat on 10G hardware

- The same four cases, both families, with `run.sh` unchanged: the client and server as two machines on 10G ports, the router on the box, its ports as `eth1` and `eth2` (or `IN`/`OUT` in `router.sh`).
- Per-packet runs with the NICs' own GRO on (the realistic setting) and off, and small packets with pktgen from a separate machine, which a real 10G line needs (one VM's pktgen gave about 2 Mpps here).
- Flow offload against real NICs: whether the flowtable's software path keeps 10G at 1500 bytes with a core to spare, and whether any NIC offers `flags offload` (hardware flow offload) at all.
- Interrupt and queue placement: RSS queues per port against the box's cores, as the per-packet runs here were limited by one flow's CPU.
- The connection log under a flood of new connections (many short TCP connections, not one-way UDP), which this baseline didn't do.

## How to run it

From the repo's top in Git Bash, with root SSH to three VMs set up as above (test NICs `eth1`; the router's `eth1` toward the client and `eth2` toward the server), and the binaries built for linux/amd64 outside the repo:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o <scratch>/flintwalld ./cmd/flintwalld
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o <scratch>/flint ./cmd/flint
CLIENT=root@<client> ROUTER=root@<router> SERVER=root@<server> OUT=<scratch>/out \
FLINTWALLD=<scratch>/flintwalld FLINT=<scratch>/flint LABEL=4cpu-4q \
  bash test/lab/throughput/run.sh setup pair case kernel case rules case nat case offload small nat summary
```

`teardown` stops the core, flushes the router and takes the peers down. The VM shape (vCPUs, queues) is set on the hypervisor between runs and named by `LABEL`.

The scaling runs (step 12), on the same setup, with `CONNLOG_HELPER` and `FLINTWALL_LOGD` built too and `GEO_DIR` holding a database of documentation ranges:

```sh
# Rule counts: connection rates and setup time, then small packets, on one commit of each case
SECS=8 RUNS=2 RATES="2000 25000 75000 150000 200000" ... bash test/lab/throughput/run.sh setup   scale gen-n999+ct4000000 scale gen-n999+nolog+ct4000000 scale gen-n999+fdrop+ct4000000
# The kernel's own cost per rule, no core
... bash test/lab/throughput/run.sh kshape plain 1000 kshape fw 1000 kshape vmap 1000
# Summaries
sh test/lab/throughput/scalesum.sh <out dir>
```

Case words are in `scalegen.sh`; a case acknowledging warnings it means (a geo alias's data, a dest-NAT row with no accept path) takes `ACK=W-FW-01,W-ADDR-IFACE,W-FW-31,W-FW-41`, and the real-box case `NODHCP=0`.

# M0 spikes

Throwaway tests that answer the questions in [the roadmap](../../docs/spec/13-roadmap.md) before the design relies on them. This is not product code.

Each test runs in network namespaces inside one disposable VM, so it can't touch a real network. Each one checks a positive control too, and fails if the control fails, because a broken probe would otherwise pass every deny test.

## Running

On a VM running Alpine with `linux-lts`, as root. [../lab/proxmox-vm.sh](../lab/proxmox-vm.sh) builds one on Proxmox.

```sh
apk add iproute2 iproute2-ss nftables iputils conntrack-tools
sh 01-established-pin.sh
sh 02-stateless-fib.sh
sh 03-partial-reload.sh
# From a dev machine: cd connlog && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o ../connlog-bin
# Copy it beside the scripts as ./connlog, then:
sh 04-connection-log.sh
apk add wireguard-tools-wg coreutils
sh 05-wireguard-no-touch.sh
sh 06-alias-scale.sh
apk add ppp-daemon ppp-pppoe accel-ppp
sh 07-pppoe.sh
# Both need the connlog binary as well
apk add tcpdump
sh 10-ipv6.sh
sh 11-mangle-log.sh
apk add dhcpcd
sh 12-ipv6-more.sh
sh 13-return-path.sh
apk add iperf3 jq
sh 14-offload-ingress.sh
```

## Results

| Spike | Question | Status |
|---|---|---|
| [01](01-established-pin.sh) | Does a moved flow leak with a plain established accept, and does the pin stop it, while same-zone failover keeps working? | **Passed.** 15 packets leaked without the pin, 0 with it, and 0% loss moving within a zone. IPv4 and ICMP only |
| [02](02-stateless-fib.sh) | Does `fib daddr . mark oifname` at raw priority skip conntrack for exactly the right traffic? | **Passed.** 0 entries for the stateless pair, and 1 for the stateful control, in both directions. IPv4 only, not at line rate, and with no policy routing yet |
| [03](03-partial-reload.sh) | Can chains be replaced atomically, keeping set contents, named counters and conntrack entries? | **Passed.** 20 reloads during traffic, with no loss and everything kept |
| [04](04-connection-log.sh) | Can one record per connection hold zones, interfaces, rule, NAT rules and all addresses? | **Passed**, for outbound source NAT, a port forward, hairpin NAT with both kinds, and a denied connection. Cost at a high connection rate isn't measured |
| [05](05-wireguard-no-touch.sh) | Does changing one peer leave the others alone, is an MTU change live, and do allowed addresses stay out of routing? | **Passed.** No loss on the other peer, its handshake and roamed endpoint unchanged, MTU live, no route from `0.0.0.0/0` |
| [06](06-alias-scale.sh) | What do large aliases cost on 4 GB, and how should they update? | **Passed, and changed the design.** See below |
| [Forwarding](forwarding/) | How fast does the reference box forward with the firewall, NAT, PPPoE and CAKE? | **Passed for normal packets.** See below |
| [10](10-ipv6.sh) | Do the established pin, stateless pairs, connection log, NPTv6, Packet Too Big and aliases work on IPv6? | **Passed.** See below |
| [11](11-mangle-log.sh) | Can a connection record say what mangle really did, and does clamping work both ways? On IPv4 and IPv6 | **Passed, and changed the design.** See below |
| [12](12-ipv6-more.sh) | Partial reload, WireGuard and PPPoE on IPv6, and what an MTU under 1280 does | **Passed, with a design change.** See below |
| [13](13-return-path.sh) | With two WANs, do replies leave by the WAN a connection came in on? On IPv4 and IPv6 | **Failure reproduced, fix passed, and added to the design.** See below |
| [14](14-offload-ingress.sh) | Which interfaces does each offloaded flow use, readably, so a zone change ends only the moved interface's flows (A-2002)? On IPv4 and IPv6 | **Passed, and built (A-2104 to A-2106).** See below |
| [Boot and revert](boot/) | ZFSBootMenu, trial boots, the watchdog and automatic revert, in a VM first | **Passed in a VM, with 14 design changes.** Real hardware is M1. See [RESULTS.md](boot/RESULTS.md) |
| [07](07-pppoe.sh) | PPPoE status fields, reconnect speed, 1500 on a 1508 parent, MRRU, against a real concentrator (accel-ppp) | **Passed.** See below |
| [08](08-l2tp-real-server.sh) | L2TP with go-l2tp against a real server: login, MTU, MRRU, IPv6, prefix delegation | **Passed.** See below |
| [Alias speed](alias-speed/) | What's the fastest way to update a large alias, and why were difference updates slow? | **Passed, and changed the design.** See [its README](alias-speed/README.md) |
| [Memory](memory/) | Does the full feature set fit on 4 GB, and is BIRD 3's memory acceptable? | **Passed, and found two bugs.** See [its README](memory/README.md) |
| [UI](ui/) | 10,000 live rows, in both densities and themes, under a strict CSP | **Passed, with a change to large tables.** See [RESULTS.md](ui/RESULTS.md) |
| [Hotplug](../../docs/design/platform-facts.md#what-a-vm-test-showed) | What does the kernel do with memory and CPUs added or removed in a VM? | **Found a gap.** With memory hotplug on in Proxmox, the VM runs on about 1 GiB, as the rest stays offline. Removing memory from a busy box is refused. Tested by hand, with no script |

Run on Alpine 3.24.3 with `linux-lts` 6.18.60, in a 4 GB VM.

**Found by running them:** `fwd` is a reserved word in nft, so the chain is named `forward`. A ruleset that fails to load now stops a test, since two checks had passed with no firewall loaded at all.

### IPv6

Spike 10 repeats the firewall designs on IPv6, in namespaces, using documentation addresses.

| Check | Result |
|---|---|
| Established pin | 15 packets leaked without it, 0 with it, and no loss moving within a zone |
| Stateless pair, to a host with no shared subnet and a link-local gateway | Works, with 0 conntrack entries against 1 for the stateful control |
| Connection records | Right for NAT66 masquerade, a port forward, hairpin with both kinds, and no NAT, with addresses as `[addr]:port` |
| ICMPv6 records | Plain addresses, with no ports, as `:0` would be false |
| Denied records | Have their addresses. One attempt is one record, with a count. A denied port forward keeps the public address the client used |
| NPTv6 | Hosts keep their host part in the new prefix, seen from the far end |
| Packet Too Big, through NAT | Reaches the client. Without `related` it's dropped, and path MTU discovery silently fails, so the rule has to stay |
| Aliases | A /128 member, a neighbouring address, an address in a /48, one outside, and an IPv4 rule not matching IPv6 |

**Found by running it:** the first version reported all passed while denied records had no addresses, and while the MSS check only counted packets. Both now read the real values.

**Spike 12 covers the rest of the M0 designs on IPv6:**

| Check | Result |
|---|---|
| 20 chain reloads with IPv6 traffic | No loss. IPv6 set entries, counters and the conntrack entry all kept |
| WireGuard, IPv6 inside and out | Works. A roamed endpoint reads back as `[addr]:port`. Changing one peer costs the other nothing |
| `::/0` as an allowed address | Changes no route |
| 1420 on a 1500 IPv6 underlay | Fits |
| PPPoE: IPv6CP, router advertisement, default route over link-local | Works, including with no IPv4 on the session at all (`noip`) |
| PPPoE: a 1500-byte IPv6 packet on a 1508 parent | Gets through, and 1501 is refused |
| PPPoE: DHCPv6 prefix delegation | A /56 delegated, against accel-ppp. The /48 on a real L2TP server is in spike 08 |
| Reconnect | IPv6 comes back. **The concentrator's pool gave a different /64 on each session,** so the design can't assume the address stays |

**Found by running it:**

- **An MTU under 1280 silently removes IPv6 from an interface, and raising it again doesn't bring the address back.** There's no error. A tunnel or PPP session with a low MTU would lose IPv6 until something re-adds it, so the reconciler has to (D-73).
- **A concentrator can advertise a prefix that isn't for making addresses from.** accel-ppp's default sets only the on-link flag, so `ppp0` got a default route and no global address. Plenty of lines are like this, so a WAN with only a link-local address has to work, with the router using an address from its delegated prefix.
- **`ip token` fails on PPP,** with "Device does not do neighbour discovery". A global address made from an advertisement uses the interface id from IPv6CP.

**Not settled:** whether 1440 is too big on a real IPv6 path. Between namespaces it got through, as the sender fragments the outer packet, which hides the cost, so that test proves nothing either way. 1420 stays the default.

**Required at M5, and done there:** extension headers before TCP, fragments, GeoIP and AS lookups of IPv6 addresses, and IPv6 in the forwarding runs, in [the network tests](../net/README.md#results). Real IPv6 country data is covered by the [alias speed](alias-speed/README.md) tests.

### Mangle in connection records, and MSS clamping

Spike 11 runs on IPv4 and IPv6. Each logged value is compared with a capture at the far end.

| Check | Result |
|---|---|
| Clamp, as logged | `clamp-out mss 1460>1380` and `clamp-in reply mss 1460>1380` on IPv4, and 1440 to 1360 on IPv6, each matching the capture |
| Client already at 1200 | Reaches the server unchanged, and the record says `mss 1200 unchanged` |
| DSCP, TTL or hop limit, routing mark, connection mark | In one record, with the first two matching the capture. A control connection has a record with no mangle entry |
| `rt mtu`, ordinary routing | Clamps both directions, as the kernel also looks up the route back to the sender |
| `rt mtu`, small link only in a policy routing table | **The SYN is clamped, and the SYN-ACK isn't: 1460 on IPv4, 1440 on IPv6, on a 1420 link** |
| A value from the interface's MTU, same routing | Clamps both directions |

**So arriving packets are clamped using the interface's own MTU** (D-71). That's the VPN case.

**Found by running it:** the kernel holds log messages for up to a second by default, to batch them: 1 s against 0.15 ms with `qthreshold 1`. Not measured: the cost at a high connection rate, or a live link. A first run also appeared to show `rt mtu` failing on ordinary routing on IPv6. That was the probe, as IPv6 prints one line per packet and it read the packet before.

### Return path with two WANs

The default route is on WAN1, and each ISP link drops sources that aren't its own, as a real ISP normally would. So a reply on the wrong WAN really fails, and a pass needs an answer from the right host. Which WAN carried it is counted from a capture on each link. Each row ran on IPv4 and IPv6 unless it says otherwise.

| Check | Result |
|---|---|
| Port forward on WAN2, no fix | **Fails.** The reply left by WAN1 with WAN2's address |
| Port forward on WAN2, pinned | Answered by the server, with 6 packets from WAN2's address on WAN2 and 0 on WAN1 |
| Port forward on each WAN at once, to one server | Both held open, and neither crossed |
| Routed public host behind WAN2, no NAT | Ping and TCP answered, with replies on WAN2 |
| ICMP error for a closed port behind a port forward | Left by WAN2 |
| Ping and TCP to the router on WAN2's address | Answered, with replies on WAN2 |
| WireGuard listening on WAN2's address | Works when pinned. **Without it, IPv6 fails and IPv4 works,** as WireGuard answers IPv4 by the interface a packet arrived on |
| A connection started on the LAN | Follows the default route, with no mark |
| WAN2 dies with a server still sending | **6 packets leaked out WAN1 with no blackhole, 0 with one** |
| Flow offload | IPv4: offloaded, and stayed on WAN2. **IPv6: the transfer worked and stayed on WAN2, but wasn't seen to be offloaded, so that part is unproven** |
| A LAN numbered from WAN2's prefix | With no source rule it's dropped by WAN1's ISP. With rules it leaves by WAN2, and still reaches local networks |
| Strict `rp_filter` on WAN2, IPv4 | Drops the first packet, so commit has to warn |

**Found by running it:**

- **Taking a link down removes its global IPv6 addresses, and bringing it up doesn't restore them,** unless `keep_addr_on_down=1`. That's already the catalogue's default, and this confirms it matters.
- **Routes in a managed table go with the link,** so the reconciler has to restore them when it returns. A new connection only worked after that.
- **Harness bug:** `tcpdump` needs `--immediate-mode` here. Without it, killing it loses what's still buffered in the kernel, so a correct design counted 0 packets. Spikes 10 and 11 now use it too, and still pass.

Single runs, in namespaces. Not measured: any cost, or a real ISP. A port forward over a real VPN provider is for M9.

### Alias scale

On 4 GB, with separated /24s, so nothing merges.

| Entries | Load | Memory | Replace whole set | Lost from allowed traffic | Blocked traffic let through |
|---|---|---|---|---|---|
| 10,000 | 74 ms | 1.4 MB | 80 ms | 0% | 0 |
| 50,000 | 350 ms | 7.2 MB | 383 ms | 0% | 0 |
| 100,000 | 1.5 s | 16 MB | 1.6 s | 0% | 0 |
| 200,000 | 1.4 s | 30 MB | 1.6 s | 0% | 0 |
| 400,000 | 2.9 s | 57 MB | 3.2 s | 0% | 0 |

Applying a 1% difference, a delete and an add in one transaction, took 8 s at 50,000, 38 s at 100,000 and 176 s at 200,000, where it also failed with an error. Replacing whole was the answer at the time. The [alias speed tests](alias-speed/README.md) then found the cause, a bug and slowness in `nft`'s userspace, and that a difference through netlink takes 485 ms at 400,000. So that's now the method.

### PPPoE

| Check | Result |
|---|---|
| PPP MTU on a 1508 parent | 1500, with `Max-Payload: 1500` negotiated |
| AC name, AC MAC | From pppd's `ACNAME` and `MACREMOTE`, matching the server's real MAC |
| Session id | From `/proc/net/pppoe`, in network byte order, so `00000100` is session 1 |
| Session up | About 63 ms against a local concentrator |
| Link down noticed | 26 ms |
| Silently dead far end noticed, with a 3 s echo limit | **9.5 s with pppd's defaults, 5 s with `lcp-restart 1` and `lcp-max-terminate 1`** |
| MRRU | pppd asks for it, this server refused it (`ConfRej`), and the session came up without it |

**Found by running it:** pppd won't run a hook from a directory that's group or world writable, and only says so in its own log. After failed echoes, pppd also spends several seconds retrying its goodbye to a peer that's gone, so those timers matter for reconnect speed.

### L2TP

Against a real ISP server, using go-l2tp's sample daemon and pppd.

| Check | Result |
|---|---|
| Tunnel, session, CHAP login | Up in about 0.6 s |
| MTU and MRU | 1460 requested and in effect |
| IPv4 | Traffic flows through the tunnel |
| IPv6 | IPv6CP up, a /48 delegated by DHCPv6, and traffic works from an address in it |
| Server's identity | Host name, vendor and firmware are in its reply, so the AC name equivalent is available |
| Reconnect after a clean stop | 3.6 s |
| MRRU | pppd asks for it, this server refused it, and the session came up without it |

**Found by running it:** L2TP nested inside the same ISP's PPPoE session didn't work: the control channel came up, but the server never saw PPP replies. It worked once routed over a different path, which is what the design's underlay pinning does. The identity fields were read from a capture here: go-l2tp doesn't expose them yet, so that needs the vendored patch.

Also, the `l2tp` library builds without cgo. Only the sample daemon's pppd socket uses C, so Flintwall needs its own small version of that part. Not yet tested: a dead far end, and go-l2tp used as a library rather than through its daemon.

### Forwarding

On the reference box: i3-7100U, 3.9 GB, Intel I211 on `igb`, with 2 queues per port. Traffic crosses one physical 1 Gb/s port between VLANs, so it enters and leaves on the same cable, in full duplex. TCP, 4 flows, 12 s each way, with a PPPoE concentrator on the generator VM.

| Scenario | Up | Down | Latency under load | CPU across all 4 threads |
|---|---|---|---|---|
| Routing only | 912 Mb/s | 913 Mb/s | 1.9 ms | 1.6% |
| Firewall and NAT | 910 Mb/s | 907 Mb/s | 1.8 ms | 1.9% |
| The same, with flow offload | 909 Mb/s | 911 Mb/s | 3.0 ms | 1.5% |
| The same, with a 400,000-entry alias in the path | 909 Mb/s | 909 Mb/s | 2.0 ms | 2.0% |
| PPPoE at MTU 1500, firewall and NAT | 848 Mb/s | 927 Mb/s | 1.6 ms | 6.7% |
| **PPPoE, firewall, NAT and CAKE set to 100M up, 890M down** | **93 Mb/s** | **833 Mb/s** | **1.1 ms** | **12.6%** |

So **the reference box can shape a line of about 900 Mb/s through PPPoE with CAKE**, with plenty of CPU left. That's about half of one core, as CAKE runs on one core per direction. The shaped rates are as expected: CAKE counts overhead, so TCP goodput sits below the configured rate.

**Treat these with care:**
- Single runs of large-packet TCP. **Small packets, the worst case for any firewall, aren't measured,** because `iperf3`'s UDP mode failed here. That needs a proper packet generator, and is on the list for M14.
- The link limits the top rows, so they show the firewall isn't the bottleneck, not how far it could go.
- CPU figures come from `/proc/stat`, whose sampling can undercount interrupt work, so read them as a guide.
- Flow offload made no visible difference on this traffic, so it isn't needed at these speeds. It costs a bypass of rules and of CAKE on PPPoE, so it stays off by default.

## SCALE-5: the join table (A-867)

Go only (`internal/recon/fw/connlog_helper.go`, `connlog.go`). Nothing under `rust/` changed.

- **Heap method.** `TestJoinTableHeap` builds a join frame of 80,000 connections over 11 distinct rule, NAT and interface names (half IPv4, half IPv6 by id), decodes it, runs `runtime.GC` three times and `debug.FreeOSMemory`, and reads `HeapAlloc` against a baseline taken the same way, with the table kept alive across the read. Old form (five strings a row) against the new (five ids over a shared list): 10.6 MB against 3.5 MB measured old-second, 14.9 MB against about 3.5 MB old-first, and the test fails unless the new is under half the old. This is the table alone; the cut in the whole core's 48 to 81 MB swing needs a box with 80,000 connections and was not measured (unverified).
- **Release.** The table is nil a second after it was made, and a join frame arriving with no question out is not decoded. `TestJoinTableIsReleasedAfterUse` has the controls: kept inside the second and not asked for again, asked again after the release.
- **Correctness.** `TestJoinTableRowsReadBackAsSent` reads every row back as sent (even ids IPv4 flows, odd IPv6; an absent id is still absent). `TestConnectionLogLinesUnchangedByJoinTable` has an IPv4 and an IPv6 record unchanged before and after a join. On a net VM: `TestLiveTableAgreesWithHistory` (the live table's rule and interfaces against the history, IPv4 and IPv6), `TestConnectionRecordsAgainstCaptures` (ipv4, ipv6) and `TestEndRecordsHaveBytes` (ipv4, ipv6) pass; `TestHelperFlows` skips by design.
- **Break checks.** Each makes a test fail: no release (`TestJoinTableIsReleasedAfterUse`), no interning (`TestJoinTableRowsReadBackAsSent`, `TestJoinTableHeap`), decoding unasked answers (`TestJoinTableIsReleasedAfterUse`), swapped in/out ids (`TestJoinTableRowsReadBackAsSent`, `TestHelperFramesReachTheHistory`).
- **Soak to run.** To see the whole-process effect: a box with 80,000 connections (the SCALE rounds' script), read the core's `/proc/<pid>/status` VmRSS and `GODEBUG=gctrace=1` heap at idle, after a connections view, and 5 s after it, with and without the change.


## What reading every port's driver knobs costs a pass

Dropped, no measurable gain worth the change. `Links.Actual` reads every ethernet and veth port's driver knobs with `readEth`. A scratch test (not kept) made 100 veth pairs in a fresh network namespace on a Linux 6.18 kernel and timed `readEth` three times over all 100: 27.9, 26.1 and 26.4 ms, about 0.27 ms a port. `readKnobs` alone was 17.7 ms for 100, the link-settings call 1.2 ms and the EEE netlink read 1.6 ms. That is 27 ms a pass at 100 container veths, with the pass every 30 s and on events; ioctls are microseconds each and the RTNL hold is a fraction of that. Reading only the ports whose row sets a knob would need a cache or a second read path, and status and `driver-refuses` need the knobs of every port, so the saving would cost "show the kernel's truth" for under 30 ms. Real NICs were not measured (none with many queues was to hand) (unverified); their ioctls cost more, but there are a handful of ports. IPv4 and IPv6 do not matter here.

## 14: which interfaces an offloaded flow uses (A-2002)

Run on a VM (4 vCPU, linux-lts 6.18.60, nftables 1.1.6, iperf3 3.x) with `sh 14-offload-ingress.sh`. An IPv6 stream needs up to 4 s to be offloaded, so the script waits that long.

| Check | Result |
|---|---|
| 1. Can the kernel say a flow's devices? | No. `conntrack -L` shows `[OFFLOAD]` and no device; `nft list flowtable` shows the flowtable's devices, not its flows |
| 2. A flowtable per interface? | No. A second flowtable in the table can't take `wan0`, which the first has: `Could not process rule: File exists` |
| 3. A set keyed `ct id . ct original ip saddr . meta iif . meta oif` (and `ip6`), added to on its own line above `flow add` | Each of four flows (lan0 and lan1, both families) had one record, with conntrack's own id, naming its LAN interface and `wan0`; none named the other LAN interface (the control). Ports can't be in the key: `ct original proto-src` and `th sport` get no length in a `typeof` key, so an element can't be added ("Value 1 exceeds valid range 0-0") and listing one crashed nft (`concat_expr_msort_value` assertion) |
| 7. Does a record live as long as its connection? | With `ct count over 0` in the element: a deleted connection's record went within 1 s, and the live flow's stayed, offloaded, for 20 s more (the control). No timeout needed |
| 4. A full set | Size 1: the second flow was offloaded anyway, by the line below, and had no record. So the purge has to end a flow with no record |
| 5. Cost, upper bound: offload off, every packet of an iperf3 stream through the line | IPv4 47.9 and 49.6 Gbit/s without it, 47.1 and 46.6 with it; IPv6 40.8 and 41.1 without, 38.6 and 37.3 with: 2 to 9% on the worst run, mostly 2 to 5%. Offloaded, a flow passes the line a packet or two before the flowtable takes it |
| 6. Reading 65,536 records | 718 ms with `nft -j` and jq (928 ms on an earlier run); the kernel's slab grew 7.6 MB (10.2 MB on an earlier run), about 115 to 160 bytes a record, loaded by hand without the count |

IPv4 and IPv6 for checks 3 to 5; check 7 on IPv4 only (the garbage collection is the set's, the same for both families' sets).

## CPUFREQ-1: what the kernel does with cpufreq writes (A-2732)

Run over ssh on physical hardware (i3-7100U, 4 threads, kernel 6.18.64, `intel_pstate` active). Everything was put back afterwards: min 400000, max 2400000 kHz, governor `powersave`, on all four cores. IPv4 and IPv6 do not apply, as nothing here touches the network.

| Check | Result |
|---|---|
| What the box offers | Governors `performance` and `powersave`; energy preferences `default`, `performance`, `balance_performance`, `balance_power`, `power`; range 400000 to 2400000 kHz; `no_turbo` 0, but this CPU has no turbo state above 2.4 GHz; `cpuidle` `intel_idle` with the `menu` governor, states down to C10 (exit latency 890 us). All four cores on `powersave`, `balance_performance`, idling at 400 to 600 MHz |
| `scaling_min_freq` = 2400000 | Accepted. All four cores read 2.40 GHz two seconds later with the governor still `powersave`, and fell to 400 to 600 MHz two seconds after it was put back |
| `scaling_min_freq` = 3000000, above the hardware's maximum | Write exit 0. Read back min 2400000, max 2400000: cut to the maximum, silently |
| min 1200000, then `scaling_max_freq` = 800000, below the minimum | Write exit 0. Read back min 800000, max 800000: the minimum was dragged down, silently |
| `scaling_min_freq` = `abc` | Refused, `Invalid argument` (the only refusal) |

So a successful write proves nothing, and the order the two limits are written in matters.

Found by running the built code on the hardware (`cpu_hw_test.go`, T-CPU-4):

| Check | Result |
|---|---|
| A write shows on every core late | After the code wrote 800 and 1200 MHz over a pinned 2400 MHz, cores read the old pinned values for up to 2.5 ms, in a different pattern each run, and then all four agreed. A read-back straight after the writes called a good write a mismatch in 3 of 5 runs. The read-back now waits up to 500 ms for agreement (A-2732) |
| A governor change resets the energy preference | `performance` to `powersave` put `energy_performance_preference` back to `balance_performance` although the config did not mention it. It is written after the governor, so a config that sets it holds, and the status shows the kernel's value |
| `scaling_cur_freq` of an idle core | A core pinned at 2400 MHz read 654 MHz while idle: it is an average over the time the core runs. With every core busy all four read 2399.9 to 2400.2 MHz in eight runs |
| `no_turbo` | Reads 0 on the i3-7100U, which has no turbo state: its highest speed (2400 MHz) is its base speed (`base_frequency`). The status says turbo is not available when the two are equal, and "supported, enabled" only when the highest speed is above the base |
| Virtual machine | Kernel 6.18.60 on a lab VM: no `cpufreq` at all, `cpuidle` present with driver `none` and governor `menu`. `supported` is no, W-CPU-1 twice, nothing written |

The latency effect of each setting is not yet measured (unverified). IPv4 and IPv6 do not apply.

### CPUFREQ-1, daemon and reboot (`phase.sh cpu-trial`, T-CPU-6)

The built image as a trial on a clone of the physical box's system, with a fresh config and the watchdog returning the box to its installed system by itself; the installed system and its config were not touched. Every check passed:

| Check | Result |
|---|---|
| Nothing configured | The kernel held what the installed system holds, `powersave`, 400 to 2400 MHz, `balance_performance`, on all four cores |
| Status through the CLI | `supported`, driver `intel_pstate`, available governors, hardware range, per-core rows, idle driver `intel_idle`, turbo "not available" |
| A governor the driver does not offer | Refused at commit with the catalogue's text; nothing written |
| A minimum of 3 GHz | Refused at commit: "min-frequency 3GHz is outside this processor's 400MHz to 2.4GHz; pick a value inside it" |
| `performance` with a minimum | Not committed until `W-CPU-2` is acknowledged, as specified |
| `min-frequency` and `max-frequency` 2.4 GHz, `energy-preference` `performance` | Committed; every core read `powersave 2400000 2400000 performance` from the kernel; no mismatch |
| After a reboot (the same trial armed again) | The first reconcile applied the same policy on every core |
| `scaling_max_freq` of cpu2 written to 1.2 GHz behind the core's back | Put right by the periodic pass 2 to 5 s later (the alarm was not caught in between); every core back as configured |
| Afterwards | The board reset by itself both times and was back on the installed system, whose policy was as it was; one boot environment left |

### CPUFREQ-1, latency

Round-trip time through the physical box (i3-7100U): a namespace on a second machine (i5-9500T, `performance` governor and energy preference, so its side adds no clock noise) pings a second namespace on another VLAN, the box forwarding between two VLANs on one 1 Gb/s port, so each packet crosses the same link twice. The box forwarded in a private namespace with an empty ruleset, so its own firewall was never touched and its cost is not in the numbers. IPv4 and IPv6 together, three spacings, each policy twice in the order A B C A B C so drift does not favour one; nothing lost in any run. A is the policy as found (`powersave`, 400 to 2400 MHz, `balance_performance`); B is `performance`, minimum 2400 MHz, energy preference `performance`; C is the energy preference `performance` alone.

| Spacing, family | | mean ms | p50 | p99 | max |
|---|---|---|---|---|---|
| 10 ms, IPv4 (4000 pings) | A / B / C | 0.834 / 0.765 / 0.765 | 0.910 / 0.783 / 0.796 | 1.31 / 1.21 / 1.23 | 1.47 / 1.31 / 1.56 |
| 10 ms, IPv6 | A / B / C | 0.829 / 0.776 / 0.758 | 0.885 / 0.796 / 0.782 | 1.35 / 1.22 / 1.21 | 1.48 / 1.29 / 1.73 |
| 100 ms, IPv4 (1200) | A / B / C | 1.027 / 0.939 / 0.913 | 1.060 / 0.960 / 0.919 | 1.50 / 1.27 / 1.27 | 1.57 / 1.37 / 1.30 |
| 100 ms, IPv6 | A / B / C | 1.023 / 0.943 / 0.919 | 1.050 / 0.982 / 0.927 | 1.50 / 1.28 / 1.28 | 1.64 / 1.37 / 1.30 |
| 1 s, IPv4 (200) | A / B / C | 1.006 / 0.806 / 0.872 | 1.090 / 0.744 / 0.932 | 1.46 / 1.26 / 1.19 | 1.56 / 1.26 / 1.26 |
| 1 s, IPv6 | A / B / C | 1.012 / 0.838 / 0.799 | 1.080 / 0.800 / 0.746 | 1.46 / 1.22 / 1.26 | 1.49 / 1.32 / 1.39 |

Pinning the clock (B) or setting only the energy preference (C) takes about 0.07 to 0.2 ms (7 to 20%) off the mean and about 0.2 to 0.25 ms off the 99th percentile, the same in both families, and it helps most when packets are far apart. C gives nearly all of B's gain, so the energy preference is the cheap lever. The effect is small against a path of about 1 ms; the 1 s rows are noisy (B's two rounds averaged 0.874 and 0.739 ms on IPv4), so the gain there is not firmly sized. Not measured: throughput, load with the real firewall, and the power or heat cost of B.

### CPUFREQ-1, break checks

Break checks (`test/lab/mutate.pl`): ten mutations of the new code, all caught and none surviving: the limits written in the wrong order; a frequency above the hardware's maximum accepted; a minimum above the maximum the kernel holds accepted; a governor the driver does not offer accepted; an unset energy preference written; the read-back not waiting for the kernel; turbo reported on a processor with no turbo state; no alarm for a value the kernel changed; and the schema's two rules (a minimum above the maximum, and a minimum under `performance`). Every deny test has an accepted near-miss as its positive control. IPv6 does not apply: nothing in `/system/cpu` touches the network, said in the tests.

### USB-TETHER-EMU: phones emulated over USB/IP

A-3084. Alpine's `linux-lts` 6.18 has no USB gadget stack (`# CONFIG_USB_GADGET is not set`), so `dummy_hcd` and a configfs gadget aren't there, and Proxmox's API gives QEMU's `usb-net` (`netdev_add`, `args`) to root only. `vhci_hcd` (USB/IP) is a module, and accepts any connected stream socket for a port: a socketpair works, so a test program attaches with `<port> <fd> <devid> 3` to `/sys/devices/platform/vhci_hcd.0/attach` and speaks USB/IP on its end, with no TCP and no `usbip` tool. `test/net/usbphone` plays an RNDIS device (Android's `e0/01/03`), a CDC NCM device (NTB16) and an iPhone-style device (Apple's vendor id, configuration 1 with no network function, configuration 4 with `ff/fd/01`, the MAC and carrier requests, the NCM enable refused so `ipheth` keeps its legacy framing). Result on a net VM: each bound by the kernel's own driver at the first attempt, with IPv4 and IPv6 both ways through a TAP device; the iPhone-style device only after its configuration was selected. Detaching the port is an unplug: the netdev goes at once.

## MCP-1: the official SDK client against our server (A-5600 to A-5608)

Run with `go test -tags mcpconform -run TestConformanceOracle ./internal/mcp/ -count=1 -v`: the official Go SDK v1.9.1 client (module `test/mcpconform`, never in the image) against the real in-process stack (engine, API server, tokens, a front handler doing flintwall-web's job), over protocol version 2026-07-28. Passed.

| Check | Result |
|---|---|
| Connect | The SDK tried `server/discover` first and connected with no fallback to `initialize`. It reads `serverInfo` from `_meta`; we also send it top level, which it ignores |
| `tools/list` | All 28 tools parse, with annotations and schemas |
| Reads, a staged change with an explicit candidate, a dry run, resources, prompts | As expected |
| Confirmation (MRTR) | Accept with the box ticked lands the change. Decline, and accept without the box ticked, leave it staged. A client with no elicitation stages only |
| `Mcp-Method` that disagrees with the body | `-32020` |
| No token | 401. GET: 405 |
| Wrong Content-Type, wrong Accept | 415 and 406. Our choice; the spec does not require them |
| `-32602` | Sent with HTTP 200, and the SDK accepts that |

Source address: the front handler uses `192.0.2.10`, IPv4 only; the IPv6 sources are covered by the unit tests (T-MCP-1 to T-MCP-3), not by the oracle. T-MCP-11 drives the same client against the real daemon on a net VM, on both families.

## MCP-2: MCP on the bare-metal box (2026-12-09)

A fresh install of master (`4333dbcaf`, 1.1.0, kernel 6.18.67-0-lts) on the bare-metal box, configured to the old system's shape, then driven from a PC on the management LAN over IPv4 and over IPv6 link-local (a zone-encoded URL, `%25` in the URL). The box's uplinks give no routed IPv6, so there was no global-address path. Its final masked export equals the one taken before the reinstall.

| Check | Result |
|---|---|
| `mcp=yes` with the API service disabled | Refused, E-WEB-12 |
| `mcp` off: POST and GET `/mcp`, with and without a token | 404 each; `/rest/status` with the token 200 (control) |
| SDK client (module `test/mcpconform`) | 26 tools for a token with `commit` only; `fw_status` ok |
| Staged change: declined, confirmed, removed | Asked once each. Declined: nothing applied, no revision. Confirmed and removed: applied by the token's user via `api` |
| Bad token; wrong-source token | 401 with `WWW-Authenticate: Bearer` on `/mcp`; the good token from the same source then 200 (control) |
| `expect-digest` and `expect-revision` | The dry run's digest applies. A stale digest is 409 E-COMMIT-2 and a stale revision 409 E-COMMIT-3, applying nothing; the fresh value applies (control) |
| Per-token rate (`token-request-rate=6`, burst 2) | Requests 1 and 2 are 200, 3 to 6 are 429 with `Retry-After` and E-TOKEN-10; the burst refills after the wait; defaults restored |
| Token restore | A `show-secrets` export carries `secret=hash:<64 hex>`. After removing the token, importing it gave a diff of exactly the token row; the original secret then worked, with no new one, on `/rest/status` and `/mcp`. A plain export carries no token secret |
| CLI JSON with a passphrase | `/export json passphrase=` then `/import passphrase=` on the same box: no clear token secret in the file, empty diff |
| Audit | `token.refused`, `commit.start` and `commit.applied` write a link-local source as `fe80::<pc>%2`; `/rest/audit/verify` ok; no token secret in any of 118 files under `/var/log`, `/run/flintwall` and `/config` (the daemon log, 39 KB, is the control) |
| Claude Code 2.1.341 (IPv4) | Connected, 26 tools, read status; its commit was cancelled by the unattended run and nothing changed |

Not covered: Claude Code over IPv6 (it refuses a zoned URL), a routed IPv6 path, a restore onto a wiped box (the import ran on the same box), OS test 79's read-only-token and Host/Origin checks, and a person accepting a confirmation in a real client.

Seen and not yet fixed: after about eight refusals per source in two minutes, `clear-lockouts` printed `cleared: 0` and the source stayed locked out for about 15 minutes; REST 401s carry no `WWW-Authenticate` header (only `/mcp` does); `token.rate-limited` was written for the IPv4 source only, though the IPv6 source got 429s too; the kernel log has `flintwall-web` seccomp audit lines on the `socket` call that fail with an errno and break nothing visible.

## DOCS-REPRO-1: the docs search index follows the file system (A-5768)

Question: two image builds of one commit, on two builder VMs, made different root file system tars. Why, and what fixes it? The only difference between the two tars was Pagefind's search index in the docs site: 26 index chunks and `pf_meta` (named by hash) differed, with `pagefind-entry.json` pointing at them; the other 249 files of the site were identical.

Evidence, from hosted runners (fork runs): the docs build on plain runners gave one result every time, with Pagefind's default threads, `RAYON_NUM_THREADS=1` and `=2` (18 builds on two runners), so it is not threading, and plain runners hid it because their disks share one image. The unfixed `build-docs.sh` gave five different hashes in seven builds: the plain disk (b11bbeb9c0c044bd), two ext4 loop images made with different `hash_seed` values (c966c3249a186869, d2b9d6ba7f8bfc87; each repeatable) and a tmpfs built twice (1829643f0f440a68, 7db19b1060ba5dd7; not repeatable). With the fix (a sorted copy indexed on a tmpfs) all seven gave one hash (04b5a4b43b09efa2).

The explanation that fits is that Pagefind indexes the HTML files in the order the file system lists them: ext4 lists a directory by a hash seeded per file system, and a tmpfs by creation order, which Hugo's parallel writes make racy. **Not proved:** Pagefind's own read order was never observed (the `strace` pattern matched nothing), so this is an inference from the results. Pagefind has no ordering option (`--help` read).

Local run (this PC, a `wslc` Alpine 3.24 container, kernel 6.18 WSL2, root, GNU tar; no loop devices there, so no ext4 images): the fixed script gave one hash (fd60be0448f716dd, 765 files) on the plain disk and on a tmpfs twice; the same check on the script with the sorted copy removed (`--control`'s way) gave three different hashes (3a1ffce239281cb4, c0af49b53e42b8ef, 6f1653fa1e1dcffe). That is five builds with an edited copy of the check, not the full seven-build check, which needs loop mounts and is run by the `docs-repro` job of `ci.yml` (not yet run on a hosted runner). The build on this container's own file system, run as a non-root user, stops with "needs root". IPv4 and IPv6 do not apply: nothing here uses the network but the tool downloads. Not shown: a full two-VM image build comparison with the fix in (REL-BUILD-1 on the release-build branch stopped before it).

## REL-BUILD-1: the image's build on a GitHub-hosted runner (2026-12-10)

Question: can the build in [image/build](../../image/build) run on a hosted runner, and do two independent builds there match byte for byte? Route 1, an Alpine builder VM under KVM, reusing the machinery of the `ci-vm` workflow (`test/ci/vm-test.sh` with `VM_ROLE=build`). Workflow `build-image.yml` (dispatch only, `contents: read`, no secrets), on the fork, run 48666487174 at commit `003068e`: build A on one runner, build B on another after it, then a comparison job. Route 2, a privileged container, was not tried: route 1 works, so it is not needed to build, only to compare time.

Not a build from the repo's lockfile: `image/packages.lock` had drifted from Alpine's mirror within days (`mdev-conf-4.10-r0` in the lockfile, `-r1` on the mirror), and `build-rootfs.sh` stops on that, as it should. This spike builds A with `UPDATE_MANIFEST=1`, which takes what the mirror has, and B from the lockfile and manifest A wrote. No file of the repo was changed for it. Nothing here is a release: the `.fwi` is signed by a throwaway key (`fw-release keygen` in the run's first job, shared by both builds, not in the image's trust list), and the version is 0.1.0.

| Question | Result |
|---|---|
| Does it build on a hosted runner | Yes, every stage, on both builds: ubuntu-latest, 4 CPUs, 16 GB, KVM usable once udev is told (as `ci-vm` does) |
| Time per stage in the VM, A and B | sync 0 and 0 s; `build-ours` (BIRD, keepalived, libnetfilter_conntrack from source) 130 and 89; docs 32 and 24; root file system 35 and 27; ZFSBootMenu 48 and 44; installer media 15 and 14; release file 26 and 18 |
| Time around them | Go and Rust programs on the runner 117 and 89 s; the builder VM's own root file system (`setup-builder.sh`'s packages, cold, uncached) 78 and 61 s; the VM run 354 and 282 s. A whole job 10 min 36 s and 11 min 12 s, and the pair with the comparison 24 min |
| Disk | Runner `/`: 145 GB, 87 GB free before, 83 to 84 GB after. The builder VM's disk: 5.4 GB used at the end of A, peak 6.6 GB (7.0 GB and 7.8 GB for B, whose tree also held A's 1.6 GB of outputs by a mistake in the spike, since fixed). The sparse disk file took 7.4 and 8.7 GB of the runner. No disk cleaning was needed |
| ZFS on the builder | The userland only. `zfs`, `zfs-scripts` and `zfs-lts` are installed (the package set pulls the module in), but no module is loaded (`lsmod`), and the build read only `/usr/share/zfs/compatibility.d`. Nothing is imported or mounted. The VM's own kernel is the image's `linux-lts` |
| Loop devices | Not used by any build script; the VM has them (`modprobe loop` works) |
| Pinned or mirrored | Alpine's `minirootfs` for the branch, checked against the SHA-256 Alpine publishes, and the packages from `dl-cdn` at the build's time. `build-ours.sh` fetches aports recipes from Alpine's GitLab, which answers a hosted runner with HTTP 418, so a `wget` shim in the builder reads them from Alpine's GitHub mirror of aports at the same commit; `supply.pins` checks every file, so where it came from doesn't matter. Upstream's ZFSBootMenu builder script and source, Hugo and Pagefind came from GitHub and checked against the pins in `platform.conf` and `site/tools.pins`. The ZFSBootMenu container ran under podman in the VM, by the pinned digest. None of that needed a mirror. The package set did: see the drift above |
| Outputs identical in A and B | `rootfs-0.1.0.zfs-modules.tar`, `rootfs-0.1.0.packages`, `rootfs-0.1.0.lock`, **`zfsbootmenu.efi`** (`9ad98397cc8ee61f...`), and every Go and Rust program (16 files; the Go ones built with `-trimpath`, the Rust ones with the pinned rustc, musl, `rust-lld`, from one path on both runners) |
| Outputs that differ | `rootfs-0.1.0.tar` and, because they carry it, the installer EFI, the ISO, the USB image and the `.fwi` |
| Why the root file system differs | One thing. Of 3,693 members the two tars list, with the same names, modes, owners and times, the only difference is the docs site's search index, which Pagefind writes under `/usr/share/flintwall/docs/0.1.0/pagefind/`: 26 index chunks and the `pf_meta` have other names (they are named by their hash) and contents, and `pagefind-entry.json` points at them. All 249 other files of the site, its HTML included, are identical. The lab's two-build check (T-OS-2, `test/os/build-tests/t-os-2.sh`) builds the docs once and gives both builds the same copy, so it could not see this, and it also reuses one `build-ours` output |
| Why the index differs (found afterwards, docs-only runs 48671776110, 48672603935, 48673657234) | Not threads: 18 docs builds on two plain runners, with Pagefind's default threads, `RAYON_NUM_THREADS=1` and `=2`, gave one hash (52fae434fcb34b20). It is the file system. On ext4 images made with two different `hash_seed` values, and on a tmpfs, the same site built to four other hashes (plain disk b11bbeb9c0c044bd, seed A c966c3249a186869, seed B d2b9d6ba7f8bfc87, tmpfs 1829643f0f440a68 then 7db19b1060ba5dd7), repeatable on ext4, not on tmpfs, and the unsorted listing of Hugo's output differed on all four. Pagefind has no option for it (`--help` read). What is proved is that the result follows the file system. What is not: Pagefind's own read order was never seen (the `strace` pattern in the first run matched nothing and was dropped), so "Pagefind indexes in readdir order" is the explanation that fits, not an observation |
| The fix | `image/build/build-docs.sh` copies Hugo's output in sorted order onto a tmpfs it mounts and indexes there, so the listing is the order of creation. With it, the plain disk, two ext4 seeds and a tmpfs gave one hash (04b5a4b43b09efa2) in all seven builds; the same check on the script before the fix gave five different results, and fails (`test/ci/docs-fs-repro.sh`, run 48673657234). The builder must be root and have GNU tar |
| Our own packages | The `.apk` files differ between builds, as `abuild` makes a fresh signing key on each builder. What they install is the same (every file of BIRD, keepalived and the library is identical in the two root file system tars), so they are listed beside the hashes, not in them |
| Compared with the lab | No SHA-256 of a lab build is recorded in [test/os/README.md](../os/README.md) or [image/README.md](../../image/README.md), only that two lab builds matched, so there is nothing to compare against, and the lab's Alpine and package set have moved on since. Not done: a lab build of this commit and epoch beside these |

What this does not show: that the installer, ISO, USB image and `.fwi` are identical once the docs index is. They are made from the tar by scripts that set every time and id from the commit's epoch, and ZFSBootMenu came out the same, but the run can't say. The `.fwi`'s signature is Ed25519 with one key for both builds, so it should add no difference. Also not shown: builds from the repo's own lockfile (the drift stopped the first run), a build from a package mirror, the privileged-container route, and building the Rust programs from different directories (both runs used the same one). The two jobs did get different runner images (20261129.15.1 for A, 20261207.23.1 for B), and the programs still matched, which is a small point in favour of building them on the runner.

Three image builds were spent. **Run 1** (48645892140) failed at the lockfile check and then sat for two hours: a disk sampler the guest script started held the console pipe open, so the guest never ended after a failed stage. That is fixed, a stalled VM is now stopped by a console watchdog (`VM_IDLE_MINUTES`, 15 minutes in the workflow) and the VM's own limit is 60 minutes, as the stages run in seconds to minutes. **Run 2** (48666487174) is the pair above. **Run 3** (48674721031), with the docs fix, failed in build A before the root file system: the BIRD stage fetches four upstream fix patches from `gitlab.nic.cz`, and BusyBox's `wget` in the builder VM got HTTP 403. The guest script hid it (a failed `build-ours.sh` read as "exit 0", because `set -e` doesn't hold in a function called from a `||` list; fixed, every stage returns at its first failure), so the next stage then stopped for want of our packages. Build B did not run. **So nothing is proved about A against B once the docs fix is in**: the docs stage did pass in a builder VM with the fix (33 s), and the fix holds on four file systems (above), and that is all.

The 403, followed up without another build: the same four URLs from the same kind of runner gave 200 on every one of 20 tries each by `curl`, `curl -A Wget` and GNU wget (`fetch-test`, run 48675857797), so the host does not refuse the runner as such; it is intermittent (runs 1 and 2 fetched them), and I cannot say whether the cause was BusyBox's TLS or HTTP behaviour, its address inside QEMU's user network, or a rule that came and went. A VM-only mode (`vm-ours-test`: stages sync, ours and docs, about 5 minutes, no image build) then got the 403 on all four tries of a retry shim (immediately, then after 5, 15 and 45 s) for `40e011d04.patch` (run 48676612450), and with the plain `wget` form sent through curl instead (`test/ci/wget-shim.sh`) the same stages passed: ours in 128 s, docs in 33 s (run 48677618135). It passed again on a repeat (run 48678905492: ours 129 s, docs 33 s), and in both the four patches matched their pins. That the fetch used curl is inferred, not logged: the shim says nothing when a fetch succeeds first time. Two passes of an intermittent fault are not a fix: they show the curl path works from the VM, and that the 403 was not seen on it. Whether the refusal was of BusyBox's client, or of the VM's address or handshake, is not settled.

Blocks for `release.yml` as that record left them: the docs fix, then on the spike branch, is on master (A-5768), and a full pair with it is REL-BUILD-2; every upstream fetch of the build can be refused by its host (one was), which the fetch shim answers with curl and retries, and which a project source mirror would answer completely, but none is built for now (A-5769); and the lockfile drifts from Alpine's mirror within days, so a release build needs a refresh first. None of these is a limit of the runner.

## REL-BUILD-2: two builds on hosted runners from the committed lockfile match byte for byte (2026-12-11)

Question: with the docs fix in (REL-BUILD-1) and the build scripts of `release-build-ci`, do two independent builds of one commit, from the repository's lockfile as committed, match byte for byte on hosted runners? Run 48745265114 on the fork, workflow `build-image.yml` (dispatch only, `contents: read`, no secrets), commit `cb7f530` (branch `release-build-ci`, on master `c61f485`). The fourth and last pair build of the allowance. One throwaway key made in the run's first job signed both `.fwi` files; nothing in the run is a release.

**Result: all 26 names are identical in A and B**, from the compare job's own output (`0 of 26 names differ or are missing`): `zfsbootmenu.efi`, the root file system's tar, the ZFS-module tar, the package list, the lock, the installer EFI file, the ISO, the USB image, the `.fwi` (whole, signature included: Ed25519 is deterministic and the key was shared), the 16 files of programs and versions in `bin/`, and the `.fwi` without its signature blocks (a line of its own in the list, also identical). The comparison's own controls ran before it in the same job: A against itself is the same, and A against a copy with one hash changed is caught. The tests of the three new scripts passed in the first job.

| Question | Result |
|---|---|
| The lockfile as committed | Yes. Neither build can resolve a lockfile: no `UPDATE_MANIFEST`, `ALLOW_NEWER` or `lock-from` in the workflow, the action or the guest script (`UPDATE_MANIFEST` is `0` in the build scripts' environment in both logs), and `build-rootfs.sh` and the guest's own `cmp` both passed against the commit's `image/packages.lock` and `packages.manifest`. The lock had been refreshed on 2026-12-10 and I checked it against Alpine's v3.24 indexes before dispatch: every line but our own six (bird, keepalived, libnetfilter_conntrack and their sub-packages) was the mirror's current. A drifted lock would have failed the run, as designed, and this did not happen |
| Fetches in the VM | 19 per build, 19 through curl on the first try, none retried, none through BusyBox's wget, no HTTP error in either log. The 4 BIRD patches from `gitlab.nic.cz` passed on try 1 in both builds (the 403 of REL-BUILD-1's third run did not recur, and so was not exercised: the retry path has only its unit test); 13 aports recipe files (libnetfilter_conntrack, BIRD, keepalived) came from Alpine's GitHub copy of aports, said so on their log lines, and ZFSBootMenu's builder script and source archive came from its GitHub releases |
| Stage times in the VM, A and B (s) | sync 0 and 0; `build-ours` 87 and 92; docs 20 and 21; root file system 25 and 28; ZFSBootMenu 31 and 25; installer media 15 and 14; release file 16 and 16 |
| Time around them, A and B | Programs on the runner 82 and 88 s; the builder VM's root file system (cold) 58 and 65 s; the VM run 263 and 262 s (243 s in the VM each). Job times: key 22 s; build A 7 min 34 s; build B 7 min 48 s (side by side, from 08:29:50); compare 38 s. The whole run, from dispatch to the compare job's end, 8 min 59 s. REL-BUILD-1's serial pair took 24 minutes. Why each job is shorter than the spike's 10.5 to 11 minutes (the spike's jobs also did more) is not known |
| Disk | Runner `/`: 145 GB, 87 GB free before, 83 GB after, in both. The VM's disk 61.6 GB (sparse), 1.7 GB used at the start of the guest; used at the end 5.4 GB in both; peak 6.6 GB (A) and 5.5 GB (B); the disk file took 7.4 and 7.5 GB of the runner. The prepared VM tree 1.1 GB. No disk cleaning |
| Runners | ubuntu-latest, 4 CPUs, 16 GB, KVM usable after the udev rule, runner image 20261129.15.1 on both (REL-BUILD-1's pair had two different images) |
| Our own packages | Listed beside the hashes: the `.apk` files differ between A and B as `abuild` makes a fresh signing key on each builder, and are not part of the 26; the root file system's tar, which has what they install, is identical |

What this proves: on one day, on two hosted runners of one image version, the build in an Alpine builder VM under KVM from the committed lockfile gives identical zfsbootmenu, root file system, installer media, USB image and update file (with its signature, under a shared key), and the 16 programs, and the compare job can fail (its controls and `test/image/relbuild-compare-test.sh`). Together with REL-BUILD-1 it settles that the runner is not the obstacle and that the docs search index was the one source of difference.

What it does not prove: one pair on one day (repeat pairs, and a pair of different days, with a Pagefind, Hugo or runner image that moved, are not tried); the privileged-container route; a build whose upstream hosts refuse a runner (the retry path was not exercised by a live refusal, and no source mirror exists for now, so a refusal by an upstream host would still fail a build); a lockfile that has drifted (the check was shown only by its tests, not by a run); signing with a real key (the throwaway key is not in the image's trust list, hardware signing is not exercised and the real keys are never near a build); the lab's own build of the same commit beside these (no lab hash is recorded); the OS tests on the built image; and anything IPv6 (nothing in this run depends on an address family beyond the VM's user network, which has both). The spike's modes (docs-only runs, the fetch test, the VM-only stages test) are not in the workflow on master; their results are in REL-BUILD-1.

# Roadmap

Everything in this document is part of 1.0, and nothing is recommended for production use before 1.0 (D-09). 1.0 is called stable only after people have run it on real networks (M15, A-5741). Milestones are ordered by risk: each one proves something the later ones rely on.

No dates are given. There's no basis for estimating yet, and the M1 and M2 spikes will provide one.

## Progress

Kept up to date as work happens. A milestone counts as done when its status begins `Done` or `Built`; `Mostly built` is not done. "Confirmation owed" means a full run of the suites on the merged tree is still to do. Test results are in [test/net](../../test/net/README.md), [test/os](../../test/os/README.md) and [test/spikes](../../test/spikes/README.md).

| Milestone | Status | Still to do |
|---|---|---|
| Spikes (M0) | Done | — |
| M1 | Done | The console test (T-CONSOLE-1) with someone at the real box |
| M2 | Done | Durability through a real power cut |
| M3 | Done | Link modes and LACP on real ports and switches |
| M4 | Done | — |
| M5 | Done | Proof on real NICs |
| M6 | Done | — |
| M7 | Mostly built | PPPoE on a real line, and USB tethering on real phones |
| M8 | Built, confirmation owed | An hour-long soak, stock Safari and Firefox on real devices, and load numbers on reference hardware |
| M9 | Done | A real VPN provider driver (A-329) |
| M10 | Built, confirmation owed | Updating a pair (OS test 47), `frees` and `notes`, and the project's testing key (A-341) |
| M11 | Built, confirmation owed | TCP-AO needs the next LTS kernel (A-628), and more of T-BGP, T-OSPF and T-BFD over PPP |
| M12 | Built, confirmation owed | Failover on real NICs, with a second box |
| M13 | Built, confirmation owed | T-CT-9 on a pair, and a restore failure held to the containers |
| M14 | Not started | Everything in its roadmap section |
| M15 | Waiting | Follows M14 |


### What still needs real hardware

The lab has virtual machines and one real box, so these can only be tested in VMs for now. Each needs doing before relying on it: PPPoE on a real line needs a spare line, and HA failover on real NICs needs a second box.

- LACP against a real switch: a second Linux bond tests the logic, not a switch's behaviour.
- `use-vmac` on a real switch with two boxes: its address learning, multicast handling and failover speed.
- A USB tether from an iPhone and from more Android phones as a WAN, including a tether that offers IPv6 (the pairing is built; one Android phone is proved on IPv4).
- Link modes, flow control and offloads on real `igb` ports, and how long each reset takes: an emulated NIC agrees with whatever it is told.
- PPPoE on a real line, including 1500 on a 1508 parent: the independent-server tests prove a second implementation, not a line.
- Forwarding small packets with a proper packet generator and real NICs: one VM sends only about 2 Mpps ([throughput baseline](../design/throughput-baseline.md)).
- HA failover on real NICs, on a second box: carrier loss and failover timing.
- Realtek 2.5G, ConnectX-3 and later, and Intel X710 cards: OS test 03 shows the drivers and firmware load, nothing about a card. A `priv-flags` flag that is accepted, and `disable-fw-lldp` on an `i40e`, are unproven.
- Sensors, EDAC and the RTC battery on the real board: only `coretemp` reads on the reference box, no EDAC driver claims its memory controller, and no board with ECC has been tried.
- A real kernel hang resetting the real board, with its display, keyboard and serial port, with someone there.
- A packet generator through the real box's NICs.
- IPv6 on the real box: its management port has no IPv6 address, so installs and updates there ran over IPv4 only.
- A proved watchdog on the reference board: neither timer reports why it reset, so every update there needs `ack=no-watchdog` (A-1745).

### Throughput baseline

Measured in VMs with a client, a Flintwall VM routing between two virtio ports, and a server; both families, every sanity check passed ([results](../design/throughput-baseline.md), suite in [test/lab/throughput/](../../test/lab/throughput/)).

- With GSO end to end, every case from bare kernel forwarding to the full rule set with NAT and the connection log runs at 20 to 22 Gb/s on 4 vCPUs: the virtual path is the limit, not the firewall.
- Per packet (offloads off, 1500 bytes): kernel 9.6 / 7.9 Gb/s (IPv4 / IPv6), rules 7.4 / 7.7, NAT 8.2 / 7.2, flow offload 8.6 / 8.7 at about half the CPU.
- Small packets (one-way UDP): kernel 1.18 / 1.11 Mpps, NAT with the rule set and connection log 384 / 365 kpps.
- Queues, not vCPUs, set the scaling: with one queue per NIC, 2, 4 and 6 vCPUs give the same numbers.
- To repeat on 10G hardware: the same suite with real NICs and a separate packet generator.

### Where the OS tests run

The OS tests run on VMs of a hypervisor host through its API (`LAB_BACKEND=pve-api`), from a runner VM that reaches the API directly. A path over SSH to the host still works, and keeps what needs the host itself: the real box's serial port, a passed-through NIC and an NVMe disk given by `args:`.

### Revisit at the next LTS kernel

The image's kernel is 6.18. These wait for the next LTS kernel, and a kernel of our own isn't built meanwhile.

- **TCP-AO for BGP** (A-628): 6.18 has `# CONFIG_TCP_AO is not set`, so a commit using `authentication=ao` or `/routing/bgp/ao-key` is refused with a message saying the kernel lacks it. MD5 stays available. On the new kernel, check `CONFIG_TCP_AO`, lift the refusal, and run T-BGP-7's AO cases.

## How the milestones are organised

Each milestone ends with an exit test, run in the network lab, and a working image. A milestone isn't done until its settings are in the schema, its tests pass, and its settings-catalogue rows are all implemented.

```mermaid
flowchart LR
  M0[M0 Spikes] --> M1[M1 Bootable image]
  M1 --> M2[M2 Core engine]
  M2 --> M3[M3 Interfaces and tunnels]
  M3 --> M4[M4 Routing]
  M4 --> M5[M5 Firewall]
  M5 --> M6[M6 CLI complete]
  M6 --> M7[M7 WAN and services]
  M7 --> M8[M8 Web UI]
  M8 --> M9[M9 Addons]
  M9 --> M10[M10 Updates]
  M10 --> M11[M11 Advanced routing]
  M11 --> M12[M12 HA]
  M12 --> M13[M13 Containers]
  M13 --> M14[M14 1.0 hardening]
  M14 --> M15[M15 1.0 in user testing]
```

## Milestones

### M0: Spikes

Answer the questions that could change the design, each in a few days of throwaway code.

| Spike | Question | If it fails |
|---|---|---|
| Established pin | Reproduce the leak: an established VPN flow that falls back to a pair with a rule, without the pin. Then show the pin stops it, and same-zone failover keeps flows | Redesign before anything depends on it |
| Stateless `fib` | Does `fib daddr . mark oifname` work at raw priority, at line rate, with policy routing? | Compile notrack from routes instead, recalculating on route changes |
| Partial nft reload | Can chains be replaced atomically while keeping sets and named counters? | Re-add dynamic entries inside the transaction |
| Boot and revert | On the real box: ZFSBootMenu from our build, `BootNext` with a trial's own EFI file, watchdog surviving `kexec`, watchdog reset really rebooting the board, read-only root | A custom hook in ZFSBootMenu for the one-shot. If the watchdog can't work, revert needs a manual power cycle, and the docs must say so |
| Forwarding speed | About 900 Mbit/s through PPPoE with CAKE on the i3-7100U, with the PPP device's flows offloaded (A-04) | Lower the recommended line rate, or look at shaping on the lower device |
| WireGuard no-touch | Peer updates through wgctrl with no effect on others; live MTU change | Fix before the design relies on it |
| PPPoE status | Reading AC name, AC MAC and session id from pppd hooks and `/proc/net/pppoe` | Fall back to packet capture during discovery |
| L2TP | `go-l2tp` against a real server using a test account: password login, peer host name and other AVPs, IPv6CP, DHCPv6 prefix delegation, and MTU, MRU and MRRU reaching pppd | Use `xl2tpd` |
| Aliases | Time and memory to load and update large interval sets in one transaction, on 4 GB, including nested aliases that repeat their members' data | Limit alias size, or share sets between aliases where the rule allows it |
| UI | 10,000 rows updating live, compact and comfortable, light and dark, inside a strict CSP | Change framework, with Mantine as the fallback |
| Memory | Full feature set on 4 GB with a capped ARC | Revisit RAM recommendation |
| IPv6 | The firewall designs and connection log again on IPv6, with its [edge cases](12-testing.md#ipv6-edge-cases) | Fix before the design relies on it |

**Exit:** a written result for each, in [test/spikes/README.md](../../test/spikes/README.md).

### M1: Bootable image

Image build, ZFS root, boot environments, module allowlist, read-only root, serial and display consoles, ISO installer with single and mirror disk, and an answer file.

**Exit:** the installer runs unattended in a VM and on the real box. T-OS-1, T-OS-2, T-CONSOLE-1. Boots to a login with nothing else running.

### M2: Core engine

Schema registry, config store, candidates, commit pipeline, reconciler framework, REST on a Unix socket, generated OpenAPI, a very simple `flint`, secrets store, audit log. Safe mode and confirm, the managed layer's store and write path, and the identity allocator, because later milestones depend on their shapes. Only one real object type (`/system/identity`), plus a fake subsystem for testing.

**Exit:** T-COMMIT-*, T-SCHEMA-*, T-APPLY-5, T-SAFE-3, T-SAFE-7, with the fake subsystem.

This is the riskiest milestone in terms of design, so it comes before features, which would otherwise have to be reworked.

### M3: Interfaces and tunnels

Ethernet, VLAN, loopback, bridge, bond in every mode, WireGuard, GRE, VXLAN, IPIP, SIT, addresses, IP settings, state watcher, drift. Status for all of them.

**Exit:** T-APPLY-1 to T-APPLY-4, T-WG-*, T-TUN-*, T-BOND-1, T-RATE-*. **The R-01 test is here:** an unrelated commit changes nothing on any tunnel.

### M4: Routing

Tables, routes of all types, rules with fail-closed tables, health checks. The allocator they use comes from M2.

**Exit:** T-ROUTE-*, T-LEAK-2.

### M5: Firewall

Zones, policy, rules, stateful and stateless, NAT, mangle, MSS, aliases of every type, the service list, conntrack, connection log, lint, compile view, simulator, trace. Flow offload.

**Exit:** the whole policy matrix on the reference topology, on IPv4 and IPv6. T-ZONE-*, T-STATELESS-1, T-LINT-*, T-LEAK-1, T-LEAK-3, T-NAT-1, T-MSS-1, T-ALIAS-*, T-SERVICE-1, T-CONNLOG-1 to T-CONNLOG-3, T-CONNLOG-5, T-RETURN-*. T-CONNLOG-4 follows in M7, with the logging pipeline.

**Before each milestone builds,** its areas of the catalogue are audited: every object against its backend's own documentation and what mature platforms offer, with what's missing put to the owner before building starts (A-114).

### M6: CLI complete

Everything from [05-cli.md](05-cli.md): navigation, completion, help, `monitor`, `export`, safe mode, `/system/shell`. SSH integration.

**Exit:** T-SAFE-1, T-SAFE-4, T-SAFE-5, T-SAFE-8. Full reference topology configured from the CLI alone, and `export` round-trips.

### M7: WAN and services

PPPoE, L2TP, reconnect handling, session history, the Log section, SMART, DHCP client and server, DHCPv6 client and server with prefix delegation both ways, connection tracking helpers, RA, DNS, the mDNS relay, NTP, logging, SNMP, users and permissions, certificates, backup, shaping, tools.

**Exit:** T-PPP-*, T-L2TP-*, T-SMART-1, T-DHCP-*, T-DNS-*, T-HELPER-*, T-QOS-*, T-SECRET-*. **Real-server test** of L2TP and DHCPv6 prefix delegation with a test account, which only needs an internet connection. PPPoE with baby jumbo MTU still needs a line, which means a spare one. **Soak starts here** (D-26).

### M8: Web UI

Webtop, window manager, generated windows, special windows, density and theme, views, context menus, global search, pop-out, the tcpdump window, the zone matrix, the dashboard, the network map, mobile fallback.

**Exit:** T-SAFE-2, T-COMMIT-2, T-UI-*. Full reference topology configured from the UI alone. Every field reachable, checked by a generated test.

### M9: Addons

Addon host, sandbox, managed layer with claims, SDK, signing, reference `vpn-manager`, a dynamic DNS addon (A-107), and the `port-mapping` addon (A-113). Triggers, which use the same managed layer.

**Exit:** T-ADDON-*, T-TRIG-*, and real VPN traffic with forwarded ports. T-SAFE-6. Conditions on BGP and OSPF arrive with M11.

### M10: Updates

Signed images, release pipeline, boot environment update, health check, automatic revert, migrations, offline update, Alpine release transition.

**Exit:** T-UPD-*, including an actual update across two Alpine releases, in the lab.

### M11: Advanced routing

BGP, BFD, route filters, OSPF.

**Exit:** T-BGP-*, T-OSPF-1. Failover from primary to backup path with flows preserved.

BGP sits here rather than in M4 because it needs PPPoE and L2TP for a realistic test.

The BIRD build applies [our patches](../../image/patches/README.md). Any version change shows those patches for rechecking upstream, as D-80 says, and the build takes upstream's fixes that 3.4.0 doesn't have, `40e011d04` and `c5f368437` first, [listed here](../../test/spikes/memory/README.md#birds-repository-on-2026-11-05).

### M12: HA

VRRP, state sync, config replication, rolling updates. The image's `libnetfilter_conntrack` gets [our patch](../../image/patches/README.md), as conntrackd aborts with timestamps on without it (A-84).

**Exit:** T-HA-*.

### M13: Containers

Optional component, zone-integrated networking.

**Exit:** T-CT-*. With it absent, nothing about the base image changes.

### M14: 1.0 hardening

Security review, soak test, the user docs, fuzzing the API and config parser, performance benchmarks, reproducible build check, public release process.

The user docs are a static Hugo site from Markdown, with a search that needs no server (A-1367). The generated reference (every path, the CLI and the REST API, from the schema registry and the OpenAPI) and the site's skeleton are built before M8, so the web UI can link to them and every later change keeps them current. M14 writes the install and first-setup guide, with screenshots taken from a VM by a script, and the operations pages: updates and revert, safe mode, backups, alarms and codes, recovery from a failed boot, troubleshooting. Task guides come after 1.0.

**Exit:** a week-long soak test clean, review findings fixed, all coverage reports complete. The docs site builds with its search, its generated reference matches the schema, and a fresh install in a VM, following only the install guide, reaches a working firewall.

### Nice to have

VRF, and TLS SNI matching. Neither blocks 1.0. VRF's seams go in from M2 and M4 (see [02-architecture.md](02-architecture.md)), so adding it doesn't reshape anything, and T-VRF-1 and T-SNI-1 apply when they're built.

### M15: 1.0 in user testing

1.0 is released for people to install and run on real networks: user acceptance testing. It is labelled a testing release, not stable, until it has run in real use and what that finds is fixed; the maintainers call it stable from the reports (A-5741). The maintainers' own deployments are among the first, each installed on a separate disk so the old system comes back by swapping disks.

Done when: the release has run on real networks, including the real-line cases a lab can't simulate (ISP PPPoE and L2TP, BGP, IPv6), no open issue blocks a stable label, and the stable release is published.

## Risk register

| Risk | Impact | Mitigation |
|---|---|---|
| **Scope.** Everything is in 1.0, and real use comes only at the end (M15). Bugs that only real traffic reveals could reach back into M2's design. | High | Soak on the test box with real but unimportant traffic from M7 onward, such as a guest VLAN behind the current firewall (D-26). |
| Real-line behaviours that a lab can't simulate: ISP PPPoE, L2TP, BGP policy, IPv6 | High | Real-line test in M7, on a spare port if possible |
| HA retrofit | High | Seams from M2. A PPPoE-WAN pair has real limits: NAT flows and tunnel sessions don't survive failover |
| ZFS and kernel version coupling | Medium | Image pins both, and the build fails when they mismatch |
| Community repo support ends quickly | Medium | See [09-updates.md](09-updates.md) |
| Memory: 4 GB with ZFS, BGP, HA and containers | Medium | M0 spike, ARC cap, per-feature budget |
| Upstream gaps: `go-l2tp` needs patches and is quiet upstream | Medium | Proven against a real server in spike 08, with `xl2tpd` as a fallback |
| Country and AS data terms: the data vendor can change its terms or end the free tier | Low | Users supply their own key, nothing is shipped, and `provider=file` works with other data |
| Maintainer load, for a public project | Medium | Small, boring dependencies. Generated surfaces. Contributions gated by tests |
| A single test box, one disk, no TPM | Low | VMs for mirror tests and TPM sealing, with a virtual TPM |

## After 1.0

Task guides in the user docs (A-1367), passkeys, arm64 images, a public addon catalogue, schedules on rules, RSTP and MSTP, and RADIUS or LDAP login. More as users ask, with depth first (R-44).

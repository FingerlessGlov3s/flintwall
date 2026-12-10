# Flintwall

An open source firewall appliance: Alpine Linux on ZFS, with a Go control plane, zones that follow real routing, a path-style CLI and a web desktop.

![The Flintwall web desktop with the Firewall Rules, Interfaces and traffic windows open](assets/readme/desktop.png)

## Features

Everything here is built and has been run in the lab. What is still owed is in the [Status](#status) table.

**Firewall and zones**

- Zones that follow routing: `TRUST -> INTERNET` checks the real egress interface, so a public address routed through a VPN is not treated as the internet. Established flows are pinned, so a flow can't leak out of the wrong path when its route disappears.
- Stateful or stateless forwarding, chosen per zone pair.
- Rules, NAT, marks and MSS clamping. Aliases of hosts, networks, URLs, countries, AS numbers, dynamic IPv6 prefixes and other aliases. A service list, connection tracking and flow offload.
- A rule linter, a simulator that says what a packet would meet, and a trace.
- CAKE traffic shaping, including on PPPoE.

**Commit and safety**

- Each session has its own candidate, with a diff and preview before anything changes.
- A commit touches only what differs, and the kernel is read back afterwards. An unrelated commit doesn't disturb a tunnel, a peer, a session or a counter.
- Safe mode (off by default): when it is on, losing your session undoes your work, even across a power cut. Timed confirm, rollback and a lockout check.

**Networking, routing, VPN and WAN**

- Ethernet, VLAN, bridge, bond (every mode, including LACP), WireGuard, GRE, VXLAN, IPIP and SIT.
- Static and blackhole routes, policy routing, health checks and recursive next hops.
- BGP, OSPF and BFD, with filters, prefix lists and RPKI.
- WAN over PPPoE, L2TP or a DHCP client, with DHCPv6 prefix delegation. Status shows what the far end said, such as the PPPoE access concentrator and the reason a BGP peer dropped.

**Services**

- DHCP for both families with DNS registration, a DNS resolver, router advertisements, NTP, SNMP, LLDP and an mDNS relay.
- Disk health with SMART checks.

**High availability, addons and containers**

- A failover pair with state replication.
- Addons with an SDK, signed packages and a sandbox. An addon can own a tunnel's live peer and address, and the UI shows the real values with the owner's name.
- Optional containers for small helpers.
- Triggers: when a status value changes, enable or disable rules, send a webhook or kill connections, and undo it on recovery. No scripts.

**Updates and platform**

- Each update is a complete signed image in a new ZFS boot environment. A failed boot returns to the old one by itself.
- About 110 packages, read-only root, no package manager and no language runtimes on the box.
- An installer for one disk or a mirror, with serial and display consoles.

**CLI, web UI, API and MCP**

- One schema defines every setting. The CLI, REST API, web UI and documentation are generated from it, so no setting exists on only one surface, and [a catalogue](docs/spec/settings/README.md) lists every setting or says why it is omitted.
- Users, groups and permissions, TOTP, SSH certificates and an audit log.
- A web desktop with windows you can arrange side by side, saved views and a command palette.
- An MCP server.

**Observability**

- Status comes from the kernel, and differences from the configuration are flagged.
- A connection log, syslog, metrics, alarms and notifications.

## Status

Flintwall is in development and has no release yet. The full detail, including what still needs real hardware, is in the [roadmap](docs/spec/13-roadmap.md#progress).

| Milestone | Status | Still to do |
|---|---|---|
| M0 Spikes | Done | — |
| M1 Bootable image | Done | The console test (T-CONSOLE-1) with someone at the real box |
| M2 Core engine | Done | Durability through a real power cut |
| M3 Interfaces and tunnels | Done | Link modes and LACP on real ports and switches |
| M4 Routing | Done | — |
| M5 Firewall | Done | Proof on real NICs |
| M6 Users and the CLI | Done | — |
| M7 WAN and services | Mostly built | PPPoE on a real line, and USB tethering on real phones |
| M8 Web UI | Built, confirmation owed | An hour-long soak, stock Safari and Firefox on real devices, and load numbers on reference hardware |
| M9 Addons | Done | A real VPN provider driver (A-329) |
| M10 Updates | Built, confirmation owed | Updating a pair (OS test 47), `frees` and `notes`, and the project's testing key (A-341) |
| M11 Dynamic routing | Built, confirmation owed | TCP-AO needs the next LTS kernel (A-628), and more of T-BGP, T-OSPF and T-BFD over PPP |
| M12 High availability | Built, confirmation owed | Failover on real NICs, with a second box |
| M13 Containers | Built, confirmation owed | T-CT-9 on a pair, and a restore failure held to the containers |
| M14 1.0 hardening | Not started | Everything in its roadmap section |
| M15 1.0 in user testing | Waiting | 1.0 released for real-world testing; called stable once it has run in real use |

## Quick start

You don't need a lab to build and test the Go code. You need Go at the version in [go.mod](go.mod).

```sh
go build ./...
go test ./...
```

The web UI sources are in [ui/](ui/README.md), and the built interface is committed, so `go test` needs no Node. To work on the UI, use Node 26 or newer:

```sh
npm --prefix ui ci
npm --prefix ui run typecheck
npm --prefix ui test
```

To build the documentation site, install the Hugo and Pagefind versions in [site/tools.pins](site/tools.pins), then:

```sh
sh site/build.sh
```

The tests that need Linux, nftables or virtual machines are described in [CONTRIBUTING.md](CONTRIBUTING.md).

To try the image, the build in [image/](image/README.md) makes an installer as an ISO or a USB image, which boots in a VM or on a UEFI machine. It runs a text wizard on the serial port and the display, or reads an answer file. There are no published images yet, and the [install guide](site/content/install/_index.md) is not written until release.

## Where to read next

- [docs/spec/00-overview.md](docs/spec/00-overview.md): what Flintwall is, its principles and the scope of 1.0.
- [site/](site/): the source of the documentation site, including the generated reference.
- [CONTRIBUTING.md](CONTRIBUTING.md): how to build, test and send a change.
- [SECURITY.md](SECURITY.md): how to report a vulnerability.

## Licence

AGPL-3.0 for the core ([LICENSE](LICENSE)), Apache-2.0 for the addon SDK ([sdk/LICENSE](sdk/LICENSE)). [NOTICE](NOTICE) lists the third-party code the repository carries.

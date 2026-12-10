# Flintwall specification

Flintwall is an open source firewall appliance: Alpine Linux on ZFS, with a Go control plane, zones that follow real routing decisions, a path-style CLI, and a web desktop where windows make debugging easier.

**Status:** specification, with M1 to M7 (M7 mostly) and M9 to M13 built, the web UI (M8) next; see [Progress](13-roadmap.md#progress). **Readers:** anyone implementing or reviewing Flintwall.

## What makes it different

| Idea | What it means |
|---|---|
| **Zones follow routing** | `TRUST -> INTERNET` checks the real egress interface. A public address routed through a VPN isn't "internet", so the rule doesn't pass it. Established flows are pinned, so a VPN flow can't leak out of the WAN if its route disappears. |
| **Stateful and stateless, per zone pair** | A pair can forward packets with no connection tracking, for a network with its own firewall behind it. |
| **Commits change only what differs** | An unrelated commit doesn't touch a tunnel, peer, session or counter. Everything is verified in the kernel afterwards. |
| **Safe mode** | Off by default. When on, losing your session undoes your work, even across a power cut. |
| **One schema** | Every setting is defined once. CLI, API, UI and docs are generated from it, so no setting exists on only one surface. |
| **Settings depth** | A catalogue lists every setting for each feature. A feature isn't done until each row is built or explicitly omitted, with a reason. |
| **Addons that belong** | An addon can own a tunnel's live peer and address with no commits, and the UI shows the real values with the owner's name. No repair loops or scripts. |
| **Triggers** | When PPPoE or BGP drops, turn on a lower MSS and send a webhook, then undo it when it recovers. Declarative, with no scripts. |
| **Status for debugging** | PPPoE shows AC name, AC MAC and session id. L2TP shows the peer's host name and vendor. BGP shows why a peer dropped. |
| **Small and patchable** | About 110 packages, with no package manager or language runtimes on the box. Read-only root. Unused daemons don't run. |
| **Updates that can't strand you** | Each update is a complete signed image in a new ZFS boot environment. A failed boot returns to the old one automatically. Alpine release moves work the same way. |

## Principles

Where these conflict, earlier ones win.

1. **Fail closed.** If something's missing, traffic is dropped, never allowed by accident.
2. **Nothing silent.** Everything accepted takes effect, or there's a visible reason it didn't.
3. **Show the truth.** Status comes from the kernel. Differences from config are flagged.
4. **Don't disturb.** A change affects only what it needs to, and the preview says what that is.
5. **Depth before breadth.** A feature is complete or not included.
6. **Small attack surface.** Each package, daemon and open port has to earn its place.
7. **One way to do things.** One update path, one commit path, one schema, one first-match rule.

## Writing rules

- **No internal id in text a user can read.** Decision (A-nnn, D-nn), review (N-4, S-6), test (T-HA-4) and open-question (REBIND-3) ids belong in code comments, specs and commit messages. Help text, error and warning messages, alarm details, CLI output and API responses say the thing in plain words. Error and warning codes (E-DHCP-12, W-FW-12) are part of the product and stay. `test/repo/noids_test.go` enforces it (A-1440).

## Non-goals

- **Not a NAS, or a general server.** Containers exist as an optional component for small helpers.
- **Wi-Fi, LTE modems and switch-chip features** are out of scope. Use external devices.
- **No telemetry, accounts or cloud dependency.**
- **No script interpreter on the box.** Automation goes through the API or addons.
- **No proxy, IDS, or VPN-provider integrations in the core.** These are addons.

## Scope of 1.0

| Area | Includes |
|---|---|
| Interfaces | Ethernet, VLAN, bridge, bond in every mode including LACP, loopback, veth, WireGuard, GRE, VXLAN, IPIP, SIT, and WANs on PPPoE, L2TP or a DHCP client |
| Routing | Static, blackhole, policy routing, health checks, recursive next hops, BGP, BFD, OSPF |
| Firewall | Zones, stateful and stateless pairs, rules, NAT, marks, MSS clamping, aliases (hosts, networks, URLs, countries, AS numbers, dynamic IPv6, nested), a service list, conntrack, flow offload, lint, simulator, trace |
| Shaping | CAKE both ways, including on PPPoE |
| Services | DHCP with DNS registration, DNS, router advertisements, DHCPv6-PD, NTP, SNMP, LLDP |
| Management | CLI, web desktop, REST API, users and permissions, TOTP, audit log, syslog, metrics |
| Automation | Triggers on any status value: enable or disable rules, webhooks, connection kills |
| Safety | Per-session candidates, diff and preview, safe mode, confirm, rollback, lockout check |
| Platform | ZFS root, single or mirror, boot environments, snapshots, SMART checks and scheduled tests, serial and display consoles, signed updates, automatic revert, installer |
| Extensions | Addons with SDK, reference VPN addon, optional containers, HA pair |

**Nice to have, not blocking 1.0:** VRF, and TLS SNI in firewall rules.

## Glossary

| Term | Meaning |
|---|---|
| **Zone** | A named set of interfaces |
| **Pair** | An ordered `from -> to` of zones |
| **Candidate** | A session's staged, uncommitted changes |
| **Running config** | The last committed configuration |
| **Managed layer** | Runtime state owned by an addon or subsystem, outside commits |
| **Claim** | An addon's ownership of named fields on an object |
| **Provenance** | Where a value came from: config, default, managed, or dynamic |
| **Boot environment** | One OS version, as a ZFS dataset |
| **Trial boot** | Booting a new boot environment once, returning to the old one if it fails |
| **Guard** | The mechanism behind safe mode and timed confirm |
| **Reconciler** | The component that compares desired and actual state and makes minimal changes |

## How to read this spec

| Doc | Covers |
|---|---|
| [01 Requirements from experience](01-requirements-from-experience.md) | What went wrong elsewhere, as testable requirements |
| [02 Architecture](02-architecture.md) | Processes, schema, reconciler, boot, API, repo layout |
| [03 Config and commit](03-config-and-commit.md) | Object model, candidates, pipeline, safe mode, secrets |
| [04 Firewall](04-firewall.md) | Zones, stateless, NAT, kill switches, lint, debug tools |
| [05 CLI](05-cli.md) | Paths, commands, prompts |
| [06 Web UI](06-webui.md) | Web desktop, density, themes, component framework, MCP |
| [07 Addons](07-addons.md) | Why processes, claims, sandbox, reference addon |
| [08 OS platform](08-os-platform.md) | Packages, kernel modules, ZFS, boot, installer |
| [09 Updates](09-updates.md) | Images, trial boot, Alpine moves, patching |
| [10 Observability](10-observability.md) | Status, logs, audit, metrics, debug tools |
| [11 Security](11-security.md) | Threat model, hardening, supply chain |
| [12 Testing](12-testing.md) | Rules for tests, the matrix, required tests |
| [13 Roadmap](13-roadmap.md) | Milestones, spikes, risks |
| [14 Decisions](14-decisions.md) | What's decided, what's open |
| [15 Triggers](15-triggers.md) | Reacting to state changes, with no commit |
| [Settings catalogue](settings/README.md) | Every setting, for each feature |
| [Platform facts](../design/platform-facts.md) | Research with sources |

New to the project? Read this page, then 01, 04 and 03.

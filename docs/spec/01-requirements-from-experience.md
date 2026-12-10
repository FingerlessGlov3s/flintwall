# Requirements from field experience

Each requirement below comes from something that went wrong, or nearly did, while running and migrating a real multi-VLAN firewall with policy routing, VPN egress and public hosts. Each has a test, so it can't quietly regress. Test ids refer to [12-testing.md](12-testing.md).

## Commit and apply

| Id | What went wrong | Requirement | Test |
|---|---|---|---|
| R-01 | Every commit deleted and recreated every WireGuard interface, even when WireGuard hadn't changed. Handshakes restarted, and peers with no endpoint were unreachable until the client re-handshook, for over 25 seconds in one case. | Apply only what differs. An unrelated commit must not change any interface's index, reset a peer's session, or lose a roamed endpoint. Changing one peer must not touch another. | T-APPLY-1 |
| R-02 | A policy route was installed, then the tunnel it pointed at was rebuilt milliseconds later, deleting the route. The log still said success. | One dependency graph orders every apply. After applying, read the kernel back and report anything that doesn't match. Never log success for intent. | T-APPLY-2 |
| R-03 | One shared candidate meant a commit carried someone else's half-finished edit, and a stray form save blocked commits for everyone. | Each session has its own candidate. A commit carries only that session's changes, with a three-way merge against the base revision and conflicts reported per field. | T-COMMIT-1 |
| R-04 | Web forms wrote every default into the pending edit, so opening and saving a form created a diff. | Forms send only fields the user changed. Saving with no real change produces no diff. Config stores only explicitly set values. | T-COMMIT-2 |
| R-05 | A dry run passed what the real commit then rejected. | Dry run and commit share one code path, and differ only in the final apply step. | T-COMMIT-3 |
| R-06 | Unknown config fields were silently dropped: a route with a misspelt key loaded with no target, and an `mtu` on a tunnel vanished. | Unknown fields are errors, on every surface, including import and restore. | T-SCHEMA-1 |
| R-07 | Commits reset runtime-populated aliases to their configured entries. | A commit never disturbs dynamic state: dynamic list entries, managed fields, sessions, counters. | T-APPLY-3 |
| R-08 | An address was accepted and shown in config, but silently not applied because of an unrelated mode setting. RAs still advertised its prefix. | Anything accepted must take effect, or the commit fails or warns with the reason. Status always shows the kernel's view, so a gap is visible. | T-APPLY-4 |
| R-09 | Nobody could tell what a commit would disturb before running it. | Commit preview lists the disruption per object, from each setting's declared impact: live, flap or restart. | T-COMMIT-4 |

## Policy routing

| Id | What went wrong | Requirement | Test |
|---|---|---|---|
| R-10 | A policy's table was empty, so marked traffic fell through to the main table and left via the WAN with no error. | Policy routing fails closed by construction. A table used by a `lookup-only-in-table` rule gets a terminal blackhole, applied before the rule exists. | T-LEAK-1 |
| R-11 | A blank policy action validated, committed, and leaked. | A rule with no usable action or table is a commit error. | T-LEAK-2 |
| R-12 | Marks and table numbers were derived from list position, so editing one policy renumbered the others. | Marks and table ids are allocated once per object and never move or get reused. | T-ROUTE-1 |
| R-13 | Policies were non-terminating, so the last match won, the opposite of what the priority number implied. A catch-all overrode its exceptions. | First match terminates, everywhere: firewall rules, routing rules, NAT. The order on screen is the evaluation order. | T-ROUTE-2 |
| R-14 | Policy routing had no negation and couldn't use aliases, so each exception needed its own policy. | Steering can match aliases through marks, with negation, and with port ranges. | T-ROUTE-3 |
| R-15 | Blackhole and interface routes were available from only one of the CLI, API or UI, and lived in two different config locations. | All route types are one object type, available on every surface. | T-SCHEMA-2 |
| R-83 | With two WANs, a connection arriving on the second has its replies sent by the default route on the first, with the second's address, and the ISP drops them. A port forward on that WAN just doesn't work. | Replies leave by the interface the connection arrived on, for port forwards, routed hosts and the router's own services, on IPv4 and IPv6, with nothing to configure. A WAN that's down fails closed. |

## Zones and firewall rules

| Id | What went wrong | Requirement | Test |
|---|---|---|---|
| R-20 | A zone pair was decided before any rule ran, so a host exception between two zones couldn't exist. Real policies had to leave interfaces out of zones. | Zone pairs contain ordered rules with host, list and service matches. Zones and exceptions never compete. | T-ZONE-1 |
| R-21 | "This network must not leave via the WAN" couldn't be written as a rule: rules matched the arrival interface, and the egress hook ran after source NAT. | Rules run with the real egress interface known, before source NAT, and see the original source address. | T-ZONE-2 |
| R-22 | Zones didn't cover traffic to the router itself. | `self` is a zone. Traffic to and from the router goes through the same pair and rule model. | T-ZONE-3 |
| R-23 | Zone denies weren't logged, while interface drops were. | Every implicit and default drop can be logged, with the zone pair and a stable prefix. | T-ZONE-4 |
| R-24 | A block on an IPv4-only list, followed by a pass to `any`, opened all of IPv6. A real DMZ-to-LAN hole came from this. | Lint flags this as a commit warning naming both rules. See [04-firewall.md](04-firewall.md). | T-LINT-1 |
| R-25 | Protocol `icmp` in a rule silently meant IPv4 only. | A rule's family is explicit, and `icmp` on a dual-stack rule covers ICMP and ICMPv6 or is rejected. | T-LINT-2 |
| R-26 | Default ICMP rules also matched forwarded traffic and undercut zones. Direction `in` meant both input and forward. | No default rule crosses zones. Input and forward are different zone pairs, so the ambiguity can't arise. | T-ZONE-5 |
| R-27 | New VLANs could reach management by default. | Default deny, including to management, for every new interface. Management is an explicit grant per zone. Lockout protection never widens access. | T-ZONE-6 |
| R-28 | Giving an interface a role silently rewrote existing rules, moved their source network, and changed which networks the DNS resolver would answer. | No label has hidden effects. Anything derived is shown in the commit preview. | T-COMMIT-5 |
| R-29 | The DNAT companion accept bypassed zone policy, with no interface match and no visibility. | Implicit accepts are visible rows with counters, scoped to the pair they belong to, and can be turned off. | T-ZONE-7 |
| R-30 | A port forward couldn't filter by source, and another form couldn't filter by destination, so it could catch traffic for other public addresses. | NAT rules take source and destination filters. Rules differing only by destination aren't a conflict. | T-NAT-1 |
| R-31 | The built-in MSS clamp ran after the established accept, so it missed the SYN-ACK. A 1460 MSS left a 1420 tunnel. | MSS clamping is first-class, covers SYN and SYN-ACK, and runs before the established accept. | T-MSS-1 |
| R-32 | No `notrack`: with a 300 second UDP timeout, 1,000 NTP queries a second means 300,000 conntrack entries. | Stateless zone pairs and per-rule `track=no`, with the required untracked accept handled for you. | T-STATELESS-1 |
| R-33 | The compiled ruleset was readable, and being able to preview it from a candidate was the most useful debugging tool available. | Keep this: rules compile to readable nft with names as comments, and any object has a compile view from the candidate. | T-COMPILE-1 |

## Settings and parity

| Id | What went wrong | Requirement | Test |
|---|---|---|---|
| R-40 | Basic settings were missing: no tunnel MTU, no per-peer disable, no address-less tunnel, no `pref-src`, no CAKE overhead, no download shaping, no L2TP client. | The [settings catalogue](settings/README.md) is the definition of done. Every setting is implemented or listed as omitted with a reason. CI compares the catalogue with the schema. | T-SCHEMA-3 |
| R-41 | Features were reachable from only one of CLI, API, YAML or UI, so the build scripts mixed all four. | One schema generates the CLI, API, UI forms and docs. A feature can't exist on only one surface. | T-SCHEMA-2 |
| R-42 | Zones couldn't be created from the CLI at all, because the only command needed a zone that already existed. | Every object has `add`, `set`, `remove`, `print` by construction. | T-SCHEMA-2 |
| R-43 | Docs and API reference disagreed with the shipped binary, and the OpenAPI URL returned 404. | Docs and OpenAPI are generated from the schema at build, and served by the box itself. | T-SCHEMA-4 |
| R-44 | Breadth came at the cost of depth: many advanced features, while basic tunnel settings were missing. | Depth first. A feature is added complete or not at all. | Review |

## Addons and runtime state

| Id | What went wrong | Requirement | Test |
|---|---|---|---|
| R-50 | The platform had no concept of runtime state owned by an addon. A VPN addon needed a 2-second repair loop to restore its peers and lists after each commit. | Addons own declared fields and objects in a managed layer that survives commits. If an addon needs a repair loop, the platform has failed. | T-ADDON-1 |
| R-51 | The UI read config rather than the kernel, so a tunnel managed at runtime showed a placeholder address, or none. | Status shows live kernel values next to config, marked with their owner. | T-ADDON-2 |
| R-52 | Addon routes didn't survive a commit, and there was no supported way to declare them. | Addons declare routes through the API, and the reconciler treats them like any other route. | T-ADDON-3 |
| R-53 | An accept in an addon's own table couldn't override a drop in the main table, so addons needed special hooks. | Addons don't write firewall tables. They publish dynamic list entries and services that visible rules reference. | T-ADDON-4 |
| R-54 | Addon binaries ran as root with all capabilities, and unsigned local packages installed with no review. | Addons run unprivileged and declare capabilities. Unsigned addons need an explicit setting and show a permanent warning. | T-ADDON-5 |
| R-55 | Disabling left firewall rules loaded. Uninstalling deleted all the addon's data, so updates needed a manual workaround. | Disable fully unloads. Uninstall keeps data unless purge is requested. Upgrades keep data. | T-ADDON-6 |
| R-56 | The embedded addon scripting language needed its own sandbox and couldn't do real API clients, so the real logic moved to a binary anyway. | No embedded scripting language. An addon is a process. See [07-addons.md](07-addons.md). | Review |

## Secrets

| Id | What went wrong | Requirement | Test |
|---|---|---|---|
| R-60 | A field documented as encrypted secret storage was plaintext in the running config, its git history and API reads. A real password reached a chat this way. | Secrets live outside config, are encrypted at rest, and are write-only through every API. Config, history and logs hold references only. | T-SECRET-1 |
| R-61 | A wizard's session endpoint returned submitted passwords. | No endpoint returns a secret, ever. Status shows `is-set` and a fingerprint at most. | T-SECRET-2 |

## Services

| Id | What went wrong | Requirement | Test |
|---|---|---|---|
| R-70 | DHCP lease names never reached DNS, with no setting to enable it. | DHCP to DNS registration is native, per network, including PTRs. | T-DHCP-1 |
| R-71 | Lease names used one global domain rather than the pool's. | Domain is per network. | T-DHCP-1 |
| R-72 | Custom DNS options landed in the wrong config section and failed. | Escape hatches name the section they land in, and are marked unsupported. | T-DNS-1 |
| R-73 | Resolver access depended on interface roles, whatever the firewall said. | DNS access is its own explicit object. Commit warns when it disagrees with the firewall. | T-DNS-2 |
| R-74 | Static leases couldn't populate firewall lists, so moving a host meant two edits. | A lease can add its address to aliases. | T-DHCP-2 |

## Testing discipline

| Id | What went wrong | Requirement |
|---|---|---|
| R-80 | A pass count was overstated because a DNS check counted a timeout's error text as an answer, which hid a real bad rule. | Probes report which host answered. A deny test only counts if a positive control on the same path passes. |
| R-81 | An empty packet capture read as 1 because of a stray line. | Count packets from a pcap, never from text output. |
| R-82 | Expected results taken from the new config can't catch porting mistakes. | Expected results come from an independent policy description, never from the compiled config. |

## Keep from what worked

These all worked well and should carry over.

- Candidate, diff, commit, and confirm with automatic rollback.
- Conntrack surviving a commit, which took 3 to 4 seconds.
- Failed validation applying nothing.
- Running each daemon's own config check before apply.
- Aliases as real nft sets, updated live with no reload.
- A per-pair verdict table covering every zone pair, with a list of unzoned interfaces.
- Readable rendered rules, with names as comments.
- Rate-limited drop logs with structured prefixes.
- Services bound to named interfaces, separately from the firewall.
- Interface-translated NAT as a true masquerade that follows a changing address.
- Good CLI help.

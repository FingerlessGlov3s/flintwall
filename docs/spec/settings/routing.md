# Routing settings

Addresses, neighbours, IP settings, VRFs, tables, nexthops, routes, rules, BGP, OSPF, BFD, route filters and health checks. Format, column meanings and tiers are defined in [README.md](README.md).

**Backends this file was written against:**

| Component | Version | Evidence |
|---|---|---|
| BIRD | 3.4.0, built by us from Alpine edge's recipe (D-78). The field labels and options here were read from 3.2.4, and M11 checks them against 3.4.0 | Alpine package index, plus the v3.2.4 `doc/bird.sgml` and source tree |
| Linux | `linux-lts` 6.18.60-r0 on Alpine v3.24 | Alpine package index; `Documentation/networking/ip-sysctl.rst` and `vrf.rst`; uapi headers from the kernel master branch |
| iproute2 | current | ip-address(8), ip-route(8), ip-rule(8), ip-neighbour(8), and `ip/ipaddress.c`, `ip/iprule.c` |
| nftables | current | nft(8) |

Evidence rule: backend knobs were checked against those sources. "Known as" names come from reference documentation for widely deployed routers. Defaults marked "design" are Flintwall decisions, not backend facts. Anything else unconfirmed says `(unverified)`.

## Shared routing model

Every object below relies on these definitions.

### Who writes which route

The kernel FIB is the source of truth for forwarding. Each kernel route has exactly one writer, identified by `rtm_protocol`, so a route's origin never has to be guessed.

| Origin | Writer | `rtm_protocol` | Default distance | Rank | How it reaches BIRD |
|---|---|---|---|---|---|
| connected | kernel, from addresses | 2 `RTPROT_KERNEL` | 0 | n/a | `protocol direct`, never exported back |
| static | Flintwall, netlink | 4 `RTPROT_STATIC` | 1 | 0 | kernel `learn` |
| ppp | Flintwall, on interface up | 240 (design) | 1 | 1 | kernel `learn` |
| dhcp | Flintwall, from the DHCP client | 16 `RTPROT_DHCP` | 10 | 2 | kernel `learn` |
| slaac | kernel, from router advertisements | 9 `RTPROT_RA` | 10 | 3 | kernel `learn` |
| addon | Flintwall, through the addon API | 241 (design) | 1 | 4 | kernel `learn` |
| managed | Flintwall: terminal blackholes, the return path's tables and checks' private paths | 242 (design) | n/a | n/a | never: the kernel protocol's import drops it, and metric 4294967295 |
| boot | the boot, from the installer's record of the management port (`net-apply`) | 243 | n/a (metric 0 on IPv4, 1024 on IPv6) | n/a | kernel `learn`, as an alien route |
| ospf | BIRD | 12 `RTPROT_BIRD` | 110 | 5 | native |
| bgp | BIRD | 12 `RTPROT_BIRD` | 20 external, 200 internal | 6 | native |
| external | anyone else | any other | shown, not managed | n/a | not learned (see below) |

Values 240, 241, 242 and 243 are private to Flintwall and are published in `/etc/iproute2/rt_protos.d/flintwall.conf` so `ip route` prints names. pppd runs with `nodefaultroute`; it never writes routes itself. 240 means a PPP route alone, so BIRD's import and the dynamic view tell PPP defaults from what Flintwall keeps for itself by protocol number. BIRD writes OSPF and BGP routes both as 12, so their origin is read from the metric's rank: 5 is `ospf`, 6 is `bgp`, and anything else from BIRD is `bird`, with a warning. A router advertisement's default lands at the slaac metric for its interface's distance, as `ra_defrtr_metric` is always written, not at the kernel's 1024, which would read as distance 1 and beat eBGP. Default distances for connected, static and dhcp match common practice; ospf and bgp values are the conventional ones (unverified as a universal default).

BIRD's relationship with the kernel, per table and family:

- One `protocol kernel` per BIRD table, because BIRD allows only one per table. Options: `learn yes`, `persist yes`, `metric 0`, `scan time 20` (design; BIRD's default is 60 s, `krt.c`), `kernel table <id>`.
- BIRD treats `RTPROT_BOOT` and unknown protocol values as alien, so `learn` brings Flintwall's static, PPP, DHCP and addon routes into BIRD, including blackholes, without any BIRD reconfiguration when a PPP link flaps. `proto kernel` routes are not learned; `protocol direct` supplies connected routes instead.
- The kernel protocol's export filter is `where source ~ [RTS_BGP, RTS_OSPF, RTS_OSPF_IA, RTS_OSPF_EXT1, RTS_OSPF_EXT2]`, so BIRD only ever writes routes it computed. BIRD also never exports a route back to the protocol that imported it.
- The export filter rejects and logs any route without `krt_metric`. An unset metric would mean metric 0 on IPv4 and collide with connected routes.
- `external` routes are shown in the dynamic view with a warning and left alone. The kernel protocol import filter accepts only the origins above, by `krt_source`, and derives each route's preference from its `krt_metric`.

### Distance to metric

Distance is the operator's number (0-255, lowest wins). Linux has only a metric on the `(table, dst, tos)` key. The mapping is fixed:

```text
kernel metric = distance * 1000 + rank
BIRD preference = 1024 - 2 * distance        (BGP and OSPF)
BIRD preference = 1025 - 2 * distance        (kernel-learned routes)
```

Why this shape:

- Connected routes keep their kernel metrics: 0 on IPv4, 256 on IPv6. Both are below 1000, so connected always beats distance 1.
- **Metrics must not collide across writers.** BIRD installs IPv4 routes with `NLM_F_REPLACE`, and its own source notes that this does not check `rtm_protocol` and is safe only "when dedicated priority is used" (`netlink.c`). The rank gives every origin a dedicated metric at the same distance.
- A route object's metric is derived and is never set directly. Two static routes with the same table, destination and distance are one ECMP route (see `/ip/route` or `/ipv6/route`), since the kernel key would otherwise collide.
- BIRD sets `krt_metric` in the compiled import filter of each BGP and OSPF channel, with the kernel protocol at `metric 0`, the documented way to use per-route metrics.
- Inside a BIRD table, preference decides the best route, and only that route can reach the kernel protocol. The odd/even split makes a kernel-learned route win a tie, matching the rank order.

Worked example, one table, three default routes:

| Route | Distance | Metric | Result |
|---|---|---|---|
| Learned over eBGP, primary | 20 | 20006 | Active |
| Learned over eBGP, backup, same distance, lower local-pref | 20 | not in kernel | BIRD keeps it as a candidate, the dynamic view shows it inactive with reason `not-best` |
| Static via LTE with a check, last resort | 250 | 250000 | In the kernel, used only when the lower metric is gone |

A static route below the BGP distance wins inside BIRD, so the BGP route leaves the kernel. Above it, both are in the kernel and the kernel picks the lower metric. Either way the lowest distance forwards.

### Missing and returning interfaces

A route, address, rule or neighbour names its interface. Linux deletes routes and addresses when a device goes away, and a PPP interface goes away on every reconnect, so the config is the durable copy:

1. The controller subscribes to `RTNLGRP_LINK`, `RTNLGRP_IPV4_IFADDR`, `RTNLGRP_IPV6_IFADDR`, `RTNLGRP_IPV4_ROUTE`, `RTNLGRP_IPV6_ROUTE`, `RTNLGRP_IPV4_RULE` and `RTNLGRP_IPV6_RULE`.
2. On device removal or admin-down, dependent objects stay in config and show `inactive`, with a reason such as `interface-missing`.
3. On `RTM_NEWLINK`, the reconciler applies in a fixed order: per-interface sysctls, VRF membership, addresses, neighbours, then routes. Rules are not per-link events: the kernel keeps them and marks them detached.
4. Reinstalling is idempotent and does not touch unrelated routes. No commit is needed.
5. A periodic pass (default 30 s, design) repairs drift such as a route removed by hand, and logs it.

Carrier loss is different from device loss. IPv4 routes stay in the kernel with `RTNH_F_LINKDOWN`. `ignore-routes-with-linkdown=yes` (default) makes the kernel skip them, and the dynamic view reports `no-carrier`.

### Recursive next hops

Linux has no recursion: a gateway must resolve to a directly attached next hop when the route is installed, and nothing re-resolves it afterwards. Flintwall implements recursion in the controller by flattening:

1. A static route's `gateway` is resolved against the route's table, using only routes whose `scope` is at or below this route's `target-scope`. Lowest distance wins among matches.
2. Resolution repeats until it reaches a connected route or a gateway with `onlink`. The depth limit is 8 (design); loops and overruns make the route inactive with reason `recursion-limit`.
3. The kernel gets the flat result: `RTA_GATEWAY` immediate gateway, `RTA_OIF` immediate interface. The dynamic view shows both as `immediate-gw` and `immediate-interface`, alongside the configured `gateway`.
4. The controller re-resolves on any route, link or check event that touches a route in the chain, then replaces the kernel route with a single `RTM_NEWROUTE` carrying `NLM_F_REPLACE` at the same metric.

`scope` and `target-scope` are the numeric recursion ranks engineers expect. They are not the kernel's `rtm_scope`, which is a separate setting, `kernel-scope`.

| Route | scope | target-scope |
|---|---|---|
| connected | 10 | n/a |
| static (default) | 30 | 10 |
| ospf | 20 | 10 |
| bgp, direct session | 40 | 10 |
| bgp, multihop or internal | 40 | 30 |

Scope defaults are design values modelled on common practice; only connected 10, static 30/10 and BGP VPN cases were seen in reference documentation.

So a host route to a far probe target with `scope=10` can carry a default route with `target-scope=11`, and that default follows the host route's check state. `check-gateway` on the recursive route probes through the current immediate gateway.

BIRD's own recursion is not used for static routes: its BGP `gateway recursive` mode allows only one level of indirection, and it would miss routes in tables it does not hold. BGP sessions do use `gateway recursive` for multihop peers, resolving through `igp table`, which contains kernel-learned routes.

Nexthop objects (`ip nexthop`) are `/routing/nexthop` (A-203). A route with `nexthop-group` names one, and has no gateway of its own to resolve, so the resolver leaves it alone: what it sends by is the nexthop object's, which a change rewrites in place for every route through it.

### Stable identifiers

Table ids, conntrack zones, routing-mark values, BIRD protocol names and rule identities are allocated once from a persistent store, keyed by the object's internal id, not its name or position. Renaming keeps the number. Deleting retires the number until an explicit `/routing/table` purge. No edit to one object renumbers another.

### Talking to BIRD

BIRD has no JSON output: neither the v3.2.4 guide nor its source offer it. Flintwall reads status over the control socket:

- The Go client speaks the line protocol directly on a `cli "/run/flintwall/bird/bird-ro.ctl" { restrict; }` socket (read path) and on the main socket (write path), not by running `birdc`. Lines carry a 4-digit reply code from `doc/reply_codes`, and a `-` after the code marks a continuation. A leading space continues the previous code.
- Config sets `timeformat protocol` and `timeformat base` printing the offset (`%Y-%m-%d %H:%M:%S%z`) and `timeformat route iso long`, so the times the core reads name an instant whatever zone either process started in.
- **Parsers are pinned to the BIRD version.** Each supported version has golden fixtures in the test suite. A missing or unparsable field reports `unknown`, never 0. Field labels in this file were read from the v3.2.4 source and are checked against 3.4.0 by the fixtures, which the first lab round takes from the built binary (A-623).
- Polling: 5 s for session state (design), on demand for route inspection.
- Generated config is checked with `bird -p` on the rendered file, which works with BIRD stopped (A-622), before `configure`. Filter-only changes use `configure soft` followed by `reload filters`, which does not restart the session. Other protocol option changes make BIRD restart the protocol when it cannot reconfigure it, so they are marked `flap`. Which individual options reconfigure without a restart was not enumerated (unverified), so `flap` is the conservative value.

### The failsafe state

When the core is in its failsafe state (a revert that failed, or a boot whose restore failed), its firewall forwards nothing. BIRD is stopped as the failsafe loads, for as long as the `failsafe` alarm stands: every session closes with a notification, so peers withdraw the box's routes at once rather than send it traffic it drops, and BIRD's routes leave the kernel. The stop is a deliberate one (BIRD's `stopped` mark), so nothing restarts it with graceful restart; the next apply that runs, the operator's commit that leaves the state or a boot's restore, starts it again from the applied config. OSPF adjacencies would fall anyway, as the failsafe takes in no hello; a BGP session the box opened would not (A-3948, A-4061).

**Version note:** Alpine v3.24 also ships `bird2` 2.19.3, and edge ships `bird` 3.4.0. An upstream announcement gives 3.2.x support until the end of November 2026, which is one more reason for 3.4 (D-78). 3.4.0 itself lacks fixes that a BGP peer can reach, [listed here](../../../test/spikes/memory/README.md#birds-repository-on-2026-11-05), so M11 takes a patch release, or those commits. It also carries [our patches](../../../image/patches/README.md) for bugs that upstream hasn't fixed, including a use after free on a commit that removes a BGP peer (D-80). Each move to a later 3.x needs its own parser fixtures. Migration from BIRD 2 is not relevant here, but three v3 facts matter: the `scope` route attribute is gone, `case` labels with several statements need braces in filters, and `reload filters` replaces plain `reload`.

---

## IP and IPv6

IPv4 and IPv6 each have their own tables: `/ip/address`, `/ip/neighbor`, `/ip/settings` and `/ip/settings/interface` for IPv4, and `/ipv6/address`, `/ipv6/neighbor`, `/ipv6/settings` and `/ipv6/settings/interface` for IPv6 (A-5211 to A-5229, D-04). A table takes only its own family's values, so a setting that means nothing to a family is not in that family's table. The few socket and TCP knobs the kernel keeps under `net.ipv4` but applies to both families stay in `/ip/settings`, and each one says so.

A box upgraded from a config with one table for both families has each row moved to its family's table with its id, so references, the managed records and the users' path rules follow it. A field that was in the wrong family's half (a `broadcast` on an IPv6 address, a `router` on an IPv4 neighbour) never took effect, and is taken off; the row's comment then starts with `Changed on upgrade:` and says what was taken, which **N-IP-1** shows until the comment changes. A per-interface row is split in two, each half keeping the fields of its family, and both halves keep the `return-path`, `routed-prefix` and `domain` the one row had.

---

## /ip/address

IPv4 addresses. A static row is applied to the named interface and a dynamic row is reported from the kernel.

**Backend:** netlink `RTM_NEWADDR`, `RTM_DELADDR`, `RTM_GETADDR`.

### Behaviour
- **Same address on several interfaces** is allowed: uniqueness is on `(address, interface)`, as the kernel keeps addresses per device. The `local` table holds one route per local address, so reconcile verifies that route after removing one of the copies (unverified that the kernel always restores it).
- **Point-to-point form** reaches a host with no shared subnet, typically a public /32 over a VLAN: `address=192.0.2.10/32 network=198.51.100.1` sends `IFA_LOCAL=192.0.2.10`, `IFA_ADDRESS=198.51.100.1`, the same as `ip address add 192.0.2.10 peer 198.51.100.1/32 dev vlan100`. The kernel adds a link-scope route to the peer unless `noprefixroute` is set. The gateway of a default route can then simply be `198.51.100.1`.
- **Status comes from the kernel.** Every configured row is compared with `RTM_GETADDR`. A configured address not on its interface shows `present=no` and a `missing-reason`. An address in the kernel but not in config appears as a dynamic row with `owner=external`.
- **Dynamic rows** have an owner and cannot be edited, only viewed. Owners write through the same API, tagged with their owner.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| address | IPv4 prefix, or bare address meaning /32 | required | address | `IFA_LOCAL`, `ifa_prefixlen` | MVP | flap | Editing removes and re-adds, which drops prefix routes and may close sockets |
| interface | interface name | required | interface | `ifa_index` | MVP | flap | May not exist yet. Applied when it appears |
| network | IPv4 address, optional | derived from address | network | `IFA_ADDRESS` (peer form) | MVP | flap | Set means point-to-point form. Linux calls this the peer. Usually unset: the network an address covers is status `effective-network`, which the web list shows in its place by default (A-4503) |
| peer-prefix | int, 0-32 | unset, a single host | - | `IFA_ADDRESS` with `ifa_prefixlen` | MVP | flap | Peer with a prefix, `peer 198.51.100.0/30` |
| broadcast | IPv4 address, or `auto` | `auto` (none on /31, /32 and peer form) | broadcast | `IFA_BROADCAST` | MVP | flap | `auto` is `ip` `broadcast +` |
| label | string, up to 15 chars | unset | - | `IFA_LABEL` | MVP | flap | Starts with the interface's name |
| scope | global, site, link, host, or 0-255 | global; host for 127.0.0.0/8 | - | `ifa_scope` | MVP | flap | Default matches `default_scope()` in iproute2. IPv6 works scope out from the address, so its table has none |
| preferred-lifetime | seconds, or `unlimited` | unlimited | preferred | `IFA_CACHEINFO.ifa_prefered` | MVP | yes | Expiry stops use for new outgoing connections. Applied with `ip address change` semantics |
| valid-lifetime | seconds, or `unlimited` | unlimited | valid | `IFA_CACHEINFO.ifa_valid` | MVP | yes | Kernel removes the address on expiry. Must not be shorter than preferred |
| noprefixroute | yes, no | no | - | `IFA_F_NOPREFIXROUTE` | MVP | flap | Stops the automatic prefix route. Use with explicit routes in a chosen table |
| route-metric | int, 0-4294967295 | unset | - | `IFA_RT_PRIORITY` | MVP | flap | Metric of the prefix route. Usually left alone; see the distance model |
| autojoin | yes, no | no | - | `IFA_F_MCAUTOJOIN` | MVP | flap | Multicast address joins at the link layer |
| proto | int, 0-255 | unset | - | `IFA_PROTO` | MVP | flap | Origin stamp. Unset leaves it 0, as addresses had before, so nothing changes on upgrade, and `owner` is authoritative without it |
| comment | string | unset | comment | Flintwall store | MVP | yes | |
| disabled | yes, no | no | disabled | removes the address | MVP | flap | Row stays in config |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| present | `RTM_GETADDR` compared with config | - | MVP | `no` means configured but not on the interface |
| missing-reason | reconciler | - | MVP | `disabled`, `interface-missing`, `expired`, `apply-error: <errno>`, `removed-externally` |
| dynamic | owner is not `static`, or the core knows a subsystem or addon published the row (A-5261) | dynamic | MVP | |
| owner | Flintwall store, otherwise inferred from `ifa_flags`; for a published row, the name of what published it | - | MVP | `static`, `dhcp`, `ppp`, `addon:<name>`, `kernel`, `external`, or a publisher's own name such as `/ip/dhcp-client eth1` |
| family | the table | - | MVP | ipv4 |
| effective-network | `IFA_ADDRESS` | network | MVP | Peer or derived network |
| actual-interface | `ifa_index`, with master from `IFLA_MASTER` | actual-interface | MVP | The device carrying the address |
| vrf | `IFLA_MASTER` of the interface | vrf | MVP | `main` when none |
| secondary | `IFA_F_SECONDARY` | - | MVP | Removing the primary flushes secondaries unless `promote-secondaries=yes` |
| deprecated | `IFA_F_DEPRECATED` | deprecated | MVP | |
| permanent | `IFA_F_PERMANENT` | - | MVP | |
| valid-remaining | `IFA_CACHEINFO` | valid | MVP | `forever` or seconds |
| preferred-remaining | `IFA_CACHEINFO` | preferred | MVP | |
| prefix-route-present | `RTM_GETROUTE` | - | Later | Warns if a prefix route has gone |

### Actions
| Action | What it does | Tier |
|---|---|---|
| reapply | Reinstalls this row from config and reports the kernel's answer | MVP |
| flush-dynamic | Removes `external` addresses from one interface | Later |

### Validation
- Error: `peer-prefix` with no `network` (E-ADDR-PEER).
- Error: duplicate `(address, interface)`.
- Error: edit or delete of a dynamic row.
- Error: a `label` that doesn't start with the interface's name.
- Error: `preferred-lifetime` above `valid-lifetime`.
- Error: a finite `preferred-lifetime` with `valid-lifetime=unlimited`. The kernel treats the address as permanent, and drops the preferred lifetime without saying so. Found by test.
- Warning: the same address on several interfaces, with a note on source selection and ARP. Allowed by design.
- Warning: `network` set together with a prefix shorter than the address width.
- Warning: `noprefixroute` with no route covering the prefix.
- Warning: the address is `pref-src` of a route and this edit removes it. Those routes will go inactive.
- Warning: `interface` names something not yet known. Saved, shows `interface-missing`.
- **N-IP-1:** the row was changed on upgrade, and its comment says how.
- A value of the other family is refused by the field's type. (E-ADDR-FAMILY, E-ADDR-V4, E-ADDR-V6 and E-ADDR-V6-SCOPE are retired, and not shown: with a table per family, an address, a network or a field of the other family can't be written.)

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| auto-link-local override | IPv6 address menus | Set a static link-local row and `addr-gen-mode=none` instead; two ways to do one thing |
| slave flag | Address flags | Membership is shown by `actual-interface` and `vrf` |
| invalid flag | Address flags | Replaced by `present` and `missing-reason`, which say why |
| anycast | `IFA_ANYCAST`, `ip address add ... anycast` | Measured on 6.18.60: the kernel takes the attribute on both families and keeps nothing of it, as no address reports one. An IPv6 anycast address is joined by a socket option, not by netlink (A-195) |
| advertise, eui-64, from-pool, subnet-id, no-dad, optimistic, home, mngtmpaddr | IPv6 address flags | IPv6 only: on `/ipv6/address` |

---

## /ipv6/address

IPv6 addresses. A static row is applied to the named interface and a dynamic row, such as one SLAAC made, is reported from the kernel.

**Backend:** netlink `RTM_NEWADDR`, `RTM_DELADDR`, `RTM_GETADDR`; the `advertise` flag feeds radvd.

### Behaviour

As `/ip/address`: uniqueness is on `(address, interface)`, status comes from the kernel, and dynamic rows have an owner and cannot be edited.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| address | IPv6 prefix, or bare address meaning /128 | required | address | `IFA_LOCAL`, `ifa_prefixlen` | MVP | flap | Editing removes and re-adds, which drops prefix routes and may close sockets |
| interface | interface name | required | interface | `ifa_index` | MVP | flap | May not exist yet. Applied when it appears |
| network | IPv6 address, optional | derived from address | network | `IFA_ADDRESS` (peer form) | MVP | flap | Set means point-to-point form. Usually unset: the network an address covers is status `effective-network` |
| peer-prefix | int, 0-128 | unset, a single host | - | `IFA_ADDRESS` with `ifa_prefixlen` | MVP | flap | Peer with a prefix, `peer 2001:db8:ff::/64` |
| preferred-lifetime | seconds, or `unlimited` | unlimited | preferred | `IFA_CACHEINFO.ifa_prefered` | MVP | yes | Expiry stops use for new outgoing connections. Applied with `ip address change` semantics |
| valid-lifetime | seconds, or `unlimited` | unlimited | valid | `IFA_CACHEINFO.ifa_valid` | MVP | yes | Kernel removes the address on expiry. Must not be shorter than preferred |
| noprefixroute | yes, no | no | - | `IFA_F_NOPREFIXROUTE` | MVP | flap | Stops the automatic prefix route. Use with explicit routes in a chosen table |
| route-metric | int, 0-4294967295 | unset | - | `IFA_RT_PRIORITY` | MVP | flap | Metric of the prefix route. Usually left alone; see the distance model |
| advertise | yes, no, auto | auto: yes for IPv6 /64, otherwise no | advertise | radvd `prefix` block | MVP | yes | Only takes effect if `/ipv6/nd` is on for the interface, see [services.md](services.md) |
| eui-64 | yes, no | no | eui-64 | computed before `IFA_LOCAL` | MVP | flap | Needs a MAC; the host part is built from it |
| from-pool | `/ipv6/pool` name | unset | from-pool | computed before `IFA_LOCAL` | MVP | flap | Prefix from the pool, cut at its `prefix-length` and picked by `subnet-id`, and the host part from `address`, written as `::1/64`. It follows the pool with no commit, and waits with `waiting-for-pool` while the pool has no prefix or the `subnet-id` doesn't fit in it. What it does when the pool changes is A-105's: it keeps its `subnet-id` |
| subnet-id | hex, within the pool, or `auto` | auto | - | Flintwall pool allocator | MVP | flap | With `from-pool`. Which /64 of the pool, so `10` on a /48 gives `<prefix>:10::/64`. `auto` picks one once, from the identity store, and keeps it across prefix changes, reboots and updates, so a new prefix moves each network to the same place in it (A-105) |
| no-dad | yes, no | no | no-dad | `IFA_F_NODAD` | MVP | flap | Useful on tunnels that have no duplicates |
| optimistic | yes, no | no | - | `IFA_F_OPTIMISTIC` | MVP | flap | RFC 4429. Needs `optimistic-dad` on the interface's `/ipv6/settings/interface` row, as the kernel drops the flag without it (A-195). T-SET-1 reads it while detection runs |
| home | yes, no | no | - | `IFA_F_HOMEADDRESS` | MVP | flap | RFC 6275 |
| mngtmpaddr | yes, no | no | - | `IFA_F_MANAGETEMPADDR` | MVP | flap | Needs `use-tempaddr` above 0 and a /64 |
| autojoin | yes, no | no | - | `IFA_F_MCAUTOJOIN` | MVP | flap | Multicast address joins at the link layer |
| proto | int, 0-255 | unset | - | `IFA_PROTO` | MVP | flap | Origin stamp. Unset leaves it 0, as addresses had before, so nothing changes on upgrade, and `owner` is authoritative without it |
| comment | string | unset | comment | Flintwall store | MVP | yes | |
| disabled | yes, no | no | disabled | removes the address | MVP | flap | Row stays in config |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| present | `RTM_GETADDR` compared with config | - | MVP | `no` means configured but not on the interface |
| missing-reason | reconciler | - | MVP | `disabled`, `interface-missing`, `waiting-for-pool`, `mtu-below-1280`, `dad-failed`, `expired`, `apply-error: <errno>`, `removed-externally` |
| dynamic | owner is not `static`, or the core knows a subsystem or addon published the row (A-5261) | dynamic | MVP | |
| owner | Flintwall store, otherwise inferred from `ifa_flags`; for a published row, the name of what published it | - | MVP | `static`, `dhcpv6`, `slaac`, `ppp`, `addon:<name>`, `kernel`, `external`, or a publisher's own name such as `/ipv6/dhcp-client eth1` |
| family | the table | - | MVP | ipv6 |
| effective-network | `IFA_ADDRESS` | network | MVP | Peer or derived network |
| actual-interface | `ifa_index`, with master from `IFLA_MASTER` | actual-interface | MVP | The device carrying the address |
| vrf | `IFLA_MASTER` of the interface | vrf | MVP | `main` when none |
| tentative | `IFA_F_TENTATIVE` | - | MVP | DAD in progress |
| dad-failed | `IFA_F_DADFAILED` | invalid | MVP | |
| deprecated | `IFA_F_DEPRECATED` | deprecated | MVP | |
| temporary | `IFA_F_TEMPORARY` | - | MVP | |
| permanent | `IFA_F_PERMANENT` | - | MVP | |
| stable-privacy | `IFA_F_STABLE_PRIVACY` | - | Later | |
| global | `IFA_F_GLOBAL` | global | MVP | Global scope |
| link-local | scope and value | link-local | MVP | |
| valid-remaining | `IFA_CACHEINFO` | valid | MVP | `forever` or seconds |
| preferred-remaining | `IFA_CACHEINFO` | preferred | MVP | |
| prefix-route-present | `RTM_GETROUTE` | - | Later | Warns if a prefix route has gone |

### Actions
| Action | What it does | Tier |
|---|---|---|
| reapply | Reinstalls this row from config and reports the kernel's answer | MVP |
| flush-dynamic | Removes `external` addresses from one interface | Later |

### Validation
- Error: `eui-64` on anything but a /64 with no host part, or `mngtmpaddr` on anything but a /64 (E-ADDR-EUI).
- Error: `optimistic` on an interface whose `/ipv6/settings/interface` row has no `optimistic-dad=yes` (E-ADDR-OPTIMISTIC). The kernel would drop it without saying so.
- Error: `peer-prefix` with no `network` (E-ADDR-PEER).
- Error: a multicast address with `autojoin` off (E-ADDR-MCAST). The kernel refuses it, and the commit would revert with no reason given.
- Error: duplicate `(address, interface)`.
- Error: edit or delete of a dynamic row.
- Error: `preferred-lifetime` above `valid-lifetime`.
- Error: `from-pool` naming a pool that does not exist, an address from a pool whose length isn't the pool's `prefix-length`, or a `subnet-id` with no `from-pool` (E-ADDR-POOL).
- Error: two addresses with one `subnet-id` in one pool, or a `subnet-id` outside a static pool (E-POOL-3, on `/ipv6/pool`). A delegated pool's size is only known at runtime, so there it's `waiting-for-pool`.
- Warning: the same address on several interfaces. Allowed by design.
- Warning: `noprefixroute` with no route covering the prefix.
- Warning: the address is `pref-src` of a route and this edit removes it.
- Warning: `interface` names something not yet known. Saved, shows `interface-missing`.
- Warning: an interface in a VRF with `keep-addr-on-down=no`, since VRF membership changes then drop IPv6 addresses.
- **N-IP-1:** the row was changed on upgrade, and its comment says how.
- A value of the other family is refused by the field's type.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| auto-link-local override | IPv6 address menus | Set a static link-local row and `addr-gen-mode=none` instead; two ways to do one thing |
| slave flag | Address flags | Membership is shown by `actual-interface` and `vrf` |
| invalid flag | Address flags | Replaced by `present` and `missing-reason`, which say why |
| anycast | `IFA_ANYCAST`, `ip address add ... anycast` | Measured on 6.18.60: the kernel takes the attribute on both families and keeps nothing of it, as no address reports one. An IPv6 anycast address is joined by a socket option, not by netlink (A-195) |
| broadcast, label | IPv4 address attributes | IPv4 only: on `/ip/address` |
| scope | `ifa_scope` | IPv6 works it out from the address, and setting it did nothing when tested |

---

## /ip/neighbor

The ARP table, with optional static entries.

**Backend:** netlink `RTM_NEWNEIGH`, `RTM_DELNEIGH`, `RTM_GETNEIGH`, family `AF_INET`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| address | IPv4 address | required | address | `NDA_DST` | MVP | yes | |
| interface | interface name | required | interface | `ndm_ifindex` | MVP | yes | Reinstalled when it returns |
| mac-address | MAC, or `none` on a NOARP device | required unless `published` | mac-address | `NDA_LLADDR` | MVP | yes | |
| state | permanent, noarp, reachable, stale | permanent | - | `ndm_state` | MVP | yes | `noarp` valid without validation, may expire. `reachable` and `stale` follow normal NUD ageing |
| published | yes, no | no | published | `NTF_PROXY` | MVP | yes | Proxy entry: answers for `address` on this interface. Linux takes no MAC in this form |
| managed | yes, no | no | - | `NTF_MANAGED` | MVP | yes | The kernel keeps the entry resolved. Useful on a gateway that must stay fresh |
| extern-learn | yes, no | no | - | `NTF_EXT_LEARNED` | MVP | yes | Not garbage collected. Intended for addons |
| comment | string | unset | comment | Flintwall store | MVP | yes | |
| disabled | yes, no | no | disabled | removes the entry | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | `ndm_state` | status | MVP | reachable, stale, delay, probe, failed, incomplete, noarp, permanent, none |
| dynamic | no matching config row | dynamic | MVP | |
| owner | Flintwall store | dhcp | MVP | `static`, `kernel`, `dhcp`, `addon:<name>` |
| family | the table | - | MVP | ipv4 |
| used-seconds | `NDA_CACHEINFO.ndm_used` | - | MVP | |
| confirmed-seconds | `NDA_CACHEINFO.ndm_confirmed` | - | MVP | |
| updated-seconds | `NDA_CACHEINFO.ndm_updated` | - | MVP | |
| probes | `NDA_PROBES` | - | Later | |
| vrf | `IFLA_MASTER` of the interface | vrf | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| flush | Deletes this family's dynamic entries, filtered by interface | MVP |
| remove-dynamic | Deletes one dynamic entry | MVP |
| probe | Requests resolution with `NTF_USE`, reporting the resulting state | Later |

### Validation
- Error: `mac-address` missing when `published=no` and `managed=no`, unless the device is NOARP.
- Error: `managed` with a `mac-address` or with `published`, as the kernel resolves a managed entry itself (E-NEIGH-MANAGED). (E-NEIGH-ROUTER is retired, and not shown: `router` is only on `/ipv6/neighbor`.)
- Error: duplicate `(address, interface)`.
- Warning: `published=yes` while `proxy-arp` is off for the interface (unverified that the kernel needs it).
- Warning: a static entry for an address that is also local on the same interface.
- **N-IP-1:** the row was changed on upgrade, and its comment says how.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Discovered-device table (identity, platform, version, capabilities) | Device discovery menus | A different feature, covered by `/system/lldp`. This path is the ARP and NDP table, as agreed in the README |
| Vendor discovery protocols | Device discovery menus | Proprietary. LLDP covers the need |
| extern_valid | ip-neighbour(8) | Controller-driven fabric feature, no use case on this appliance |
| none, incomplete, delay, probe, failed as configured states | ip-neighbour(8) | Transient kernel states. Reported, not configurable |
| router | `NTF_ROUTER` | A neighbour discovery flag: on `/ipv6/neighbor` |

---

## /ipv6/neighbor

The neighbour discovery table, with optional static entries.

**Backend:** netlink `RTM_NEWNEIGH`, `RTM_DELNEIGH`, `RTM_GETNEIGH`, family `AF_INET6`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| address | IPv6 address | required | address | `NDA_DST` | MVP | yes | |
| interface | interface name | required | interface | `ndm_ifindex` | MVP | yes | Reinstalled when it returns |
| mac-address | MAC, or `none` on a NOARP device | required unless `published` | mac-address | `NDA_LLADDR` | MVP | yes | |
| state | permanent, noarp, reachable, stale | permanent | - | `ndm_state` | MVP | yes | `noarp` valid without validation, may expire. `reachable` and `stale` follow normal NUD ageing |
| published | yes, no | no | published | `NTF_PROXY` | MVP | yes | Proxy entry: answers for `address` on this interface. Linux takes no MAC in this form |
| router | yes, no | no | - | `NTF_ROUTER` | MVP | yes | |
| managed | yes, no | no | - | `NTF_MANAGED` | MVP | yes | The kernel keeps the entry resolved. Useful on a gateway that must stay fresh |
| extern-learn | yes, no | no | - | `NTF_EXT_LEARNED` | MVP | yes | Not garbage collected. Intended for addons |
| comment | string | unset | comment | Flintwall store | MVP | yes | |
| disabled | yes, no | no | disabled | removes the entry | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | `ndm_state` | status | MVP | reachable, stale, delay, probe, failed, incomplete, noarp, permanent, none |
| dynamic | no matching config row | dynamic | MVP | |
| owner | Flintwall store | dhcp | MVP | `static`, `kernel`, `dhcp`, `addon:<name>` |
| family | the table | - | MVP | ipv6 |
| is-router | `NTF_ROUTER` | - | MVP | From NDP |
| used-seconds | `NDA_CACHEINFO.ndm_used` | - | MVP | |
| confirmed-seconds | `NDA_CACHEINFO.ndm_confirmed` | - | MVP | |
| updated-seconds | `NDA_CACHEINFO.ndm_updated` | - | MVP | |
| probes | `NDA_PROBES` | - | Later | |
| vrf | `IFLA_MASTER` of the interface | vrf | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| flush | Deletes this family's dynamic entries, filtered by interface | MVP |
| remove-dynamic | Deletes one dynamic entry | MVP |
| probe | Requests resolution with `NTF_USE`, reporting the resulting state | Later |

### Validation
- Error: `mac-address` missing when `published=no` and `managed=no`, unless the device is NOARP.
- Error: `managed` with a `mac-address` or with `published` (E-NEIGH-MANAGED).
- Error: duplicate `(address, interface)`.
- Warning: `published=yes` while `proxy-ndp` is off for the interface in `/ipv6/settings/interface`, as ip-sysctl says a proxy entry needs it.
- Warning: a static entry for an address that is also local on the same interface.
- **N-IP-1:** the row was changed on upgrade, and its comment says how.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Discovered-device table (identity, platform, version, capabilities) | Device discovery menus | A different feature, covered by `/system/lldp`. This path is the ARP and NDP table, as agreed in the README |
| Vendor discovery protocols | Device discovery menus | Proprietary. LLDP covers the need |
| extern_valid | ip-neighbour(8) | Controller-driven fabric feature, no use case on this appliance |
| none, incomplete, delay, probe, failed as configured states | ip-neighbour(8) | Transient kernel states. Reported, not configurable |

---

## /ip/settings

IPv4's sysctl-backed settings, one global row here and one row per interface in `/ip/settings/interface`. IPv6's are on `/ipv6/settings` and `/ipv6/settings/interface`.

**Backend:** writes to `/proc/sys/net/{ipv4,core}/...`; neighbour table thresholds through the matching sysctl.

### Behaviour

Linux combines `conf/all` and `conf/<interface>` differently per setting, per ip-sysctl:

| Combination | Settings |
|---|---|
| Max of both | `rp_filter`, `arp_ignore`, `arp_announce` |
| Enabled if either is on | `arp_filter`, `proxy_arp`, `shared_media`, `secure_redirects`, `send_redirects`, `log_martians` |
| Both on, if forwarding is enabled; either, if not | `accept_redirects` |
| `conf/all` must also be on | `accept_source_route`, `mc_forwarding` |

A per-interface value can silently do nothing because of this. So Flintwall writes the neutral value to `conf/all` (0 for max and either-on settings; for `accept_redirects` 1 while `forward` is on and 0 when it is off, as the table says; for `accept_source_route` the global `accept-source-route`, so `no` there refuses, and `yes` lets each interface decide), the configured global value to `conf/default`, and the effective value to every interface. A per-interface row always means what it says (A-1211). One case stays out of reach: an interface whose own `forwarding` is `no` on a box that forwards combines `accept_redirects` as either-on, so with `conf/all` on it accepts redirects whatever its row says. IPv6 `accept_redirects` is read from the interface alone, so `conf/all` is not written for it (from the kernel source, (unverified) on the 6.18 image). `effective-*` status reads back what the kernel will use.

New interfaces start from `conf/default`, so a PPP interface comes up safe. Its per-interface row, if any, is applied on `RTM_NEWLINK`, first in reconcile order, every reconnect.

A setting whose file this kernel does not have (a module not loaded, a different kernel) is not written, since the writer cannot tell that from an interface that just went. It is said: an alarm `sysctl-missing` names the keys while it stays true, and Verify reports each as "not in this kernel" (A-1212).

**Forwarding resets sysctls.** Per ip-sysctl, a change to `ip_forward` resets all configuration parameters to their default state for hosts or routers. Flintwall writes it only when it differs, and always re-applies the whole of `/ip/settings` and `/ipv6/settings` afterwards.

### Settings (global)
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| forward | yes, no | yes | ip-forward | `net.ipv4.ip_forward` | MVP | yes | Change triggers a full re-apply. Base firewall loads first at boot |
| rp-filter | no, strict, loose | loose | rp-filter | `conf/default/rp_filter` and each interface, `conf/all`=0 | MVP | yes | Design: the kernel recommends strict, but loose for asymmetric or complicated routing, which is what BGP and policy tables are. Set strict per interface on LANs |
| accept-redirects | yes, no | no | accept-redirects | `net.ipv4.conf.*.accept_redirects` | MVP | yes | |
| send-redirects | yes, no | no | send-redirects | `net.ipv4.conf.*.send_redirects` | MVP | yes | Design: a firewall should not teach hosts to bypass it. Enable per interface if wanted |
| secure-redirects | yes, no | no | secure-redirects | `net.ipv4.conf.*.secure_redirects` | MVP | yes | No effect while `accept-redirects=no` |
| accept-source-route | yes, no | no | accept-source-route | `net.ipv4.conf.*.accept_source_route` | MVP | yes | `yes` writes `conf/all` 1 so interfaces that inherit accept it |
| log-martians | yes, no | no | - | `net.ipv4.conf.*.log_martians` | MVP | yes | Design: off to avoid log floods; turn on per interface while debugging |
| tcp-syncookies | no, yes, force | yes | tcp-syncookies | `net.ipv4.tcp_syncookies` | MVP | yes | 0, 1, 2. Kernel default 1 Applies to IPv4 and IPv6, as the kernel keeps it under `net.ipv4`. |
| tcp-timestamps | no, random-offset, yes | random-offset | tcp-timestamps | `net.ipv4.tcp_timestamps` | MVP | yes | 0, 1, 2 in kernel order: 0 off, 1 random offset, 2 no offset Applies to IPv4 and IPv6, as the kernel keeps it under `net.ipv4`. |
| tcp-mtu-probing | no, on-black-hole, always | no | - | `net.ipv4.tcp_mtu_probing` | MVP | yes | 0, 1, 2. Local sockets only Applies to IPv4 and IPv6, as the kernel keeps it under `net.ipv4`. |
| tcp-l3mdev-accept | yes, no | no | - | `net.ipv4.tcp_l3mdev_accept` | MVP | yes | Lets a default-VRF listener serve other VRFs. Off keeps VRFs separate. Kernel warns about it with MD5 keys Applies to IPv4 and IPv6, as the kernel keeps it under `net.ipv4`. |
| udp-l3mdev-accept | yes, no | no | - | `net.ipv4.udp_l3mdev_accept` | MVP | yes | Applies to IPv4 and IPv6, as the kernel keeps it under `net.ipv4`. |
| raw-l3mdev-accept | yes, no | yes | - | `net.ipv4.raw_l3mdev_accept` | MVP | yes | Kernel default on, for compatibility Applies to IPv4 and IPv6, as the kernel keeps it under `net.ipv4`. |
| multipath-hash-policy | l3, l4, l3-inner, custom | l3 | multipath-hash-policy | `net.ipv4.fib_multipath_hash_policy` | MVP | yes | 0, 1, 2, 3 |
| multipath-hash-fields | int, 0-4294967295, a bitmask | 7 | - | `net.ipv4.fib_multipath_hash_fields` | MVP | yes | Used only by policy 3 |
| multipath-use-neighbor | yes, no | yes | - | `net.ipv4.fib_multipath_use_neigh` | MVP | yes | Design: avoids next hops whose neighbour entry has failed. Kernel default 0 |
| local-port-range | two ints, 1-65535 | 32768 60999 | - | `net.ipv4.ip_local_port_range` | MVP | yes | Same on IPv6 Applies to IPv4 and IPv6, as the kernel keeps it under `net.ipv4`. |
| local-reserved-ports | list of ports and ranges | empty | - | `net.ipv4.ip_local_reserved_ports` | MVP | yes | The box's own services' and enabled tunnels' listen ports inside the client range are added to what the kernel holds (A-2946) Applies to IPv4 and IPv6, as the kernel keeps it under `net.ipv4`. |
| unprivileged-port-start | int, 0-65535 | 1024 | - | `net.ipv4.ip_unprivileged_port_start` | MVP | yes | Applies to IPv4 and IPv6, as the kernel keeps it under `net.ipv4`. |
| ip-nonlocal-bind | yes, no | no | - | `net.ipv4.ip_nonlocal_bind` | MVP | yes | Needed by services that bind before a PPP address exists. BGP has its own `free-bind` |
| ip-dynaddr | no, yes, verbose | no | - | `net.ipv4.ip_dynaddr` | MVP | yes | Rewrites local sockets when a dial-up address changes |
| no-pmtu-disc | no, mode-1, mode-2, mode-3 | no | - | `net.ipv4.ip_no_pmtu_disc` | MVP | yes | 0-3. Kernel warns not to enable mode 3 globally |
| min-pmtu | int, bytes | 552 | - | `net.ipv4.route.min_pmtu` | MVP | yes | |
| forward-use-pmtu | yes, no | no | - | `net.ipv4.ip_forward_use_pmtu` | MVP | yes | Kernel default off, to avoid PMTU spoofing against forwarders |
| default-ttl | int, 1-255 | 64 | - | `net.ipv4.ip_default_ttl` | MVP | yes | |
| fwmark-reflect | yes, no | no | - | `net.ipv4.fwmark_reflect` | MVP | yes | Kernel-generated replies inherit the mark. Needed so policy routing applies to them |
| tcp-fwmark-accept | yes, no | no | - | `net.ipv4.tcp_fwmark_accept` | MVP | yes | Applies to IPv4 and IPv6, as the kernel keeps it under `net.ipv4`. |
| icmp-rate-limit | int, ms | 1000 | icmp-rate-limit | `net.ipv4.icmp_ratelimit` | MVP | yes | 0 disables |
| icmp-rate-mask | int, 0-2147483647, a bitmask | 6168 | icmp-rate-mask | `net.ipv4.icmp_ratemask` | MVP | yes | |
| icmp-errors-use-inbound-address | yes, no | no | icmp-errors-use-inbound-interface-address | `net.ipv4.icmp_errors_use_inbound_ifaddr` | MVP | yes | Traceroute through a VPN shows the inbound address |
| icmp-echo-ignore-broadcasts | yes, no | yes | - | `net.ipv4.icmp_echo_ignore_broadcasts` | MVP | yes | |
| icmp-echo-ignore-all | yes, no | no | - | `net.ipv4.icmp_echo_ignore_all` | MVP | yes | Normally a firewall rule instead |
| icmp-ignore-bogus-errors | yes, no | yes | - | `net.ipv4.icmp_ignore_bogus_error_responses` | MVP | yes | |
| frag-high-thresh | int, bytes | kernel default | ipv4-high-fragment-thresh | `net.ipv4.ipfrag_high_thresh` | MVP | yes | |
| frag-time | int, seconds | kernel default | ipv4-fragment-time | `net.ipv4.ipfrag_time` | MVP | yes | |
| neighbor-gc-thresh1 | int | 1024 | - | `net.ipv4.neigh.default.gc_thresh1` | MVP | yes | Design, kernel default 128. Below this, no collection. The kernel keeps these six global, so the files exist only in the root namespace |
| neighbor-gc-thresh2 | int | 2048 | - | `net.ipv4.neigh.default.gc_thresh2` | MVP | yes | Design, kernel default 512. Soft limit |
| neighbor-gc-thresh3 | int | 4096 | max-neighbor-entries | `net.ipv4.neigh.default.gc_thresh3` | MVP | yes | Design, kernel default 1024. Hard limit |
| neighbor-gc-stale-time | int, seconds | kernel default | - | `net.ipv4.neigh.default.gc_stale_time` | MVP | yes | Only the root namespace has the default table's file, as for the gc thresholds. Unset writes the kernel's 60 |

### Management port

`management-from` says who keeps the management port's static address and default routes (A-5131 to A-5135, A-121).

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| management-from | boot, config | boot | - | the boot's record, `/config/bootstrap/net.conf`; `/ip/address` and `/ip/route` or `/ipv6/route` rows | MVP | yes | Per node in a cluster. A change needs a confirm (E-CONFIRM-1). See below |

- **boot.** The boot sets the port's static address and its default routes from the installer's record, on every boot, as before. The core keeps them in the kernel as the boot set them: it puts one back if it goes, never changes one, and never fails a commit over one. The defaults have protocol 243 and show as origin `boot`; the address shows as an address the config didn't make. A default of the config's own out of the same gateway installs beside the boot's and shows `inactive-reason=boot-route`, as the boot's metric is lower. So with `boot` the management port can't be one WAN of several.
- **config.** The port's address and defaults are ordinary `/ip/address` and `/ip/route` or `/ipv6/route` rows, with a distance and checks like any other. The core takes away the boot's defaults (protocol 243) and the record's address when no row wants them, after the config's own default is in. The boot still sets the record first on every boot, so a box whose core won't start is still reached; the core's first apply then takes the record away again if the rows say something else.
- **A new box** from the installer has `config`, with the rows made from the record and the comment `management port, from the installer's record`, when either family is a static address. A family from DHCP or SLAAC stays the boot's.
- **A box updated from a release before this** keeps `boot`: nothing is moved for it. To adopt, add the rows (the address is already shown, and the boot's defaults are shown as origin `boot`), set `management-from=config` and commit with a confirm. A rollback to before that gives the boot's defaults back.
- **Not yet:** the record isn't rewritten from the rows, so after a change of the port's address in the config the boot still sets the old one first, and the core then takes it away (MGMT-1, open questions).

### Validation
- **E-SET-GC:** `neighbor-gc-thresh1`, `2` and `3` have to ascend.
- **E-SET-PORTS:** `local-port-range` lists the lowest port first.
- **E-SET-FRAG:** `frag-high-thresh` below 3145728 bytes (3 MiB, the kernel's low threshold) is an error, because the kernel refuses it and the commit would fail at apply (the kernel check is from its sysctl handler, (unverified) on the 6.18 image).
- **E-SET-ROUTED:** a `routed-prefix` of `/0` (all traffic would leave by that interface), or one that overlaps another enabled interface's `routed-prefix` of its family, is an error: a source address leaves by one interface only.
- **W-SET-ROUTED:** a `routed-prefix` that covers a network connected on any interface (an enabled address of its family) is a warning, as that network's traffic would be sent out of the routed interface, against "local networks stay local".

### Settings (per interface), on `/ip/settings/interface`
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| interface | interface name | required | interface | selects `conf/<name>` | MVP | yes | Survives a missing interface and is re-applied on return |
| rp-filter | inherit, no, strict, loose | inherit | rp-filter | `net.ipv4.conf.<i>.rp_filter` | MVP | yes | |
| return-path | auto, same-interface, routes | auto | - | `ct mark`, `meta mark`, a `fwmark` rule and a managed table per family. See [the design](../04-firewall.md#return-traffic-leaves-by-the-wan-it-arrived-on) | MVP | yes | Where replies to connections arriving here go. `same-interface`: back out this interface. `routes`: wherever routes say. `auto`: `same-interface` if this interface has a default route in any table and the box has more than one such interface, otherwise `routes`, and then nothing is compiled. A default counts from a `/ip/route` or `/ipv6/route` row, a PPP client's `add-default-route` or `add-default-route6`, a router advertisement, a DHCP client or BIRD (A-747). A BGP backup's interface (an eBGP session over a second WAN or a tunnel) counts only once BIRD has put a default in the kernel by it, so until it has carried the default a connection arriving on its address is answered by the default the kernel has, which is the primary WAN's. That is intended (owner, 2026-11-08, MW-2, A-752): a backup path answers as ordinary traffic does unless the backup carries preferred routes, so the kernel's routes are the right answer. Changing it applies to new connections Each family has its own, and an upgrade copies the one value into both (A-5216). The two are combined for the connection mark: `same-interface` if either family says so, `routes` only if both do (A-5272). |
| routed-prefix | list of IPv4 prefixes | empty | - | Two generated `/routing/rule` rows per prefix | MVP | yes | Addresses that belong to this interface's provider, such as a routed block. While the return path is in effect here, anything from them leaves here, and local networks stay local (D-75). With nothing in effect, nothing is compiled. A delegated prefix does the same by itself, from M7. While a check has this interface's default of the prefix's family out, the rule is taken out, so the prefix fails over by main to the next WAN and its translation, such as NPTv6, and the flows from it untranslated are ended when the default goes (A-1751). What would leave another WAN with it untranslated, the WAN guard drops and counts |
| src-valid-mark | yes, no | no | - | `net.ipv4.conf.<i>.src_valid_mark` | MVP | yes | Includes the fwmark in the reverse-path lookup. Needed with `rp-filter` where marks steer both directions |
| forwarding | inherit, yes, no | inherit | - | `net.ipv4.conf.<i>.forwarding` | MVP | yes | |
| accept-redirects | inherit, yes, no | inherit | accept-redirects | `net.ipv4.conf.<i>.accept_redirects` | MVP | yes | |
| send-redirects | inherit, yes, no | inherit | send-redirects | `net.ipv4.conf.<i>.send_redirects` | MVP | yes | |
| accept-source-route | inherit, no | inherit | accept-source-route | `net.ipv4.conf.<i>.accept_source_route` | MVP | yes | Only `no` makes sense: an interface can refuse when the global row accepts. It cannot accept when the global row refuses, as `conf/all` must be on too |
| log-martians | inherit, yes, no | inherit | - | `net.ipv4.conf.<i>.log_martians` | MVP | yes | |
| arp-ignore | auto, 0, 1, 2, 3, 8 | auto | - | `net.ipv4.conf.<i>.arp_ignore`, with `conf/all` kept at 0, since the kernel uses the larger of the two | MVP | yes | `auto` is 0 on an interface with no IPv4 address, and 1 on one with an address. So a host on an address-less VLAN gets an ARP reply for the router's address on a loopback, and other interfaces answer only for their own addresses. 2 needs a shared subnet and may break the point-to-point form (unverified). Kernel default 0 |
| arp-announce | 0, 1, 2 | 2 | - | `net.ipv4.conf.<i>.arp_announce` | MVP | yes | Design: 2 uses the best local address for the target. Kernel default 0 |
| arp-filter | yes, no | no | - | `net.ipv4.conf.<i>.arp_filter` | MVP | yes | Answers based on the route back to the sender |
| arp-accept | 0, 1, 2 | 0 | - | `net.ipv4.conf.<i>.arp_accept` | MVP | yes | |
| domain | DNS name | none | - | control plane: what DHCP, router advertisements and the lease names take | MVP | yes | A-535. The network's domain on this interface, set once: DHCPv4's `domain` and `domain-search`, DHCPv6's `domain-search`, `/ipv6/nd` `dnssl` and the DNS lease names take it unless they set their own. A VLAN or bridge has its own row and takes nothing from the interfaces under it, so `dmz.example.net` on a DMZ VLAN and `lan.example.net` on the LAN bridge Each family has its own: DHCPv4 and the IPv4 lease names take this one. |
| arp-notify | yes, no | no | - | `net.ipv4.conf.<i>.arp_notify` | MVP | yes | Gratuitous ARP on device up |
| arp-evict-nocarrier | yes, no | yes | - | `net.ipv4.conf.<i>.arp_evict_nocarrier` | MVP | yes | |
| drop-gratuitous-arp | yes, no | no | - | `net.ipv4.conf.<i>.drop_gratuitous_arp` | MVP | yes | |
| proxy-arp | yes, no | no | - | `net.ipv4.conf.<i>.proxy_arp` | MVP | yes | |
| proxy-arp-pvlan | yes, no | no | - | `net.ipv4.conf.<i>.proxy_arp_pvlan` | MVP | yes | |
| arp-timeout | duration | kernel default | arp-timeout | `net.ipv4.neigh.<i>.base_reachable_time_ms` | MVP | yes | Unset writes the kernel's 30000 ms. IPv6 has `neighbor-timeout` on `/ipv6/settings/interface` |
| promote-secondaries | yes, no | yes | - | `net.ipv4.conf.<i>.promote_secondaries` | MVP | yes | Design: otherwise removing a primary flushes every secondary in the subnet. Kernel default 0 |
| ignore-routes-with-linkdown | yes, no | yes | - | `net.ipv4.conf.<i>.ignore_routes_with_linkdown` | MVP | yes | Design, kernel default 0. Without it, a route stays used after carrier loss |
| accept-local | yes, no | no | - | `net.ipv4.conf.<i>.accept_local` | MVP | yes | |
| route-localnet | yes, no | no | - | `net.ipv4.conf.<i>.route_localnet` | MVP | yes | |
| shared-media | yes, no | kernel default | - | `net.ipv4.conf.<i>.shared_media` | MVP | yes | Unset writes the kernel's 1 |
| drop-unicast-in-l2-multicast | yes, no | no | - | `net.ipv4.conf.<i>.drop_unicast_in_l2_multicast` | MVP | yes | |
| medium-id | int | 0 | - | `net.ipv4.conf.<i>.medium_id` | MVP | yes | |
| disable-policy | yes, no | no | - | `net.ipv4.conf.<i>.disable_policy` | Later | yes | IPsec bypass; relevant only when IPsec is in use |
| disable-xfrm | yes, no | no | - | `net.ipv4.conf.<i>.disable_xfrm` | Later | yes | Same |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| effective-rp-filter | max of `conf/all` and `conf/<i>` | - | MVP | Per interface |
| effective-return-path | same-interface or routes, and why if `auto` | - | MVP | Per interface |
| return-table | Managed table | - | MVP | Name, gateway for each family, and whether it's only the blackhole, which means replies are being dropped |
| return-dropped | nft counter on the blackhole's rule | - | MVP | Replies dropped because this interface is down. Raises an alert if it's climbing |
| wan-guard-dropped | nft counter `wan_guard_<interface>` in the postrouting chain `wan_guard`, priority 101, after NAT | - | MVP | Packets that would have left by another WAN with a source that belongs to this one: its global addresses as the kernel has them, its `routed-prefix` (less what BGP announces), the prefixes its DHCPv6 client holds by delegation, and what NAT, netmap and NPTv6 rules gated to it alone translate to, such as an NPTv6 outside prefix. Dropped, so no ISP sees another's source. Should stay 0, as a failover ends such flows; a count is a flow the failover missed, or a translation missing on the other WAN. Only with two WANs or more, as the return path has them (A-1751) |
| effective-arp-ignore | max of `conf/all` and `conf/<i>` | - | MVP | Per interface |
| effective-arp-announce | max of `conf/all` and `conf/<i>` | - | MVP | Per interface |
| effective-forwarding | sysctl read-back | - | MVP | |
| drift | config compared with sysctl read-back | - | MVP | Lists any value changed outside Flintwall |
| kernel-values | each sysctl as the kernel reads it, beside the config's | - | Later | The value the kernel holds for each setting here, so a value changed behind the box's back shows. |
| flow-offload-counters | see [firewall.md](firewall.md) | - | Later | Counters live with flow offload |

### Actions
| Action | What it does | Tier |
|---|---|---|
| reapply | Writes all of this family's values again, global then per interface, and reports drift | MVP |
| show-effective | Prints the effective value of each of this family's settings for one interface, with its source | MVP |

### Validation
- Warning: `rp-filter=strict` on an interface in a multihomed or policy-routed path. Reports the routes involved. With `return-path` in effect the first packet of each connection would be dropped, as spike 13 showed.
- Error: more than 31 interfaces with `return-path` in effect.
- Warning: `return-path=routes` on an interface with a default route and a port forward, while a different interface holds the main table's default. Replies will leave by the wrong WAN.
- Warning: `rp-filter` set and `src-valid-mark=no` where a firewall mark steers return traffic on that interface.
- Warning: `no-pmtu-disc=mode-3` globally.
- Warning: `tcp-l3mdev-accept=yes` with a VRF-bound listener using TCP MD5, as a BGP peer does.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Fast-path toggle and counters | Router settings menus | Proprietary packet path. Software flow offload is covered in [firewall.md](firewall.md) |
| `route/max_size` on IPv4 | ip-sysctl | Deprecated for IPv4 since kernel 3.6 |
| `ipfrag_low_thresh` | ip-sysctl | Obsolete since 4.17 |
| `bootp_relay` | ip-sysctl | Marked not implemented by the kernel docs |
| `mc_forwarding` | ip-sysctl | Set by the multicast routing daemon, not configured |
| `seg6_enabled`, `seg6_require_hmac` | ip-sysctl | Segment routing is not planned |
| `tag`, `force_igmp_version` | ip-sysctl | No use on this appliance |
| `ip_early_demux`, `tcp_early_demux` | ip-sysctl | Optimisation with no safe guidance to give the operator |
| General TCP tuning, such as buffers and congestion defaults | ip-sysctl | A router forwards; local TCP performance is not a goal. Per-route knobs exist if needed |
| `force_forwarding` | ip-sysctl (master branch) | Needs confirmation on `linux-lts`, and `forwarding` already covers the need (unverified on 6.18) |
| IPv6 settings | ip-sysctl `net.ipv6` | On `/ipv6/settings` and `/ipv6/settings/interface` |

---

## /ipv6/settings

IPv6's sysctl-backed settings, one global row here and one row per interface in `/ipv6/settings/interface`.

**Backend:** writes to `/proc/sys/net/ipv6/...`.

### Behaviour

As `/ip/settings`: the global value to `conf/default` and the effective value to every interface, and `conf/all` where the kernel combines it. A change of `forward` re-applies both families' settings. The socket and TCP knobs the kernel keeps under `net.ipv4` and applies to IPv6 too, such as `local-port-range` and `tcp-syncookies`, are on `/ip/settings`.

### Settings (global)
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| forward | yes, no | yes | - | `net.ipv6.conf.all.forwarding` | MVP | yes | Sets every interface to the same value. Per-interface rows re-applied after |
| accept-redirects | yes, no | no | accept-redirects | `net.ipv6.conf.*.accept_redirects` | MVP | yes | Read from the interface alone, so `conf/all` is not written for it |
| accept-source-route | yes, no | no | accept-source-route | `net.ipv6.conf.*.accept_source_route`=-1 | MVP | yes | Linux's value 0 still accepts type 2. Flintwall writes -1, which rejects all |
| multipath-hash-policy | l3, l4, l3-inner, custom | l3 | - | `net.ipv6.fib_multipath_hash_policy` | MVP | yes | IPv6 policy 0 also uses the flow label |
| multipath-hash-fields | int, 0-4294967295, a bitmask | 7 | - | `net.ipv6.fib_multipath_hash_fields` | MVP | yes | Used only by policy 3 |
| ip-nonlocal-bind | yes, no | no | - | `net.ipv6.ip_nonlocal_bind` | MVP | yes | |
| fwmark-reflect | yes, no | no | - | `net.ipv6.fwmark_reflect` | MVP | yes | |
| hop-limit | int, 1-255 | 64 | - | `net.ipv6.conf.*.hop_limit` | MVP | yes | Written to `conf/default` and every interface, as the kernel keeps one per interface |
| icmp-rate-limit | int, ms | 100 | - | `net.ipv6.icmp.ratelimit` | MVP | yes | |
| icmp-rate-mask | list of ICMPv6 types and ranges, 0-255 | 0-1, 3-127 | - | `net.ipv6.icmp.ratemask` | MVP | yes | The types `icmp-rate-limit` holds back. The kernel's default limits the errors but not packet-too-big (2), so path MTU discovery is never slowed (A-5270) |
| icmp-echo-ignore-all | yes, no | no | - | `net.ipv6.icmp.echo_ignore_all` | MVP | yes | Normally a firewall rule instead (A-5270) |
| icmp-echo-ignore-multicast | yes, no | no | - | `net.ipv6.icmp.echo_ignore_multicast` | MVP | yes | (A-5270) |
| icmp-echo-ignore-anycast | yes, no | no | - | `net.ipv6.icmp.echo_ignore_anycast` | MVP | yes | (A-5270) |
| frag-high-thresh | int, 1-2147483647, bytes | kernel default | - | `net.ipv6.ip6frag_high_thresh` | MVP | yes | Below 3145728 is refused, as for IPv4 (E-SET-FRAG, A-5270) |
| frag-time | int, 1-2147483647, seconds | kernel default | - | `net.ipv6.ip6frag_time` | MVP | yes | Unset writes the kernel's 60 (A-5270) |
| auto-flowlabels | no, yes, optional, forced | yes | - | `net.ipv6.auto_flowlabels` | MVP | yes | 0, 1, 2, 3: whether the box's own packets get a flow label from their flow hash (A-5270) |
| flowlabel-consistency | yes, no | yes | - | `net.ipv6.flowlabel_consistency` | MVP | yes | (A-5270) |
| flowlabel-state-ranges | yes, no | no | - | `net.ipv6.flowlabel_state_ranges` | MVP | yes | Reserves the lower half of the label space for stateful labels (A-5270) |
| flowlabel-reflect | int, 0-7, a bitmask | 0 | - | `net.ipv6.flowlabel_reflect` | MVP | yes | 1: established TCP, 2: TCP resets and time-wait, 4: echo replies. Helps behind an ECMP load balancer (A-5270) |
| max-dst-opts-number | int | 8 | - | `net.ipv6.max_dst_opts_number` | MVP | yes | Most options a destination options header may carry; negative counts unknown options only (A-5270) |
| max-hbh-opts-number | int | 8 | - | `net.ipv6.max_hbh_opts_number` | MVP | yes | The same for hop-by-hop options (A-5270) |
| max-dst-opts-length | int, 0-2147483647, bytes | kernel default | - | `net.ipv6.max_dst_opts_length` | MVP | yes | Unset is the kernel's, no limit (A-5270) |
| max-hbh-opts-length | int, 0-2147483647, bytes | kernel default | - | `net.ipv6.max_hbh_opts_length` | MVP | yes | Unset is the kernel's, no limit (A-5270) |
| neighbor-gc-thresh1 | int | 1024 | - | `net.ipv6.neigh.default.gc_thresh1` | MVP | yes | |
| neighbor-gc-thresh2 | int | 2048 | - | `net.ipv6.neigh.default.gc_thresh2` | MVP | yes | |
| neighbor-gc-thresh3 | int | 4096 | - | `net.ipv6.neigh.default.gc_thresh3` | MVP | yes | |
| neighbor-gc-stale-time | int, 1-2147483647, seconds | kernel default | - | `net.ipv6.neigh.default.gc_stale_time` | MVP | yes | Unset writes the kernel's 60 |
| route-max-size | int | kernel default | - | `net.ipv6.route.max_size` | MVP | yes | Check this before a full IPv6 table; the default on 6.18.60 is 2147483647, no limit, as T-SET-1 measured |

### Validation
- **E-SET-GC:** `neighbor-gc-thresh1`, `2` and `3` have to ascend.
- **E-SET-FRAG:** `frag-high-thresh` below 3145728 bytes is an error, as on IPv4.

### Settings (per interface), on `/ipv6/settings/interface`
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| interface | interface name | required | interface | selects `conf/<name>` | MVP | yes | Survives a missing interface and is re-applied on return |
| return-path | auto, same-interface, routes | auto | - | as on `/ip/settings/interface` | MVP | yes | Where replies to IPv6 connections arriving here go, as on `/ip/settings/interface`. An upgrade copies the one value into both (A-5216, A-5272) |
| routed-prefix | list of IPv6 prefixes | empty | - | Two generated `/routing/rule` rows per prefix | MVP | yes | Addresses that belong to this interface's provider, such as a routed block. While the return path is in effect here, anything from them leaves here, and local networks stay local (D-75). With nothing in effect, nothing is compiled. A delegated prefix does the same by itself, from M7. While a check has this interface's default of the prefix's family out, the rule is taken out, so the prefix fails over by main to the next WAN and its translation, such as NPTv6, and the flows from it untranslated are ended when the default goes (A-1751). What would leave another WAN with it untranslated, the WAN guard drops and counts |
| forwarding | inherit, yes, no | inherit | - | `net.ipv6.conf.<i>.forwarding` | MVP | yes | |
| accept-redirects | inherit, yes, no | inherit | accept-redirects | `net.ipv6.conf.<i>.accept_redirects` | MVP | yes | |
| accept-source-route | inherit, no | inherit | accept-source-route | `net.ipv6.conf.<i>.accept_source_route` | MVP | yes | Only `no` makes sense, as on IPv4 |
| proxy-ndp | yes, no | no | - | `net.ipv6.conf.<i>.proxy_ndp` | MVP | yes | |
| ignore-routes-with-linkdown | yes, no | yes | - | `net.ipv6.conf.<i>.ignore_routes_with_linkdown` | MVP | yes | Design, kernel default 0. Read back by test |
| disable-ipv6 | yes, no | no | - | `net.ipv6.conf.<i>.disable_ipv6` | MVP | flap | Removes all IPv6 addresses and routes on the interface, including link-local. Set before PPP comes up to avoid a window |
| accept-ra | 0, 1, 2 | 0 | - | `net.ipv6.conf.<i>.accept_ra` | MVP | yes | Design default 0. With forwarding on, 1 is not enough; a SLAAC uplink needs 2 |
| accept-ra-defrtr | yes, no | follows `accept-ra` | - | `net.ipv6.conf.<i>.accept_ra_defrtr` | MVP | yes | Learn a default route from RA. Written 0 with `ra-default-check`, which keeps its own copy; `yes` with one is refused (E-SET-RACHECK) |
| ra-default-check | `/routing/check` name | none | - | `accept_ra_defrtr` 0, Flintwall's own listener for RAs (raw ICMPv6, type 134, hop limit 255, a link-local source), and a `/ip/route` or `/ipv6/route` row in the dynamic layer | MVP | yes | A health-checked default learned from router advertisements (A-1750). The kernel's own is off, and Flintwall keeps `::/0` in main by the advertising router's link-local address on this interface, with this check, while the advertised router lifetime lasts from the last RA: a lifetime of 0 takes it out at once, and one that runs out takes it out then. With several routers, the highest preference (RFC 4191), then the lowest address. With none heard, it solicits every 10 s. The check withdraws it like any checked default, with failover's flush and the WAN guard, and is held to a route's check rules: one that goes by this default is refused (E-CHECK-SELF); give it this interface as its `source-interface`, and `gateway=current-router` (or `target=current-router`, to probe the router itself): the check then goes by the router that holds the default now, and when the default moves to another router (a router that stopped answering is given up after its check has been down for 30 s) the check moves with it, so it never stays down on a dead router's address (A-3729). A check with a fixed address stays on it. Such a check is given the time its own recovery takes before the router it moved to is judged. Not on a PPP session, whose IPv6 default has `default-route6-check` (E-SET-RACHECK) |
| ra-default-distance | int, 1-255 | 1 | - | the dynamic route's metric, as a static route's distance | MVP | yes | With `ra-default-check` |
| accept-ra-pinfo | yes, no | follows `accept-ra` | - | `net.ipv6.conf.<i>.accept_ra_pinfo` | MVP | yes | |
| accept-ra-mtu | yes, no | follows `accept-ra` | - | `net.ipv6.conf.<i>.accept_ra_mtu` | MVP | yes | While on, an unset `mtu` leaves `net.ipv6.conf.<i>.mtu` to the kernel, which lowers it from a router's MTU option, and the pass does not write the link's MTU back over it. Left unset it stays off while `mtu` is set, so the pinned value holds; written as yes beside `mtu` it is refused (E-SET-RAMTU) |
| accept-ra-rt-info-max-plen | int | kernel default | - | `net.ipv6.conf.<i>.accept_ra_rt_info_max_plen` | MVP | yes | |
| autoconf | yes, no | follows `accept-ra-pinfo` | - | `net.ipv6.conf.<i>.autoconf` | MVP | yes | SLAAC from RA prefixes |
| addr-gen-mode | eui64, none, stable-privacy, random | the kernel's, by interface type | - | `net.ipv6.conf.<i>.addr_gen_mode` | MVP | flap | 0, 1, 2, 3. `none` gives an interface no link-local address. `random` is stable only if `stable-secret` is set. Unset is written nowhere, as the kernel's own differs by interface type: eui64 on an Ethernet, a veth and a bridge, none on WireGuard, and stable-privacy once a stable secret is written, measured on 6.18.60. A value is written whatever it is, eui64 included (A-200). The kernel only makes a link-local address when the link comes up, so after a change Flintwall has it made again, by writing none and then the mode, and removes the ones the kernel made before, by `IFA_PROTO` kernel_ll, never touching one a row or a shell put there. SLAAC addresses already made stay until they expire (A-201) |
| stable-secret | secret: 128 bits written as an IPv6 address, or `auto` for a random one | unset | - | `net.ipv6.conf.<i>.stable_secret` | MVP | flap | Secret, in the secret store, stored in one spelling. Resolved only when applying, and written ahead of the interface's other settings, as the kernel then turns `addr_gen_mode` to stable-privacy; a mode the row sets is written again after. The link-local address is made again from it at once, as for `addr-gen-mode`. Read back as root, which only works once one is written: until then the kernel answers EIO. What's compared is a keyed hash, and the value is never in status, logs, drift, plans, exports or the record. The kernel can't forget one, measured on 6.18.60: an empty value is EIO and `::` is a secret of zeroes. So taking it out leaves it in the kernel, unused, as the mode the interface had before the first secret goes back, unless the row sets one, and status says `kept` (A-201) |
| use-tempaddr | no, yes, prefer | no | - | `net.ipv6.conf.<i>.use_tempaddr` | MVP | yes | |
| accept-dad | 0, 1, 2 | the kernel's, by interface type | - | `net.ipv6.conf.<i>.accept_dad` | MVP | yes | Unset is written nowhere, as the kernel's own differs by interface type: 1 on an Ethernet, a veth and a bridge, and -1, no detection, on a device with no ARP, such as a loopback, WireGuard, GRE or SIT, measured on 6.18.60. A value is written whatever it is, 1 included (A-200) |
| dad-transmits | int | 1 | - | `net.ipv6.conf.<i>.dad_transmits` | MVP | yes | |
| optimistic-dad | yes, no | no | - | `net.ipv6.conf.<i>.optimistic_dad` | MVP | yes | RFC 4429. The kernel drops an address's `optimistic` without it, measured on 6.18.60, so that's refused (E-ADDR-OPTIMISTIC, A-195) |
| use-optimistic | yes, no | no | - | `net.ipv6.conf.<i>.use_optimistic` | MVP | yes | Optimistic addresses aren't treated as deprecated when a source address is picked |
| keep-addr-on-down | yes, no | yes | - | `net.ipv6.conf.<i>.keep_addr_on_down` | MVP | yes | Design: 1. Matches IPv4 and is what the kernel VRF doc recommends across VRF membership changes |
| router-solicitations | int, -1 or more | -1 | - | `net.ipv6.conf.<i>.router_solicitations` | MVP | yes | -1 is for ever, the kernel's default as RFC 7559 has it, measured on 6.18.60 |
| ndisc-notify | yes, no | no | - | `net.ipv6.conf.<i>.ndisc_notify` | MVP | yes | |
| drop-unsolicited-na | yes, no | no | - | `net.ipv6.conf.<i>.drop_unsolicited_na` | MVP | yes | |
| accept-untracked-na | 0, 1, 2 | 0 | - | `net.ipv6.conf.<i>.accept_untracked_na` | MVP | yes | |
| domain | DNS name | none | - | control plane | MVP | yes | The network's domain on this interface for IPv6: DHCPv6's `domain-search`, `/ipv6/nd` `dnssl` and the IPv6 lease names take it unless they set their own. An upgrade copies the one value into both |
| neighbor-timeout | duration | kernel default | - | `net.ipv6.neigh.<i>.base_reachable_time_ms` | MVP | yes | Unset writes the kernel's 30000 ms. Was the IPv6 half of `arp-timeout`; an upgrade copies it. T-SET-1 reads it back |
| mtu | int, 1280+ | interface MTU | - | `net.ipv6.conf.<i>.mtu` | MVP | yes | Interface MTU belongs to the interface's own object. Unset writes the interface's own MTU, so it follows it, unless `accept-ra-mtu` is on, when the advertisements set it. Setting it turns the advertisements' MTU off for the interface (`accept_ra_mtu` 0) unless `accept-ra-mtu` says otherwise; set together with `accept-ra-mtu=yes` it is refused (E-SET-RAMTU) |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| effective-return-path | same-interface or routes, and why if `auto` | - | MVP | Per interface |
| return-table | Managed table | - | MVP | Name, gateway for each family, and whether it's only the blackhole, which means replies are being dropped |
| ra-default-router | Flintwall's listener for RAs | - | MVP | With `ra-default-check`: the router the checked default goes by, its preference, its router lifetime and how much is left, or "none heard" (A-1750). At most 16 routers are kept for an interface (A-2011); when more are heard, the count of those not kept is said after it |
| return-dropped | nft counter on the blackhole's rule | - | MVP | Replies dropped because this interface is down. Raises an alert if it's climbing |
| wan-guard-dropped | nft counter `wan_guard_<interface>` in the postrouting chain `wan_guard`, priority 101, after NAT | - | MVP | Packets that would have left by another WAN with a source that belongs to this one: its global addresses as the kernel has them, its `routed-prefix` (less what BGP announces), the prefixes its DHCPv6 client holds by delegation, and what NAT, netmap and NPTv6 rules gated to it alone translate to, such as an NPTv6 outside prefix. Dropped, so no ISP sees another's source. Should stay 0, as a failover ends such flows; a count is a flow the failover missed, or a translation missing on the other WAN. Only with two WANs or more, as the return path has them (A-1751) |
| effective-forwarding | sysctl read-back | - | MVP | |
| drift | config compared with sysctl read-back | - | MVP | Lists any value changed outside Flintwall |
| stable-secret-state | keyed hash of `stable_secret` read back, against the record | - | MVP | `none`, `set`, `different` (another secret, from a shell, which the next pass puts right), `missing` (none in the kernel) or `kept` (no row sets one, and the kernel still has one it can't forget). Never the secret (A-201) |
| kernel-values | each sysctl as the kernel reads it, beside the config's | - | Later | The value the kernel holds for each setting here, so a value changed behind the box's back shows. |

### Actions
| Action | What it does | Tier |
|---|---|---|
| reapply | Writes all of this family's values again, global then per interface, and reports drift | MVP |
| show-effective | Prints the effective value of each of this family's settings for one interface, with its source | MVP |

### Validation
- Warning: `accept-ra` above 0 with `disable-ipv6=yes`.
- Warning: `accept-ra=1` with forwarding on; the kernel ignores RAs in that case.
- **E-SET-RACHECK:** `ra-default-check` with `accept-ra-defrtr=yes` (`with ra-default-check, Flintwall keeps the advertised default itself, and the kernel's would stay in whatever the check says. Leave accept-ra-defrtr unset or set it to no`), or on a PPP session's interface (`{interface} is a PPP session, whose IPv6 default has its own check: default-route6-check on its client`) (A-1750).
- **E-SET-RAMTU:** `mtu` set with `accept-ra-mtu=yes` (`mtu pins the IPv6 MTU and accept-ra-mtu lets advertisements set it: choose one`). Both write `net.ipv6.conf.<i>.mtu`.
- Warning: `addr-gen-mode=none` with an IPv6 link-local peer on the interface.
- Warning: `addr-gen-mode=random` without `stable-secret`, addresses change on reboot (W-SET-RANDOM).
- Warning: `stable-secret` with `addr-gen-mode` eui64 or none, which don't use it (W-SET-SECRET).
- Warning: `disable-ipv6=yes` on an interface with a row in `/ipv6/address`.
- E-SET-ROUTED and W-SET-ROUTED as on `/ip/settings`, against IPv6 prefixes and addresses.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| `seg6_*`, `ioam6_*`, `rpl_seg_enabled` | ip-sysctl | Segment routing and in-situ OAM are not planned |
| `bindv6only` | ip-sysctl | A default for sockets that don't set it; the box's own services set it themselves |
| `anycast_src_echo_reply` | ip-sysctl | Answers from an anycast address. No use without anycast addresses, which the box doesn't make |
| `ip6frag_low_thresh` | ip-sysctl | Obsolete, as for IPv4 |
| `mld_max_msf`, `mld_qrv`, `force_mld_version` | ip-sysctl | Multicast listener tuning for a multicast routing daemon, which is not planned |
| `accept_ra_from_local`, `accept_ra_min_hop_limit`, `accept_ra_min_lft`, `ra_honor_pio_life`, `ra_honor_pio_pflag` | ip-sysctl | The defaults are the safe ones for a router; to be exposed if a need turns up (A-5271) |
| `max_desync_factor`, `regen_max_retry`, `temp_prefered_lft`, `temp_valid_lft` | ip-sysctl | Privacy address timing, for a host; `use-tempaddr` is enough on a router |
| `enhanced_dad`, `suppress_frag_ndisc`, `ndisc_tclass`, `ndisc_evict_nocarrier`, per-interface `hop_limit`, `mc_forwarding`, `disable_policy` | ip-sysctl | Kernel defaults are right for this appliance; `hop-limit` is written to every interface from the global row (A-5271) |
| IPv4 settings | ip-sysctl `net.ipv4` | On `/ip/settings` and `/ip/settings/interface` |

---

## /routing/vrf

**Nice to have (D-51).** Routes, rules and routing instances carry a VRF reference from the start, so this can be added without reshaping them.

A VRF: a Linux VRF device, one routing table, and member interfaces whose traffic is routed in that table.

**Backend:** netlink `RTM_NEWLINK` with `IFLA_INFO_KIND=vrf`, `IFLA_VRF_TABLE`; membership with `IFLA_MASTER`; kernel `l3mdev` FIB rule.

### Behaviour

**Setup, from the kernel VRF doc.** Creating the first VRF device adds one `l3mdev` rule per family at preference 1000. Flintwall keeps it there. The local rule at preference 0 is moved after it, to preference 1001, so an address in the default VRF is not delivered locally for traffic in another VRF. The new rule is added before the old one is deleted. Moving the local rule is common practice but is not in the kernel doc (unverified).

**Fail closed.** The kernel doc installs a high-metric `unreachable` default in each VRF table, because otherwise a lookup miss continues through later rules into `main`. Flintwall always installs one, in both families, as its terminal route. It is a real leak otherwise.

**Member changes are disruptive.** Connected and local routes move to the VRF table automatically. Per the kernel doc, any other route depending on the device is dropped and must be reinserted. So a membership change reconciles routes straight after, and IPv6 addresses need `keep-addr-on-down=yes` to survive. PPP interfaces return as new devices, so `IFLA_MASTER` is set on every `RTM_NEWLINK` before addresses and routes. Between link creation and that write the interface is briefly in the default VRF; the base firewall covers this window.

**Tunnel underlay.** A tunnel member's inner side is in the VRF. Its outer packets are routed wherever the tunnel's own socket or underlay interface is, which is set on the tunnel's object in [interfaces-vpn-ppp.md](interfaces-vpn-ppp.md). This allows a provider session in `main` carrying customer traffic in a VRF (unverified per tunnel type).

**How other objects bind to a VRF:**

| Object | Binding | Backend |
|---|---|---|
| `/ip/address` | Through its interface's membership | Kernel moves connected and local routes |
| `/routing/table` | One-to-one. A table referenced by a VRF shows `vrf=<name>` | `IFLA_VRF_TABLE` |
| `/ip/route` or `/ipv6/route` | `routing-table=<the VRF's table>`, or `vrf=<name>` as shorthand | `RTA_TABLE` |
| `/ip/route` or `/ipv6/route` gateway in another VRF | Leak: `gateway=<vrf device>`, in Later | Route with `RTA_OIF` of the other VRF device (unverified, not in the kernel doc) |
| `/routing/rule` | `vrf=<name>`. Runs ahead of the `l3mdev` rule | Rules before preference 1000, with `iif` or `oif` on the VRF device |
| `/routing/bgp/instance` | `vrf=<name>`; peers inherit it | BIRD `vrf "name"` on each protocol, tables `t4_<id>`, `t6_<id>` |
| `/routing/ospf/instance` | `vrf=<name>` | BIRD `vrf "name"`, as above |
| `/routing/bfd` | `vrf=<name>` | One `protocol bfd` per VRF in use, including `vrf default` |
| BIRD kernel protocol | Automatic, per table | `vrf "name"` plus the explicit `kernel table <id>`, as BIRD requires |
| BIRD direct protocol | Automatic, per VRF | `protocol direct { vrf "name"; ... }` |
| `/routing/check` | `vrf=<name>` | Socket bound with `SO_BINDTODEVICE` to the VRF device |
| Local services | [system.md](system.md) `/system/service` | Unbound sockets serve only the default VRF. To serve a VRF, bind to its device |

BIRD notes for VRFs: leaving `vrf` unset means any interface regardless of VRF, which is different from `vrf default`, so Flintwall always sets one or the other. A BFD instance with no VRF would not work for multihop sessions, hence one per VRF. BIRD also warns that any BFD instance can pick up any matching session request, so multihop BFD with overlapping addresses between VRFs needs testing (unverified in practice).

**Firewall zones.** Zones are defined in [firewall.md](firewall.md). This file requires:

- A zone contains real interfaces, not VRF devices. The kernel doc notes that forwarded packets do not flow through the VRF device, so `iifname` and `oifname` in the forward hook are the real members.
- To-router traffic is different: at the input hook the input device is the VRF device. Zone matching in `input` therefore uses `meta sdifname`, the real member (nft(8)), for VRF members.
- Output and postrouting can be seen on the VRF device or on the real egress device, and `drivers/net/vrf.c` runs those hooks for both. Compiled rules match the real device and let the VRF device pass, so nothing runs twice or counts twice.
- A zone spanning several VRFs is allowed but warned about: address overlap makes aliases ambiguous.
- Flow offload across VRFs needs checking in [firewall.md](firewall.md) (unverified).

**Conntrack zones.** Conntrack keys do not include the VRF, so overlapping addresses in two VRFs would share entries. Each VRF therefore gets a conntrack zone:

- `conntrack-zone=auto` allocates a stable 16-bit id from the identity store. `main` uses zone 0.
- nft(8): the zone must be assigned before the conntrack lookup, in prerouting and possibly output, at priority `raw` (-300). Flintwall compiles a map per family: `ct zone set iifname map {...}` in prerouting and `ct zone set oifname map {...}` in output.
- The VRF prerouting hook runs twice per packet, first for the real device and then for the VRF device, so both the members and the VRF device appear in the map.
- A kernel change once reset conntrack on VRF receive, and it lost the assigned zone; that change was reverted upstream. The current `vrf.c` clears only untracked state. An acceptance test on `linux-lts` must cover zone persistence, NAT and filtering in a VRF with overlapping addresses.
- A leak between VRFs crosses zones, which needs the reply direction handled; hence VRF leaking is Later.

Settings for conntrack itself are in `/firewall/conntrack`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | interface name, up to 15 chars | required | name | `IFLA_IFNAME` | Later | restart | The device appears read-only in `/interface`. `main` is reserved |
| table | `/routing/table` name, or `auto` | auto | routing-table | `IFLA_VRF_TABLE` | Later | restart | `auto` creates a table named after the VRF. Moving a VRF to another table recreates the device |
| interfaces | list of interface names | empty | interfaces | `IFLA_MASTER` on each | Later | flap | Flap affects members changed. Members may not exist yet |
| terminal | unreachable, blackhole, prohibit | unreachable | - | Route with `RTA_PRIORITY` 4294967295 in the VRF table, both families | Later | yes | Cannot be off. Same mechanism as the `/routing/table` terminal |
| conntrack-zone | `auto`, 1-65535 | auto | - | nft `ct zone set` maps | Later | flap | Existing connections lose state on change |
| comment | string | unset | comment | Flintwall store | Later | yes | |
| disabled | yes, no | no | disabled | Deletes the device, and sets members admin-down | Later | restart | Releasing a member would put it in the default VRF, routed by `main`. Admin-down keeps tenants from leaking |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | `RTM_GETLINK` | - | Later | up, down, missing |
| ifindex | `RTM_GETLINK` | - | Later | |
| table-id | `IFLA_VRF_TABLE` | - | Later | Stable number |
| members-present | `IFLA_MASTER` of each interface | - | Later | Lists members that are currently attached |
| members-missing | config compared with kernel | - | Later | PPP members appear here while disconnected |
| terminal-installed | `RTM_GETROUTE` in the table | - | Later | `no` is an alarm |
| l3mdev-rule | `RTM_GETRULE` | - | Later | Present, and its preference |
| conntrack-zone-id | identity store | - | Later | |
| conntrack-entries | conntrack netlink, filtered by zone | - | Later | |
| route-count-ipv4, route-count-ipv6 | `RTM_GETROUTE` | - | Later | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| exec-ping | `/tool/ping` with the socket bound to the VRF device | Later |
| show-routes | The dynamic route view for this VRF's table | Later |
| show-members | Member interfaces with their addresses and zones | Later |

### Validation
- Error: `name` is `main`, or collides with any interface name.
- Error: `table` is `main`, `local`, `default`, or already used by another VRF. A VRF table is exclusive.
- Error: an interface in two VRFs.
- Error: an interface that is a port of a bridge or bond. Only the master can join.
- Error: `conntrack-zone` shared by two VRFs.
- Error: deleting or disabling a VRF still referenced by a route, rule, BGP instance, OSPF instance or check. The commit must move them first.
- Error: a BGP instance, OSPF instance or check bound to a VRF that has none of the interfaces or addresses it names.
- Warning: `tcp-l3mdev-accept=yes` while BGP peers use TCP MD5 keys in more than one VRF. The kernel doc says listener selection is then unspecified, and keys may not apply as expected.
- Warning: a member change is shown in the impact preview with the routes it will drop and reinstall.
- Warning: a member with `keep-addr-on-down=no` and IPv6 addresses.
- Warning: a zone spans several VRFs.
- Warning: an interface in a VRF has no firewall zone.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Network namespace per tenant | Linux | A different isolation model, heavier for one appliance. The kernel doc treats it as complementary |
| L3VPN and route distinguishers | BGP VPN features | Needs MPLS, which is not planned. See the last section |
| Per-VRF device MAC, MTU | Device link attributes | The VRF device is not a forwarding device. The members' own objects set these |

---

## /routing/table

Named routing tables, each a kernel table number that never changes.

**Backend:** kernel `RTA_TABLE`; a BIRD `ipv4 table t4_<id>` and `ipv6 table t6_<id>` plus kernel protocols when a BGP or OSPF instance uses it.

### Behaviour

`main` (254), `local` (255) and `default` (253) are built in. Custom tables are numbered from 1000 up (design) and never reused. Numbers are not typed by operators unless they want a specific one.

**Managed tables.** The return path keeps one table per pinned interface per family, named `return-<interface>-ipv4` and `-ipv6`, and each check with a `gateway` keeps a private one, named `check-<name>`. They show in `?view=kernel`, read-only, as do `main`, `local` and `default`.

**Terminal route.** When a table is used by a `lookup-only-in-table` rule or by a VRF, or has `terminal` set, Flintwall installs `blackhole` (or the configured type) at metric 4294967295 for `0.0.0.0/0` and `::/0`, with `rtm_protocol` 240. It sorts below every other route, so a real default always wins and takes over the moment it goes. On commit, the terminal goes in before the rule that needs it, and comes out after the rule is removed.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | name | Flintwall store, `/etc/iproute2/rt_tables.d/flintwall.conf` | MVP | yes | Rename keeps the id |
| table-id | `auto`, 1-4294967294 excluding 253-255 | auto | - | `RTA_TABLE` | MVP | restart | Stable. Setting a different id moves every route |
| fib | yes, no | yes | fib | Whether kernel routes are installed | MVP | flap | `no` keeps BGP or OSPF routes in BIRD only |
| terminal | auto, none, blackhole, unreachable, prohibit | auto | - | Route at `RTA_PRIORITY` 4294967295, both families | MVP | yes | `auto` is blackhole when a rule or VRF needs it, otherwise none |
| terminal-family | both, ipv4, ipv6 | both | - | As above | MVP | yes | Narrowing is refused while a rule of that family needs it |
| multipath | yes, no | no | multipath | BIRD kernel protocol `merge paths` | MVP | yes | Moved here from the BGP instance (the audit's Wrong 9): `merge paths` is per table, shared by every BGP and OSPF instance writing to it |
| multipath-limit | int, 1-16 | 16 | multipath | `merge paths limit` | MVP | yes | |
| scan-time | int, 1-3600, seconds | 20 | - | Kernel protocol `scan time` | MVP | yes | Each scan walks the kernel table. Measured with full tables in T-BGP-14 |
| netlink-rx-buffer | size | 8388608 | - | Kernel protocol `netlink rx buffer` | MVP | yes | An overrun makes BIRD rescan, and its message is raised as a warning. 8 MiB is (unverified) as enough for a full table |
| comment | string | unset | comment | Flintwall store | MVP | yes | |
| disabled | yes, no | no | disabled | Withdraws all routes from this table | MVP | flap | Rules using it are then commit errors |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| id | identity store | - | MVP | |
| used | references | used | MVP | Rules, routes, VRF, BGP or OSPF using it |
| referenced-by | references | - | MVP | Names each object |
| vrf | `/routing/vrf` | vrf | MVP | |
| terminal-installed | `RTM_GETROUTE` | - | MVP | Per family. `no` when required is an alarm |
| route-count-ipv4, route-count-ipv6 | `RTM_GETROUTE` | - | MVP | |
| bird-tables | Generated config | - | MVP | Names of the BIRD tables, if any |

### Actions
| Action | What it does | Tier |
|---|---|---|
| show-routes | Dynamic route view for this table | MVP |
| mrt-dump | BIRD's `mrt dump table` of this table, for each family BIRD holds it in, to `mrt/<bird-table>.mrt` on the state dataset, for a support bundle or offline tools. Refused for a table BIRD holds nothing for (A-1591). The main table has no row: run on the collection with the argument `table` = `main` (`local` and `default` are accepted and refused unless BIRD holds them), which dumps `master4` and `master6` (A-1635) | MVP |
| purge-retired | Releases retired table ids for reuse | Later |

### Validation
- Error: duplicate `name` or `table-id`, or `table-id` in the reserved values.
- Error: delete while referenced.
- Error: `terminal=none` while a `lookup-only-in-table` rule or a VRF needs it.
- Error: `fib=no` while a rule or VRF uses the table. Nothing could forward.
- Error: a row named `main`, `local` or `default`, which are built in and have no settings, or starting `return-`, which are the managed tables.
- Warning: `table-id` set by hand inside the auto-allocated range.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| BIRD table tuning (`sorted`, `trie`, `gc threshold`, `gc period`, `cork threshold`, settle times) | BIRD | Internal tuning. Defaults are appropriate. `sorted` conflicts with recursive mode |
| Table dump to file (`mrt dump table`) | BIRD | Later diagnostics at most, not a table setting |

---

## /routing/nexthop

The kernel's nexthop objects: one way to send, a gateway, an interface or a blackhole, or a group of them with weights. Routes name one with `nexthop-group`, and a change to the object changes every route through it at once, with no route written (A-203).

**Backend:** rtnetlink `RTM_NEWNEXTHOP` with `NLM_F_REPLACE`, `RTM_DELNEXTHOP`, `RTM_GETNEXTHOP` with `NHA_OP_FLAGS` for group statistics. Flintwall writes and reads them in rtnetlink's own form, as the netlink library has no nexthop objects.

### Behaviour

- **Ownership.** A nexthop is Flintwall's when its id is on record as a row's. Anything else in the kernel's table is shown in no plan and left alone. A row whose id is taken by someone else's is refused at the check.
- **In place or made again.** A gateway, interface, weight, member, timer or protocol change is a replace, which every route through it follows at once. The kernel refuses to turn a single nexthop into a group or back, a group into another type, or a resilient group's bucket count, measured on 6.18.60, so those, `fdb`, `family` and `nexthop-id` make it again. Making it again deletes every route through it, so the plan shows them going and coming back (R-28).
- **Order.** Members go in before their group, groups before routes through them, and come out the other way round. Taking a member out of the config takes it out of its group first.
- **Follows its interface.** The kernel deletes a nexthop on an interface that goes down or away, or loses carrier with its admin state still up, and takes it out of every group, measured on 6.18.60 for admin down and for deletion and on 6.18.58 for carrier loss, and deletes a route through a single one. With no carrier it also refuses to make one there (`Carrier for nexthop device is down`), so a pass plans nothing for it, says `no-carrier`, and is not held up (A-1300). When the interface or its carrier returns, the nexthop goes back, into its groups, and the routes through it come back, with no commit, as routes do.
- **Defaults are written.** A resilient group needs its buckets: the kernel refuses one without, so 128 is always sent, with the timers.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | name | Flintwall store | MVP | yes | Routes and groups name it. A rename keeps the id |
| nexthop-id | auto, 1-4294967295 | auto | nhid | `NHA_ID` | MVP | recreate | `auto` takes one from 1000 up, once, and keeps it for the row's life. A different id is a new object. Another enabled row with the same number is refused (E-NH-ID), and a number of 1000 or more, inside the range handed out, is warned (W-NH-ID) |
| gateway | IP | unset | gateway | `NHA_GATEWAY` | MVP | yes | Has to be reachable from an address on the box, or the kernel refuses it, "Nexthop has invalid gateway", unless `onlink` |
| interface | interface name | unset | interface | `NHA_OIF` | MVP | yes | Alone, an interface nexthop, scope host on IPv4 and link on IPv6 |
| onlink | yes, no | no | - | `RTNH_F_ONLINK` in `nhm_flags` | MVP | yes | Needs a gateway and an interface |
| blackhole | yes, no | no | blackhole | `NHA_BLACKHOLE` | MVP | yes | Takes no gateway or interface. The kernel puts it on the loopback, so it needs `lo` up, which it always is here |
| fdb | yes, no | no | - | `NHA_FDB` | MVP | recreate | For bridge and VXLAN forwarding entries. A gateway and nothing else, and only in an fdb group. A route can't use one |
| family | auto, ipv4, ipv6 | auto | - | `nhm_family` | MVP | recreate | `auto` is the gateway's, or IPv4 with none. An IPv6 route only takes an IPv6 nexthop, measured on 6.18.60, and an IPv4 route takes either |
| protocol | static, or 1-255 | static | - | `nhm_protocol` | MVP | yes | static is 4, as Flintwall's routes have |
| group | list of `/routing/nexthop` names | unset | group | `NHA_GROUP` | MVP | yes | Members with no group of their own: the kernel has no groups of groups. Each member once. A blackhole only alone. The two families can mix, measured on 6.18.60, which only an IPv4 route can use |
| weight | list of ints, 1-65535, one per member | unset | weight | `nexthop_grp` `weight` and `weight_high` | MVP | yes | 1 each if unset. 65535 is the most the kernel takes, measured on 6.18.60 |
| group-type | mpath, resilient | mpath | type | `NHA_GROUP_TYPE` | MVP | recreate | mpath hashes each flow by the multipath hash policy in `/ip/settings`. resilient keeps a bucket table, so a member coming or going moves only its own flows |
| buckets | int, 1-65535 | 128 | buckets | `NHA_RES_GROUP_BUCKETS` | MVP | recreate | Resilient only. Always sent, as the kernel refuses a resilient group without, and can't change them in place |
| idle-timer | duration | 2m | idle-timer | `NHA_RES_GROUP_IDLE_TIMER`, in clock ticks | MVP | yes | Resilient only. A bucket idle this long can move to another member |
| unbalanced-timer | duration | 0s | unbalanced-timer | `NHA_RES_GROUP_UNBALANCED_TIMER`, in clock ticks | MVP | yes | Resilient only. Unbalanced this long, buckets move whether idle or not. 0 never forces it |
| hw-stats | yes, no | no | - | `NHA_HW_STATS_ENABLE` | MVP | yes | Groups only. Drivers that offload routes count each member's packets too. None here does, so `hw-stats-used` stays no |
| comment | string | unset | comment | Flintwall store | MVP | yes | |
| disabled | yes, no | no | disabled | Takes it out of the kernel | MVP | flap | Which takes its routes with it, and its place in groups |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| id | `NHA_ID` | nhid | MVP | |
| installed | `RTM_GETNEXTHOP` | - | MVP | The kernel has it as the row says |
| inactive-reason | reconciler, `RTM_GETNEXTHOP` | - | MVP | `disabled`, `interface-missing`, `interface-down`, `no-carrier`, `gateway-unreachable`, `member-missing`, `apply-error: <the kernel's words>` |
| kind | `RTM_GETNEXTHOP` | - | MVP | gateway, interface, blackhole, fdb or group |
| kernel-scope | `nhm_scope` | - | MVP | |
| kernel-protocol | `nhm_protocol` | - | MVP | |
| flags | `nhm_flags` | - | MVP | dead, linkdown, onlink, offload, trap |
| members | `NHA_GROUP` | - | MVP | Each by name and id, with its weight, as the kernel has them |
| member-packets | `NHA_GROUP_STATS` | - | MVP | Packets each member has sent, from the kernel's own count |
| resilient-buckets, resilient-idle-timer, resilient-unbalanced-timer | `NHA_RES_GROUP` | - | MVP | |
| unbalanced-time | `NHA_RES_GROUP_UNBALANCED_TIME` | - | MVP | How long the group has been unbalanced |
| hw-stats-used | `NHA_HW_STATS_USED` | - | MVP | |
| used-by | references | - | MVP | Routes and groups naming it |

### Actions
| Action | What it does | Tier |
|---|---|---|

### Validation
- Error: a group with a gateway, interface or blackhole as well, or a nexthop with none of the four, or a blackhole with a gateway or interface (E-NH-KIND).
- Error: a group's member that's a group, or itself, a member twice, or a blackhole beside another member (E-NH-MEMBER).
- Error: an fdb nexthop with an interface or no gateway, an fdb group with a member that isn't, or one in a group that isn't (E-NH-FDB).
- Error: `weight` not one per member (E-NH-WEIGHT), and a group setting on a single nexthop, or a resilient one on an mpath group (E-NH-GROUP).
- Error: `family` that isn't the gateway's (E-NH-FAMILY), `onlink` without a gateway and an interface (E-NH-ONLINK), an IPv4-mapped gateway, or a link-local one with no interface (E-NH-GW).
- Warning: an interface no row defines (W-NH-IFACE).
- Error: another enabled row with the same `nexthop-id` (E-NH-ID). Warning: a `nexthop-id` inside the range handed out from (W-NH-ID).
- Warning: a gateway no address on the interface has in its network, with no `onlink` and not an IPv6 link-local address (W-NH-RESOLVE). The kernel refuses such a gateway, so the nexthop is not written: it shows `gateway-unreachable` and goes in when the address does. A gateway the kernel reaches through an on-link route of its own, one with no gateway and no address of the box behind it (a static `192.0.2.0/24 dev <port>`), is reachable too: the reconciler asks the kernel with one route get for each gateway no address holds, so the warning here, which reads the configuration only, can be given for a nexthop that goes in.
- Error: removing one a route or a group names, as for any reference.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| `encap` | ip-nexthop(8) | MPLS and lightweight tunnels are not planned, as on routes |
| `master`, `groups` | ip-nexthop(8) | Filters for a dump, not settings |
| Resilient buckets one at a time, `ip nexthop bucket` | ip-nexthop(8) | The kernel moves them by the timers. Each bucket's member and idle time could be status, Later |

---

## /ip/route

Static IPv4 routes, plus the view of the kernel's IPv4 routes across all origins. IPv6's are in [/ipv6/route](#ipv6route), with the same settings but for the ones of one family. The table is the destination's family: a kernel IPv4 route through an IPv6 next hop (RFC 5549, learnt by BGP) is in this view. A static route's gateway is its own family's (E-ROUTE-GW). Until schema version 8 both families were in one table, `/ip/route` or `/ipv6/route`; an upgrade moved each row to its family's table with its id (A-5217).

**Backend:** netlink `RTM_NEWROUTE`, `RTM_DELROUTE`, `RTM_GETROUTE` for `AF_INET`; BIRD `show route all` for candidates that are not in the kernel.

### Behaviour

- **All route types are normal rows.** A blackhole and an interface route have the same lifecycle, status and fields as a gateway route. `type` selects `RTN_*`.
- **One view per family.** `/ip/route` lists IPv4 config rows and dynamic rows together, and `/ipv6/route` IPv6's. Connected, static, BGP, OSPF, PPP, DHCP, SLAAC and addon routes all show `origin`, `active` and, when inactive, `inactive-reason`. Rows are matched from three sources: config, `RTM_GETROUTE` for every table with `rtm_protocol` giving origin, and BIRD for candidates that lost selection.
- **A route with a missing interface** stays in config, shows `active=no` and `inactive-reason=interface-missing`, and is reinstalled when the interface returns, as defined in the shared model. This applies to gateway routes through the interface and to address-less tunnel routes such as `dst-address=198.51.100.8/29 gateway=tun0 pref-src=192.0.2.1`.
- **`pref-src` needs a live local address.** The kernel refuses a route whose source is not a local address, and on IPv6 one that's still tentative. The route waits with `inactive-reason=pref-src-not-local` and installs when the address appears, or duplicate detection finishes. So the reconcile order is addresses first.
- **A source that follows a delegated prefix.** `pref-src=<interface>@<pool>` names the one address on that interface with `from-pool` set to that pool. When the prefix changes, the route is replaced in place with the new address as its source, with no commit, as soon as the new address is usable. Until the pool has a prefix, the route waits with `inactive-reason=pref-src-waiting-for-pool`. Connections already using the old source carry on while it lasts, as the old address is deprecated, not removed (A-104).
- **ECMP.** A list in `gateway` is one `RTA_MULTIPATH` route. Separate rows with the same table, destination and distance are merged into one kernel route with one next hop per row, whichever way they are written, because the kernel key allows only one. BGP multipath uses BIRD `merge paths`.
- **Checks.** A route with `check` or `check-gateway` is withdrawn from the kernel while the check is down. See the shared model for the fallback order.
- **Flushing on withdrawal.** By default (`flush-on-withdraw`, A-1302), a withdrawal by a check also ends the connections source-NATed by a `source-nat` rule to the failed interface's own addresses (with `yes` set by hand, masqueraded ones too), read from the kernel at the time, so a DHCP or PPP address counts (A-753). Connections NATed to a block address keep their mapping and move to the backup with BGP. Without the flush, a connection source-NATed to a fixed address of the dead WAN would leave by the next one with that address. The same flush runs once when the route's link goes away with no check to withdraw it: the carrier lost (the kernel keeps the route and marks it dead) or the interface taken down (the kernel takes the route), until the route is usable again (A-5584). A withdrawal by BGP or any other cause is not a flush: flush-on-withdraw is for checks and for a lost link only.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| dst-address | IPv4 prefix | required | dst-address | `RTA_DST`, `rtm_dst_len` | MVP | flap | A destination of the other family is refused: it belongs in the other table. Editing removes and re-adds |
| gateway | list of: IP, interface, or `IP%interface` | required for `type=unicast` | gateway | `RTA_GATEWAY`, `RTA_OIF`; `RTA_MULTIPATH` if more than one | MVP | yes | Replaced in place with `NLM_F_REPLACE`. An IPv6 link-local gateway needs `%interface` |
| type | unicast, blackhole, unreachable, prohibit | unicast | blackhole | `rtm_type` `RTN_*` | MVP | flap | A route of one of these types must not set `gateway` |
| distance | int, 1-255 | 1 | distance | `RTA_PRIORITY` = distance * 1000 + rank | MVP | flap | The metric is the kernel's key, so this is delete and add |
| routing-table | `/routing/table` name, or main, local, default | main | routing-table | `RTA_TABLE` | MVP | flap | |
| vrf | `/routing/vrf` name | unset | vrf-interface | `RTA_TABLE` of the VRF's table | MVP | flap | Shorthand. Error if it disagrees with `routing-table`. Only `main` is taken until VRFs exist (A-42) |
| ha-role | any, active, standby | any | - | Control plane | MVP | yes | On an HA pair, `active` and `standby` routes are installed on that role only, and shown as `held: ha-role` otherwise. For WireGuard's `pref-src=<VIP>`, which the kernel only takes once the VIP is local, and a standby's default route via a LAN VIP. A role change reconciles the routes at once. Off a pair, or with HA disabled, it's ignored. Rows with one table, destination and distance are one kernel route and have to agree on this (E-ROUTE-MERGE), so a standby's default route beside the active's takes another distance |
| pref-src | local IP, or `<interface>@<pool>` | unset | pref-src | `RTA_PREFSRC` | MVP | yes | Family must match. Essential on address-less tunnels. `<interface>@<pool>`, such as `lo0@isp`, is that interface's address taken from that `/ipv6/pool`, and follows it when the prefix changes (A-106) |
| scope | int, 0-255 | 30 | scope | Flintwall resolver | MVP | yes | Recursion rank. Not `rtm_scope` |
| target-scope | int, 0-255 | 10 | target-scope | Flintwall resolver | MVP | yes | Maximum scope a route may have to resolve this route's gateway |
| kernel-scope | auto, global, site, link, host, or 0-255 | auto | - | `rtm_scope` | MVP | flap | Auto: link for a gateway-less route, otherwise global. BIRD notes kernel treats anything below link as global |
| onlink | yes, no | no | - | `RTNH_F_ONLINK` | MVP | yes | Gateway treated as attached with no covering prefix. Needs an interface |
| mtu | int, 68-65535 bytes | unset | - | `RTAX_MTU` | MVP | yes | |
| mtu-lock | yes, no | no | - | `RTAX_LOCK` bit for MTU | MVP | yes | Stops PMTU discovery changing it |
| advmss | int, 64-65535 bytes | unset | - | `RTAX_ADVMSS` | MVP | yes | Local TCP only. Forwarded traffic MSS clamping is in `/firewall/mangle` |
| weight | list of ints, 1-256, one per gateway | unset | - | `rtnh_hops` = weight - 1 | MVP | yes | ECMP share. 1 each if unset |
| check-gateway | none, icmp, arp, bfd | none | check-gateway | Implicit `/routing/check`, target is the gateway as written (A-43) | MVP | yes | `icmp` is MVP: 10 s interval, fail after 2, recover after 1 (design, in line with common practice). Down until its first answer. It probes the route's gateway as written, so a recursive route's gateway is probed at its own address and not at the immediate one it resolves to (A-43). `arp` and `bfd` are Later: `NTF_USE` with neighbour state, and `/routing/bfd` session state, and refused until then (A-42). Refused on an interface gateway, which has no address to test |
| check | `/routing/check` name | unset | - | Flintwall route activation | MVP | yes | Explicit probe. More capable than `check-gateway`. A blackhole, unreachable or prohibit route, which has no gateway, follows it as a whole: out of the kernel while it is down (A-5483) |
| check-mode | all, any | all | - | Flintwall route activation | MVP | yes | Used with a list of checks |
| if-all-checks-down | withdraw, keep | withdraw | - | Reconciler | MVP | yes | With `keep`, a route whose check is down stays in while no route to the same destination in the same table is in, so the box keeps a way out when the probes' targets fail rather than the links, as when every uplink's targets are in one provider's network. `withdraw` is fail-closed. A kept route raises the alarm `all-checks-down:<route>` (A-1310) |
| flush-on-withdraw | yes, no | yes | - | conntrack netlink `IPCTNL_MSG_CT_DELETE` | MVP | yes | When a check withdraws the route, connections NATed to an own address, of the route's family, of an interface the kernel's route went by are ended (IPv4 and IPv6 alike, each route by its own check). Left unset here and on the check, the default (A-1302): only flows a `source-nat` rule translated to such an address, as a flow keeps the translation its first packet got and would leave by the next WAN with the dead one's address (measured); masquerade is the kernel's, which drops its own mapping when the way out changes. Set to `yes` by hand, every connection NATed to those addresses, masquerade too (A-753). `no`: none. Never those NATed to an address in a BGP-announced block or an interface's `routed-prefix`, nor any address not held on the interface, such as a block announced over every WAN, which fail over as they are, nor the box's own connections. Set here, it beats the check's own. A `source-nat` not tied to its interface is warned of (W-FW-70). A route by a `nexthop-group` has no interface of its own to flush for |
| hoplimit | int, 1-255 | unset | - | `RTAX_HOPLIMIT` | MVP | yes | |
| window | int, 1-2147483647 bytes | unset | - | `RTAX_WINDOW` | MVP | yes | Local TCP |
| cwnd | int, 1-2147483647 | unset | - | `RTAX_CWND` | MVP | yes | Needs a lock to have effect |
| initcwnd | int, 1-2147483647 | unset | - | `RTAX_INITCWND` | MVP | yes | Local TCP |
| initrwnd | int, 1-2147483647 | unset | - | `RTAX_INITRWND` | MVP | yes | Local TCP |
| ssthresh | int, 1-2147483647 | unset | - | `RTAX_SSTHRESH` | MVP | yes | Local TCP |
| rtt | duration | unset | - | `RTAX_RTT` | MVP | yes | Local TCP |
| rttvar | duration | unset | - | `RTAX_RTTVAR` | MVP | yes | Local TCP |
| rto-min | duration | unset | - | `RTAX_RTO_MIN` | MVP | yes | Local TCP |
| reordering | int, 1-2147483647 | unset | - | `RTAX_REORDERING` | MVP | yes | Local TCP |
| quickack | yes, no | unset | - | `RTAX_QUICKACK` | MVP | yes | Local TCP |
| congctl | string | unset | - | `RTAX_CC_ALGO` | MVP | yes | Local TCP |
| fastopen-no-cookie | yes, no | unset | - | `RTAX_FASTOPEN_NO_COOKIE` | MVP | yes | Local TCP |
| ecn | yes, no | unset | - | `RTAX_FEATURES` ecn | MVP | yes | Local TCP |
| realm | int, or src/dst | unset | - | `RTA_FLOW` | MVP | yes | Traffic classification. Each half is 0 to 65535 (E-ROUTE-REALM) |
| tos | int, 0-255 | 0 | - | `rtm_tos` | MVP | flap | Part of the kernel key |
| nexthop-group | `/routing/nexthop` name | unset | - | `RTA_NH_ID` | MVP | yes | In place of `gateway`, `weight`, `onlink` and `check-gateway`, and only on a unicast route: a blackhole nexthop does what a blackhole route does. The kernel takes an IPv4 or IPv6 nexthop for an IPv4 route and only IPv6 for an IPv6 one, measured on 6.18.60 (E-ROUTE-NH). A change to the nexthop changes the route with nothing written to it. `check` still withdraws the route while it is down. The kernel deletes the route when it deletes the nexthop, so it comes back with it (A-203) |
| comment | string | unset | comment | Flintwall store | MVP | yes | |
| disabled | yes, no | no | disabled | Removes it from the kernel | MVP | flap | Stays in config |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| origin | `rtm_protocol` | connect, static, bgp, ospf, dhcp, slaac | MVP | Table in the shared model. Also `ppp`, `addon:<name>`, `managed` for what the return path and checks keep, `boot` for the management port's defaults the boot set (`management-from=boot`), and `external` |
| dynamic | origin is not `static` | dynamic | MVP | |
| active | Selected in the kernel, as the lowest metric for its key | active | MVP | |
| installed | Present in `RTM_GETROUTE` | - | MVP | A route can be installed and not active, like a higher-metric default |
| inactive-reason | Reconciler, BIRD, `rtnh_flags` | inactive | MVP | `disabled`, `interface-missing`, `interface-down`, `no-carrier`, `gateway-unresolved`, `recursion-limit`, `pref-src-not-local`, `pref-src-waiting-for-pool`, `check-failed`, `not-best`, `filtered`, `higher-metric`, `boot-route` (the boot's management default is ahead of it: see `/ip/settings management-from`), `apply-error: <errno>` |
| table | `RTA_TABLE` | routing-table | MVP | Name |
| distance | Metric, or BIRD | distance | MVP | |
| metric | `RTA_PRIORITY` | - | MVP | Actual kernel value |
| immediate-gw | `RTA_GATEWAY`, or the resolver | immediate-gw | MVP | |
| immediate-interface | `RTA_OIF` | - | MVP | |
| local-address | `RTA_PREFSRC` | local-address | MVP | |
| recursion-chain | Resolver | - | MVP | List of routes used in resolution |
| kernel-scope | `rtm_scope` | - | MVP | |
| hop-interfaces | `RTA_OIF` of each hop, `RTA_MULTIPATH` | - | MVP | The interface of every next hop, each once, in the kernel's order; what a trigger's `via-interface` checks. `immediate-interface` stays the first hop's |
| next-hops | `RTA_MULTIPATH` | - | MVP | With weight and flags each. A row whose route the kernel holds as one with other rows (the same table, destination and metric) shows its own hops here, and `immediate-gw`, `immediate-interface`, `hop-interfaces` and `ecmp` are of them too (A-5390) |
| shared-next-hops | `RTA_MULTIPATH`, less the row's own hops | - | MVP | The other rows' hops in the same kernel route, so the row says traffic is spread across them; empty when the route is the row's alone (A-5391) |
| ecmp | More than one next hop | ecmp | MVP | |
| flags | `rtnh_flags` | - | MVP | dead, onlink, linkdown, offload (`RTNH_F_*`) |
| check-state | `/routing/check` | - | MVP | up, down, or none |
| check-latency | `/routing/check` | - | MVP | |
| check-detail | `/routing/check` | - | MVP | Why the check is in its state: its `quorum` line and each failing target with several targets, its last error while it is down with one. `inactive-reason` stays `check-failed` (A-5172) |
| flushed-connections | Flintwall | - | MVP | With `flush-on-withdraw`: how many connections the last withdrawal ended |
| last-flush | Flintwall | - | MVP | With `flush-on-withdraw`: when, for which addresses, and any error, of the last run that finished. The withdrawal is in the reconciler's log too |
| flush-state | Flintwall | - | MVP | With `flush-on-withdraw`: `none`, `running`, `running, another queued`, `done` or `failed`. The flush runs after the commit that withdrew the route, not in it, one run per route at a time; a withdrawal during a run gets a run of its own after it, and further ones join that one (A-1215). A failed run, or one that ran out of its 60 s, is also the alarm `flush-failed:<route key>`, until a later run for the route succeeds |
| flush-progress | Flintwall | - | MVP | While a run goes: connections looked at of those the kernel listed, and how many were ended |
| bird-attributes | `show route all` | - | MVP | For BGP and OSPF: AS path, local-pref, MED, communities, next hop, peer. Text in v3.2.4 uses filter attribute names |
| bgp-peer | BIRD `proto` | - | MVP | |
| ospf-metric1, ospf-metric2, ospf-tag, ospf-router-id | `show route all` | - | MVP | |
| age | BIRD `since` | - | MVP | Only for BIRD routes. The kernel keeps no such time |
| owner | Flintwall store | - | MVP | What produced the route: `static` for a row of the configuration (it was the row's own id, A-5440), or for a published route the name of what published it (A-5261) |

### Actions
| Action | What it does | Tier |
|---|---|---|
| lookup | Runs `RTM_GETROUTE` for a destination, with optional source, mark, interface and uid, and returns the route and rule used | MVP |
| explain | Shows why a route is not active, with its recursion chain and candidate routes | MVP |
| reapply | Reinstalls this row | MVP |
| flush-external | Removes `external` routes from one table | Later |

### Validation
- Error: `tos` with either of ECN's two bits set, which the kernel refuses as an invalid DS field (E-ROUTE-TOS).
- Error: `type` other than `unicast` with a `gateway`.
- Error: `type=unicast` with no `gateway` or `nexthop-group`.
- Error: `pref-src` family differs from `dst-address`.
- Error: `pref-src=<interface>@<pool>` with no address on that interface from that pool, or more than one, or on an IPv4 route.
- Error: a gateway of mixed families in one list.
- Error: `check-gateway` on a route with only an interface gateway.
- Error: `onlink` with no interface in the gateway.
- Error: `weight` list length different from `gateway`.
- Error: `nexthop-group` with `gateway`, `weight`, `onlink` or `check-gateway`, on a type other than unicast, naming an fdb nexthop, or on an IPv6 route naming a nexthop with IPv4 in it (E-ROUTE-NH).
- **E-VIEW-CHANGING** (409, a read of the route view, not a setting): the kernel's table kept changing under the read, or the read took longer than its 15 seconds, so no consistent list was made. The view says so and does not show a list the kernel flagged as inconsistent; try again, or narrow it with `dst-address` and `table` (a read for one table asks the kernel for that table alone). A second read while one the view gave up on is still finishing gets the same code at once. Measured in the lab with a million routes under full churn: see A-2852.
- Error: `distance` 0, reserved for connected.
- Error: `routing-table` or `check` naming nothing.
- Warning: no route with a `scope` at or below `target-scope` resolves `gateway` now. The route waits with `gateway-unresolved`.
- Warning: `pref-src` not currently a local address. The route will wait.
- Warning: a static default route in `main` below a BGP distance, hiding the BGP default. From M11, with BGP.
- Warning: `advmss` or a TCP tuning value set for forwarded traffic; these only affect local TCP.
- Warning: `flush-on-withdraw=yes` set by hand with no `check` and no `check-gateway`, as nothing withdraws the route (W-ROUTE-FLUSH). The default doesn't warn.
- Warning: a blackhole for a prefix that overlaps a connected network.
- **W-MGMT-1:** a default route out of an interface in a zone that grants management, with `check` or `check-gateway`, that is the only enabled default of its family in its table, and `if-all-checks-down=withdraw`. While the check is down a management client beyond the gateway has no route back to the box. `this default route leaves by {interface}, in zone {zone}, which grants management, and has a check, and it is the only {family} default in its table: while the check is down a management client beyond the gateway has no route back to this box. Add a second default route, or set if-all-checks-down=keep on this one`
- A destination of the other family is refused by the field's type: it belongs in `/ipv6/route`. E-ROUTE-V4 and E-ROUTE-V6, a setting of the other family on a route of one table, are retired: each table has only its own family's settings (A-5217).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Raw `metric` | ip-route(8) | Derived from distance, so ownership of the kernel key cannot be broken |
| `throw` | ip-route(8) | It makes a lookup fall through and defeats fail-closed tables |
| `local`, `broadcast`, `multicast`, `anycast`, `nat` types | ip-route(8) | Kernel-managed, unimplemented or obsolete. `nat` is unsupported since Linux 2.6 |
| `encap`, `as to`, `ttl-propagate` | ip-route(8) | MPLS and lightweight tunnels are not planned |
| `pervasive` | ip-route(8) | Named in the man page without a description, and only relevant to some tunnels |
| `suppress-hw-offload` | Router route properties | Hardware offload is not part of an x86_64 software router |
| Route flags for protocols not planned | Router route flags | Only for RIP, IS-IS, VPN and modem origins. See the last section |

## /ipv6/route

Static IPv6 routes, plus the view of the kernel's IPv6 routes across all origins. Everything [/ip/route](#iproute) says of behaviour, status, actions and validation holds here too, for IPv6; what is IPv6's own is below.

**Backend:** netlink `RTM_NEWROUTE`, `RTM_DELROUTE`, `RTM_GETROUTE` for `AF_INET6`; BIRD `show route all`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| dst-address | IPv6 prefix | required | dst-address | `RTA_DST`, `rtm_dst_len` | MVP | flap | A destination of the other family is refused: it belongs in the other table. Editing removes and re-adds |
| gateway | list of: IP, interface, or `IP%interface` | required for `type=unicast` | gateway | `RTA_GATEWAY`, `RTA_OIF`; `RTA_MULTIPATH` if more than one | MVP | yes | Replaced in place with `NLM_F_REPLACE`. An IPv6 link-local gateway needs `%interface` |
| type | unicast, blackhole, unreachable, prohibit | unicast | blackhole | `rtm_type` `RTN_*` | MVP | flap | A route of one of these types must not set `gateway` |
| distance | int, 1-255 | 1 | distance | `RTA_PRIORITY` = distance * 1000 + rank | MVP | flap | The metric is the kernel's key, so this is delete and add |
| routing-table | `/routing/table` name, or main, local, default | main | routing-table | `RTA_TABLE` | MVP | flap | |
| vrf | `/routing/vrf` name | unset | vrf-interface | `RTA_TABLE` of the VRF's table | MVP | flap | Shorthand. Error if it disagrees with `routing-table`. Only `main` is taken until VRFs exist (A-42) |
| ha-role | any, active, standby | any | - | Control plane | MVP | yes | On an HA pair, `active` and `standby` routes are installed on that role only, and shown as `held: ha-role` otherwise. For WireGuard's `pref-src=<VIP>`, which the kernel only takes once the VIP is local, and a standby's default route via a LAN VIP. A role change reconciles the routes at once. Off a pair, or with HA disabled, it's ignored. Rows with one table, destination and distance are one kernel route and have to agree on this (E-ROUTE-MERGE), so a standby's default route beside the active's takes another distance |
| pref-src | local IP, or `<interface>@<pool>` | unset | pref-src | `RTA_PREFSRC` | MVP | yes | Family must match. Essential on address-less tunnels. `<interface>@<pool>`, such as `lo0@isp`, is that interface's address taken from that `/ipv6/pool`, and follows it when the prefix changes (A-106) |
| scope | int, 0-255 | 30 | scope | Flintwall resolver | MVP | yes | Recursion rank. Not `rtm_scope` |
| target-scope | int, 0-255 | 10 | target-scope | Flintwall resolver | MVP | yes | Maximum scope a route may have to resolve this route's gateway |
| onlink | yes, no | no | - | `RTNH_F_ONLINK` | MVP | yes | Gateway treated as attached with no covering prefix. Needs an interface |
| mtu | int, 68-65535 bytes | unset | - | `RTAX_MTU` | MVP | yes | |
| mtu-lock | yes, no | no | - | `RTAX_LOCK` bit for MTU | MVP | yes | Stops PMTU discovery changing it |
| advmss | int, 64-65535 bytes | unset | - | `RTAX_ADVMSS` | MVP | yes | Local TCP only. Forwarded traffic MSS clamping is in `/firewall/mangle` |
| weight | list of ints, 1-256, one per gateway | unset | - | `rtnh_hops` = weight - 1 | MVP | yes | ECMP share. 1 each if unset |
| check-gateway | none, icmp, arp, bfd | none | check-gateway | Implicit `/routing/check`, target is the gateway as written (A-43) | MVP | yes | `icmp` is MVP: 10 s interval, fail after 2, recover after 1 (design, in line with common practice). Down until its first answer. It probes the route's gateway as written, so a recursive route's gateway is probed at its own address and not at the immediate one it resolves to (A-43). `arp` and `bfd` are Later: `NTF_USE` with neighbour state, and `/routing/bfd` session state, and refused until then (A-42). Refused on an interface gateway, which has no address to test |
| check | `/routing/check` name | unset | - | Flintwall route activation | MVP | yes | Explicit probe. More capable than `check-gateway`. A blackhole, unreachable or prohibit route, which has no gateway, follows it as a whole: out of the kernel while it is down (A-5483) |
| check-mode | all, any | all | - | Flintwall route activation | MVP | yes | Used with a list of checks |
| if-all-checks-down | withdraw, keep | withdraw | - | Reconciler | MVP | yes | With `keep`, a route whose check is down stays in while no route to the same destination in the same table is in, so the box keeps a way out when the probes' targets fail rather than the links, as when every uplink's targets are in one provider's network. `withdraw` is fail-closed. A kept route raises the alarm `all-checks-down:<route>` (A-1310) |
| flush-on-withdraw | yes, no | yes | - | conntrack netlink `IPCTNL_MSG_CT_DELETE` | MVP | yes | When a check withdraws the route, connections NATed to an own address, of the route's family, of an interface the kernel's route went by are ended (IPv4 and IPv6 alike, each route by its own check). Left unset here and on the check, the default (A-1302): only flows a `source-nat` rule translated to such an address, as a flow keeps the translation its first packet got and would leave by the next WAN with the dead one's address (measured); masquerade is the kernel's, which drops its own mapping when the way out changes. Set to `yes` by hand, every connection NATed to those addresses, masquerade too (A-753). `no`: none. Never those NATed to an address in a BGP-announced block or an interface's `routed-prefix`, nor any address not held on the interface, such as a block announced over every WAN, which fail over as they are, nor the box's own connections. Set here, it beats the check's own. A `source-nat` not tied to its interface is warned of (W-FW-70). A route by a `nexthop-group` has no interface of its own to flush for |
| hoplimit | int, 1-255 | unset | - | `RTAX_HOPLIMIT` | MVP | yes | |
| window | int, 1-2147483647 bytes | unset | - | `RTAX_WINDOW` | MVP | yes | Local TCP |
| cwnd | int, 1-2147483647 | unset | - | `RTAX_CWND` | MVP | yes | Needs a lock to have effect |
| initcwnd | int, 1-2147483647 | unset | - | `RTAX_INITCWND` | MVP | yes | Local TCP |
| initrwnd | int, 1-2147483647 | unset | - | `RTAX_INITRWND` | MVP | yes | Local TCP |
| ssthresh | int, 1-2147483647 | unset | - | `RTAX_SSTHRESH` | MVP | yes | Local TCP |
| rtt | duration | unset | - | `RTAX_RTT` | MVP | yes | Local TCP |
| rttvar | duration | unset | - | `RTAX_RTTVAR` | MVP | yes | Local TCP |
| rto-min | duration | unset | - | `RTAX_RTO_MIN` | MVP | yes | Local TCP |
| reordering | int, 1-2147483647 | unset | - | `RTAX_REORDERING` | MVP | yes | Local TCP |
| quickack | yes, no | unset | - | `RTAX_QUICKACK` | MVP | yes | Local TCP |
| congctl | string | unset | - | `RTAX_CC_ALGO` | MVP | yes | Local TCP |
| fastopen-no-cookie | yes, no | unset | - | `RTAX_FASTOPEN_NO_COOKIE` | MVP | yes | Local TCP |
| ecn | yes, no | unset | - | `RTAX_FEATURES` ecn | MVP | yes | Local TCP |
| src-address | IPv6 prefix | unset | - | `RTA_SRC` | MVP | flap | Source-specific routing. Part of the kernel's key, and it shadows a route to the same destination with none, as measured: see W-ROUTE-SHADOW |
| route-pref | low, medium, high | medium | - | `RTA_PREF` | MVP | flap | RFC 4191 |
| expires | duration | unset | - | `RTA_EXPIRES` | MVP | flap | Once the kernel removes it, the next pass puts it back with its expiry again, while the row is there (A-192) |
| nexthop-group | `/routing/nexthop` name | unset | - | `RTA_NH_ID` | MVP | yes | In place of `gateway`, `weight`, `onlink` and `check-gateway`, and only on a unicast route: a blackhole nexthop does what a blackhole route does. The kernel takes an IPv4 or IPv6 nexthop for an IPv4 route and only IPv6 for an IPv6 one, measured on 6.18.60 (E-ROUTE-NH). A change to the nexthop changes the route with nothing written to it. `check` still withdraws the route while it is down. The kernel deletes the route when it deletes the nexthop, so it comes back with it (A-203) |
| comment | string | unset | comment | Flintwall store | MVP | yes | |
| disabled | yes, no | no | disabled | Removes it from the kernel | MVP | flap | Stays in config |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| origin | `rtm_protocol` | connect, static, bgp, ospf, dhcp, slaac | MVP | Table in the shared model. Also `ppp`, `addon:<name>`, `managed` for what the return path and checks keep, `boot` for the management port's defaults the boot set (`management-from=boot`), and `external` |
| dynamic | origin is not `static` | dynamic | MVP | |
| active | Selected in the kernel, as the lowest metric for its key | active | MVP | |
| installed | Present in `RTM_GETROUTE` | - | MVP | A route can be installed and not active, like a higher-metric default |
| inactive-reason | Reconciler, BIRD, `rtnh_flags` | inactive | MVP | `disabled`, `interface-missing`, `interface-down`, `no-carrier`, `gateway-unresolved`, `recursion-limit`, `pref-src-not-local`, `pref-src-waiting-for-pool`, `check-failed`, `not-best`, `filtered`, `higher-metric`, `boot-route` (the boot's management default is ahead of it: see `/ip/settings management-from`), `apply-error: <errno>` |
| table | `RTA_TABLE` | routing-table | MVP | Name |
| distance | Metric, or BIRD | distance | MVP | |
| metric | `RTA_PRIORITY` | - | MVP | Actual kernel value |
| immediate-gw | `RTA_GATEWAY`, or the resolver | immediate-gw | MVP | |
| immediate-interface | `RTA_OIF` | - | MVP | |
| local-address | `RTA_PREFSRC` | local-address | MVP | |
| recursion-chain | Resolver | - | MVP | List of routes used in resolution |
| kernel-scope | `rtm_scope` | - | MVP | |
| hop-interfaces | `RTA_OIF` of each hop, `RTA_MULTIPATH` | - | MVP | The interface of every next hop, each once, in the kernel's order; what a trigger's `via-interface` checks. `immediate-interface` stays the first hop's |
| next-hops | `RTA_MULTIPATH` | - | MVP | With weight and flags each. A row whose route the kernel holds as one with other rows (the same table, destination and metric) shows its own hops here, and `immediate-gw`, `immediate-interface`, `hop-interfaces` and `ecmp` are of them too (A-5390) |
| shared-next-hops | `RTA_MULTIPATH`, less the row's own hops | - | MVP | The other rows' hops in the same kernel route, so the row says traffic is spread across them; empty when the route is the row's alone (A-5391) |
| ecmp | More than one next hop | ecmp | MVP | |
| flags | `rtnh_flags` | - | MVP | dead, onlink, linkdown, offload (`RTNH_F_*`) |
| check-state | `/routing/check` | - | MVP | up, down, or none |
| check-latency | `/routing/check` | - | MVP | |
| check-detail | `/routing/check` | - | MVP | Why the check is in its state: its `quorum` line and each failing target with several targets, its last error while it is down with one. `inactive-reason` stays `check-failed` (A-5172) |
| flushed-connections | Flintwall | - | MVP | With `flush-on-withdraw`: how many connections the last withdrawal ended |
| last-flush | Flintwall | - | MVP | With `flush-on-withdraw`: when, for which addresses, and any error, of the last run that finished. The withdrawal is in the reconciler's log too |
| flush-state | Flintwall | - | MVP | With `flush-on-withdraw`: `none`, `running`, `running, another queued`, `done` or `failed`. The flush runs after the commit that withdrew the route, not in it, one run per route at a time; a withdrawal during a run gets a run of its own after it, and further ones join that one (A-1215). A failed run, or one that ran out of its 60 s, is also the alarm `flush-failed:<route key>`, until a later run for the route succeeds |
| flush-progress | Flintwall | - | MVP | While a run goes: connections looked at of those the kernel listed, and how many were ended |
| bird-attributes | `show route all` | - | MVP | For BGP and OSPF: AS path, local-pref, MED, communities, next hop, peer. Text in v3.2.4 uses filter attribute names |
| bgp-peer | BIRD `proto` | - | MVP | |
| ospf-metric1, ospf-metric2, ospf-tag, ospf-router-id | `show route all` | - | MVP | |
| age | BIRD `since` | - | MVP | Only for BIRD routes. The kernel keeps no such time |
| owner | Flintwall store | - | MVP | What produced the route: `static` for a row of the configuration (it was the row's own id, A-5440), or for a published route the name of what published it (A-5261) |

### Actions
| Action | What it does | Tier |
|---|---|---|
| lookup | Runs `RTM_GETROUTE` for a destination, with optional source, mark, interface and uid, and returns the route and rule used | MVP |
| explain | Shows why a route is not active, with its recursion chain and candidate routes | MVP |
| reapply | Reinstalls this row | MVP |
| flush-external | Removes `external` routes from one table | Later |

### Validation
- As [/ip/route](#iproute), and:
- Warning: a `src-address` route beside one with none to the same destination in the same table. Measured on 6.18.60: the kernel then never uses the one with none, and anything not from the source takes a less specific route, such as the default (W-ROUTE-SHADOW).
- Error: `pref-src=<interface>@<pool>` with no address on that interface from that pool, or more than one.
- Error: an IPv6 multipath route with a hop that's only an interface. The kernel refuses it. Found by test.
- A destination of the other family is refused by the field's type: it belongs in `/ip/route`.

### Omitted
As [/ip/route](#iproute). `tos`, `realm` and `kernel-scope` are IPv4's only, and are not here (the kernel takes no DS key and no realm for an IPv6 route, and works the scope out).

---

### Public host on a VLAN with no address

A host keeps a public address, on its own VLAN, with no subnet to waste. The router's own address sits on a loopback, so it always exists whatever else is down.

```text
/interface/loopback add name=lo0
/ip/address add interface=lo0 address=198.51.100.1/32
/interface/vlan add name=vlan123 vlan-id=123 parent=ether6
/ip/route add dst-address=203.0.113.50/32 gateway=vlan123 pref-src=198.51.100.1
```

The host is set up with its own address as a /32, an on-link route to `198.51.100.1`, and that as its default gateway.

| Part | What makes it work |
|---|---|
| VLAN with no address | Allowed, like every interface. A route through it is valid |
| Host asks for the gateway's MAC | With `arp-ignore=auto`, an interface with no address answers for the router's other local addresses. An explicit `arp-ignore` of 1 or more breaks this, and commit warns |
| Reverse-path check | The /32 route points back at this VLAN, so both `rp-filter` and ARP's own check pass |
| Traffic from the router to the host | `pref-src` gives it the loopback address |
| Firewall | The VLAN is a normal zone member, and is often in a stateless pair |
| IPv6 | **Different.** Linux answers neighbour solicitation only for addresses on the incoming interface, so a loopback gateway doesn't work. The host uses the VLAN's link-local address as its gateway, and the VLAN needs no global address (from kernel behaviour, confirmed by T-ROUTE-5) |

## /routing/rule

Ordered policy routing rules, first match first, compiled to kernel FIB rules.

**Backend:** netlink `RTM_NEWRULE`, `RTM_DELRULE`, `RTM_GETRULE` with `FRA_*`, for each family the rule applies to. Each rule is stamped with `FRA_PROTOCOL` 240 so the reconciler only touches its own.

### Behaviour

**Order and matching.** The rule list is explicit and shown in order. For each packet, rules are tried top down; the first rule that matches and returns a result ends the search.

- `lookup`: looks in `table`. If nothing in the table matches, evaluation **continues with the next rule**, and in the end `main`. This is how Linux works, and how the same name works elsewhere.
- `lookup-only-in-table`: looks in `table` and never continues. Packets with no match are dropped by the table's terminal route.
- `blackhole`, `unreachable`, `prohibit`: end immediately.

**Fail closed.** The kernel has no real "lookup only". A lookup miss always continues, so this is built in layers:

1. A table used by a `lookup-only-in-table` rule always has a terminal route for `0.0.0.0/0` or `::/0` at the lowest possible priority. See `/routing/table`. Nothing can miss.
2. A rule with no usable table is a **commit error**: table missing, disabled, `fib=no`, or terminal off.
3. `suppress-prefixlength`, `suppress-ifgroup` and `throw` routes could make a lookup "miss" even with a terminal route, so they are refused together with this action.
4. On commit, the terminal is installed before the rule goes in, and comes out after the rule is removed.
5. The reconciler alarms if a terminal disappears, and reinstalls it at once.
6. A blackhole rule with the same selectors follows the rule, at the next preference, on each family (A-779). A socket bound to an interface (`SO_BINDTODEVICE`) looks up only routes by that interface, and IPv6 passes over the terminal, which the kernel puts on `lo`, as a miss: without this rule its lookup went on to `main` and out of the bound interface. IPv4's lookup stops at the terminal, but the kernel then takes a bound socket's destination as on its link and sends on it anyway (ARP for anything, and a neighbour such as the interface's gateway answered), which no route or rule can stop. So for the box's own processes the firewall is what holds, as it matches the interface a packet leaves by, bound or not: a `from=self` rule with `owner-user` and `action=drop` (self to a zone accepts by default), or for an addon its own chain, which lets it out only to the zones in its `outbound-zones`.

If the egress tunnel of a kill-switch table goes down, its route goes with it, the terminal is what is left, and traffic drops. It never reaches `main`.

**Order.** A rule's place in the list is the row's position, as in any ordered collection, not a field: a new row takes `?before=` or `?after=`, and `POST ./<row>/move` moves one, in a candidate like any other edit. The plan then shows that only that rule's preference changes (A-39).

**Stable numbers.** A rule's kernel preference is allocated from gaps, tied to the rule's identity, and only ever assigned when that rule moves.

- Generated rules come first: the updater's `download-via` rules at 1 to 16 (the blocker, a lookup for each table, the closing unreachable), a check's private path at 17 to 849, three numbers each, a strict L2TP underlay's rule for this box's own packets to its server at 850 to 899, one each (A-751, A-762), the diagnostic tools' temporary rules at 900 to 903 (A-2021), a BGP-announced prefix's at 904 to 999 (D-74), the return path's marks at 1000 to 1999 and source rules for a routed block at 2000 to 7999, two each (A-40). Rules with `before-vrf=yes` get 8000 to 9999, and the rest 10000 to 32000, after the kernel's `local` at 0 and before `main` at 32766. So 277 checks can have a private path, 50 L2TP clients a strict underlay, 500 interfaces a return path mark and 3,000 prefixes source rules, though the connection mark holds 31 return path interfaces (A-59), and 1,999 and 22,000 rules fit in the last two. One more is refused at commit, saying which limit. The kernel puts a VRF's `l3mdev` rule at 1000, so when VRFs are built it has to move after 9999 for `before-vrf` to mean what it says.
- Preferences are spaced 16 apart. Inserting takes the midpoint. A `lookup-only-in-table` rule's blackhole takes the number after its own (A-779), so a gap that leaves no room for it counts as no gap. Only if no gap is left does a compaction run, which adds each new rule before deleting its old one, so there is never a window with no rule. It appears in the commit impact preview.
- Table ids and routing-mark values are stored against the table and mark objects. **Editing, moving or deleting one rule never changes another rule's table, mark or preference.**

**Steering by alias.** The rule itself has no alias-list matcher, as the kernel has none. The alias is matched in the firewall, which sets a mark; the rule then matches the mark:

```text
/firewall/alias-list   list=steer-tunnel address=203.0.113.0/24
/firewall/mangle         dst-alias=steer-tunnel action=mark-routing routing-mark=via-tunnel
/routing/table           name=tunnel
/ip/route           dst-address=0.0.0.0/0 gateway=tun0 routing-table=tunnel
/routing/rule            routing-mark=via-tunnel action=lookup-only-in-table table=tunnel
```

Return path rules and delegated prefix source rules are generated, shown here read-only, and sit ahead of all of these, as replies must go back the way they came. See [the design](../04-firewall.md#return-traffic-leaves-by-the-wan-it-arrived-on). With the return path on, the box's own addresses get source rules too: what the box sends from an interface's address, configured or published, such as a VPN tunnel's, leaves by that interface (A-785). These sit behind all of the rules above, just ahead of `main`, so a rule here, such as a kill switch's, decides first for the box's own traffic as well (A-792).

Property names on the firewall lines belong to [firewall.md](firewall.md). `routing-mark` is a shared named object: its value and mask come from the identity store, so the firewall and the rule always agree. The bit field reserved for routing marks is defined in [firewall.md](firewall.md). Marks restored from conntrack must be set before the routing decision; `src-valid-mark=yes` is needed on the interface if `rp-filter` should see them.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| action | lookup, lookup-only-in-table, blackhole, unreachable, prohibit | lookup | action | `FR_ACT_TO_TBL`, `FR_ACT_BLACKHOLE`, `FR_ACT_UNREACHABLE`, `FR_ACT_PROHIBIT` | MVP | yes | `drop` is accepted, and stored as `blackhole` |
| table | `/routing/table` name, or main, local, default | required for lookups | table | `FRA_TABLE` | MVP | yes | |
| before-vrf | yes, no | no, yes when `vrf` is set | - | Selects the preference range | MVP | yes | Policy that overrides VRF membership |
| family | auto, ipv4, ipv6, both | auto | - | One kernel rule per family | MVP | yes | `auto` follows `src-address` or `dst-address`, otherwise both |
| src-address | prefix | unset | src-address | `FRA_SRC` | MVP | yes | |
| dst-address | prefix | unset | dst-address | `FRA_DST` | MVP | yes | |
| interface | interface name, or `lo` | unset | interface | `FRA_IIFNAME` | MVP | yes | `iif`. `lo` matches only packets originating on this router. A missing interface makes the rule detached, not deleted |
| oif | interface name | unset | - | `FRA_OIFNAME` | MVP | yes | Only for packets from local sockets bound to a device |
| routing-mark | named mark | unset | routing-mark | `FRA_FWMARK`, `FRA_FWMASK` | MVP | yes | Value and mask from the store |
| fwmark | int, 0-4294967295 | unset | - | `FRA_FWMARK` | MVP | yes | Numeric form. Exclusive with `routing-mark` |
| fwmask | int, 0-4294967295 | 4294967295 | - | `FRA_FWMASK` | MVP | yes | Numeric form |
| dst-port | port, or range | unset | - | `FRA_DPORT_RANGE` | MVP | yes | Needs `ip-protocol` for clarity |
| src-port | port, or range | unset | - | `FRA_SPORT_RANGE` | MVP | yes | |
| ip-protocol | tcp, udp, icmp, ipv6-icmp, gre, esp, sctp, or 0-255 | unset | - | `FRA_IP_PROTO` | MVP | yes | |
| dst-service, src-service | list of `/firewall/service-list` names | unset | - | one kernel rule per protocol and port range, at one priority | MVP | yes | Such as `dst-service=https` to send web traffic by another WAN. The kernel takes one protocol and one port range a rule, so a service with more is several kernel rules, shown as one row. A dynamic service's `set-ports` rewrites them with no commit. Not with `dst-port`, `src-port` or `ip-protocol` (A-115) |
| uid-range | int-int | unset | - | `FRA_UID_RANGE` | MVP | yes | Local sockets only, user ids 0 to 4294967294 (4294967295 is the kernel's "no user"; E-RULE-UID) |
| tos | int, 0-255 | unset | - | `fib_rule_hdr.tos` | MVP | yes | IPv4 and IPv6 |
| dscp | int, 0-63, with optional mask | unset | - | `FRA_DSCP`, `FRA_DSCP_MASK` | MVP | yes | Both families. In 6.18.60 and iproute2 7.0, as T-SET-1 measured. With no mask the kernel takes 0x3f. Not with `tos` |
| flow-label | int, with mask | unset | - | `FRA_FLOWLABEL`, `FRA_FLOWLABEL_MASK` | MVP | yes | IPv6 only. In 6.18.60, as T-SET-1 measured. With no mask, Flintwall writes 0xfffff, the whole label |
| suppress-prefixlength | int, 0-128 | unset | min-prefix | `FRA_SUPPRESS_PREFIXLEN` | MVP | yes | Rejects results with a prefix at or below this length. `lookup main suppress-prefixlength=0` means main without its default route |
| suppress-ifgroup | int | unset | - | `FRA_SUPPRESS_IFGROUP` | MVP | yes | |
| invert | yes, no | no | - | `FIB_RULE_INVERT` | MVP | yes | ip-rule(8) `not` |
| realm | int, or src/dst | unset | realm | `FRA_FLOW` | MVP | yes | Each half is 0 to 65535 (E-RULE-REALM), and IPv4 only: a rule for IPv6, or with no address and no `family`, is refused (E-RULE-REALM) |
| goto | rule | unset | - | `FR_ACT_GOTO`, `FRA_GOTO` | MVP | yes | Skipping forward. The kernel refuses a jump back, so the target has to come after this rule. No table with it |
| vrf | `/routing/vrf` name | unset | vrf | Rules on `FRA_IIFNAME` and `FRA_OIFNAME` of the VRF device | MVP | yes | Applies this rule to the VRF's traffic. Forces `before-vrf=yes` |
| comment | string | unset | comment | Flintwall store | MVP | yes | |
| disabled | yes, no | no | disabled | Removes the kernel rule | MVP | yes | Keeps the preference, so it returns in place |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| kernel-preference | `FRA_PRIORITY` | - | MVP | Per family |
| table-id | Store | - | MVP | |
| fwmark-value, fwmask-value | Store | - | MVP | Resolved from the mark name |
| installed | `RTM_GETRULE` | - | MVP | Per family |
| detached | `FIB_RULE_IIF_DETACHED`, `FIB_RULE_OIF_DETACHED` | inactive | MVP | The kernel keeps the rule while the interface is missing. Traffic on a missing interface cannot exist |
| terminal-state | `/routing/table` | - | MVP | Whether a lookup-only table's terminal is in place |
| kernel-rule-list | `RTM_GETRULE` | - | MVP | Full list, including `l3mdev`, `local`, `main`, `default` and anything `external`. A listing of more than ten rows leaves it out of each row (the whole list in every row grows with rows times rules); a row asked alone, and the path's kernel view, have it |
| invalid-reason | Reconciler | invalid | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| lookup | Same as `/ip/route lookup`, says which rule matched | MVP |
| compact | Respaces preferences, previewed, adding before deleting | Later |

### Validation
- Error: `lookup` or `lookup-only-in-table` with no `table`, or a table that is disabled, has `fib=no`, or does not exist.
- Error: `lookup-only-in-table` on a table with `terminal=none`.
- Error: `lookup-only-in-table` together with `suppress-prefixlength` or `suppress-ifgroup`: the terminal is a /0, so a suppression would let the lookup miss.
- Error: `goto` with an action other than `lookup`, with a `table`, or to a rule that doesn't come after this one, which the kernel refuses as a jump back (E-RULE-GOTO).
- Error: `dscp` with `tos`, which are the same field (E-RULE-DSCP), and `flow-label` on a rule with IPv4 in it (E-RULE-FLOWLABEL). A `dscp` or its mask above 63, and a `flow-label` or its mask above 0xfffff (20 bits), are errors under the same two codes, read the way the backend reads them (a `0x` prefix is hex, so `08` is refused).
- Error: `lookup-only-in-table` pointing at `main`, `local` or `default`. Use `lookup`, or a dedicated table.
- Error: `blackhole`, `unreachable` or `prohibit` with a `table`.
- Error: `routing-mark` naming no mark, or `routing-mark` together with `fwmark`.
- Error: `fwmark` overlapping the reserved routing-mark field.
- Error, E-RULE-SERVICE: `dst-service` or `src-service` with `dst-port`, `src-port` or `ip-protocol`, or naming a service with ICMP types, which a kernel rule can't match without taking the whole protocol (A-115). A service nobody defined is E-FW-41.
- Error: `dst-port` or `src-port` with `ip-protocol` other than a protocol with ports.
- Error: family conflict between `src-address` and `dst-address`, or with `family`.
- Error: `tos` together with `dscp`.
- Warning: `lookup` to a table whose only default is a tunnel: it is fail-open. Suggests `lookup-only-in-table`.
- Warning: a rule made unreachable by an earlier rule with a wider match.
- Warning: `uid-range` or `oif` on a rule meant for forwarded traffic.
- Warning: `src-address` rule where the interface has `rp-filter=strict`.
- Warning: `routing-mark` is never set by any `/firewall/mangle` rule. From M5, as nothing can set one before that.
- Warning: `before-vrf=yes`. These rules run ahead of `local` as well, so a wide match can capture traffic addressed to the router itself.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Manual `priority` | ip-rule(8) | Allocated, so one rule's position can never renumber another |
| `nat`, `map-to` | ip-rule(8) | Obsolete. NAT belongs to nftables |
| `tun_id` | ip-rule(8) | Metadata tunnel mode, not used |
| `l3mdev` as a user option | ip-rule(8) | Managed by `/routing/vrf` |
| `mangle` action | Router rule actions | The firewall sets marks; a rule has no such step |
| Routing-decision chains | Router rule properties | Replaced by the explicit list |

---

## /routing/bird

What's daemon-wide in BIRD: the default router id, the thread group, restarts, the watchdog, BFD's protocol-level options and RPKI's box-wide switch. Before M11 some of these sat on each BGP instance, where two instances could disagree (the audit's Wrong 8).

**Backend:** **BIRD 3.4.0**, built by us (D-78, D-80), one process, generated and supervised by the core. BIRD runs only while a BGP peer, OSPF instance, BFD row, RPKI cache or `check-gateway=bfd` route needs it, and 04-nothing-else's test checks it isn't running otherwise.

### Behaviour

**Generated parts.** Besides each object's own blocks, the file has: `timeformat` set to ISO for protocols, routes and the base; two control sockets, `/run/flintwall/bird/bird.ctl` for the core with `debug commands 1`, so every command the core sends is in BIRD's log, and `/run/flintwall/bird/bird-ro.ctl` with `restrict`, in BIRD's own run directory (A-1961), which the debug shell's `birdc -r` uses (D-50); one `protocol device`; one `protocol direct` per VRF with `check link`, never exported to the kernel; one table and one kernel protocol per family for each `/routing/table` a protocol uses, with that table's `multipath`, `multipath-limit`, `scan-time` and `netlink-rx-buffer`. Names come from row ids (A-620), and the output is sorted with no timestamps, so an unrelated commit writes the same bytes and sends nothing (R-01).

**Router id.** `auto` is a loopback's IPv4 /32 if one is configured, otherwise a random non-zero value made once and kept on the state dataset (A-621). An IPv6-only box needs no IPv4 address. Each instance may set its own.

**Restarts.** A daemon-wide change restarts BIRD, after the graceful shutdown A-359 describes. BIRD that exits unexpectedly is restarted at once with `-R`, and the kernel protocols adopt their routes. If its sessions aren't back within `graceful-restart-wait`, or it can't start, the core removes every protocol 12 route, so static fallbacks take over, with an alarm (A-360). A deliberate stop removes them at once. The kernel protocols always have `graceful restart` on, as both need it.

**Logging.** BIRD logs to syslog, `log syslog all`, which flintwall-logd files under the `bgp` topic, as it does for every daemon by program name. Splitting it into `ospf`, `bfd` and `rpki` by protocol, and `auth` lines to audit as well, is still to build. Session history, flaps and limit hits are read by the core from BIRD's status each second for now, so a flap shorter than that can be missed.

**Checking.** A commit checks the rendered file with `bird -p`, which works with BIRD stopped (A-622). Apply then sends `configure`, or `configure soft` and `reload filters` when only chains and lists changed.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| router-id | value, or auto | auto | - | `router id` | MVP | flap | The default for every protocol. auto is a loopback's IPv4 /32, or a random value made once and kept, never a PPP or DHCP address (A-621). Node-scoped on an HA pair ([ha.md](ha.md#config-sync)). |
| hostname | string | flintwall | - | `hostname` | MVP | flap | The name BIRD would send with advertise-hostname. Never the system's name by default, as D-42 keeps that off WAN ports. Node-scoped on an HA pair. |
| threads | int, 1-64 | 1 | - | `thread group worker { threads }` | MVP | restart | Workers in BIRD's one thread group, worker. The memory spike saw no gain from more. |
| thread-max-latency | duration | unset | - | `thread group worker { max latency }` | MVP | restart | The group's max latency. BIRD's own default when unset. |
| thread-min-time | duration | unset | - | `thread group worker { min time }` | MVP | restart | The group's min time. BIRD's own default when unset. |
| thread-max-time | duration | unset | - | `thread group worker { max time }` | MVP | restart | The group's max time. BIRD's own default when unset. |
| thread-wakeup-time | duration | unset | - | `thread group worker { wakeup time }` | MVP | restart | The group's wakeup time. BIRD's own default when unset. |
| graceful-restart-wait | int, 1-3600, seconds | 240 | - | `graceful restart wait` | MVP | restart | How long BIRD waits for sessions after a graceful restart, and how long the core keeps BIRD's routes after it died before removing them (A-360). |
| graceful-shutdown-wait | duration | 30s | - | Flintwall: GRACEFUL_SHUTDOWN on export, then `disable` with a message | MVP | yes | Before a planned reboot or BIRD restart, or a planned HA failover or maintenance hold that closes active-only BGP peers, how long announcements carry GRACEFUL_SHUTDOWN before sessions close (A-359, A-658); during an HA hold the VIPs stay on the box for the wait (A-2650). |
| watchdog-warning | duration | 5s | - | `watchdog warning` | MVP | restart | A main loop slower than this is logged. 0 is off. |
| watchdog-timeout | duration | 1m | - | `watchdog timeout` | MVP | restart | BIRD aborts when stuck this long, so the core restarts it rather than it holding stale sessions. 0 is off. |
| bfd-accept | list | unset | - | BFD protocol `accept` | MVP | flap | Which sessions BFD accepts. All when unset. |
| bfd-strict-bind | yes, no | no | - | BFD protocol `strict bind` | MVP | flap | A socket per interface, bound to its address. |
| bfd-zero-udp6-checksum-rx | yes, no | no | - | BFD protocol `zero udp6 checksum rx` | MVP | flap | Accept IPv6 BFD packets with a zero UDP checksum. |
| rov | yes, no | yes | - | Generated import: `roa_check()` | MVP | yes | Once a cache or a static ROA is configured, eBGP import rejects RPKI-invalid routes. no stops that for the whole box, with a warning, and keeps the caches (A-358). With static ROAs and no cache a notice says they alone are checked (A-3351). |
| debug | list | unset | - | `debug protocols` | MVP | yes | debug protocols: what every protocol logs, into the bgp, ospf, bfd and rpki topics. |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | BIRD | - | MVP | running, stopped, not needed, restarting, or failed with BIRD's own reason. |
| version | BIRD | - | MVP | From show status. |
| uptime | BIRD | - | MVP | Since BIRD started, from show status. |
| last-reconfiguration | BIRD | - | MVP | From show status. |
| router-id-actual | BIRD | - | MVP | What BIRD uses, from show status. |
| router-id-source | BIRD | - | MVP | configured, loopback or generated, when auto. |
| restarts | BIRD | - | MVP | Unexpected exits since the core started, each restarted with -R. |
| memory-tables | BIRD | - | MVP | Bytes, routing tables, from show memory. |
| memory-attributes | BIRD | - | MVP | Bytes, route attributes, from show memory. Half of BIRD's memory with full tables. |
| memory-protocols | BIRD | - | MVP | Bytes, protocols, from show memory. |
| memory-total | BIRD | - | MVP | Bytes in all, from show memory. |
| config-check | BIRD | - | MVP | bird -p's answer on the running config. |

### Actions
| Action | What it does | Tier |
|---|---|---|
| show-config | The generated bird.conf, secrets masked. Needs read on `/routing` as well: it holds every peer, area and filter (A-3996). | MVP |
| configure-check | Runs bird -p on what the candidate would generate. | MVP |
| graceful-restart | BIRD's graceful restart, keeping its routes in the kernel while it comes back. | MVP |
| restart | Graceful shutdown (A-359), then a restart of BIRD. | MVP |

### Validation
- Warning: `rov=no` with an RPKI cache configured: invalid routes are accepted.
- Warning: `watchdog-timeout=0s`: a stuck BIRD keeps stale sessions until someone notices.
- Warning: `threads` above the box's CPU count.
- Error: `router-id` 0.0.0.0 or 255.255.255.255.
- **N-BIRD-ROV-STATIC:** `rov=yes` with static ROAs and no RPKI cache: the static ROAs alone are checked, so routes they make invalid are rejected on eBGP import (a peer's `rov=no` keeps them).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| `configure timeout`, `configure confirm`, `configure undo` | BIRD | Flintwall's commit-confirm reverts the whole commit, BIRD's part included. Two timers would fight |
| More thread groups, and `thread group` per protocol | BIRD 3.4.0 | The memory spike saw no gain from more threads. One group, `worker`, is written |
| `log` destinations | BIRD | BIRD logs to syslog, which flintwall-logd files. Another destination would bypass it |
| `debug commands` level | BIRD | Always 1 on the core's socket, so its commands are in the log |
| `debug latency`, `debug latency limit` | BIRD | Profiling of BIRD's own loop, for its developers. `watchdog-warning` reports a slow loop |
| `mrtdump` file and `mrtdump protocols` | BIRD | Message dumps are Later. `/routing/table mrt-dump` dumps a table |

---

## /routing/bgp/instance

BGP identity and best path options for a group of peers: the AS, router id and table. Peer defaults are in `/routing/bgp/template` (A-353), and what's daemon-wide is in `/routing/bird`.

**Backend:** **BIRD 3.4.0**, built by us (D-78). An instance's values are written into each of its peers' `protocol bgp` blocks, as BIRD has no instance of its own.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | name | Flintwall store, template name by id | MVP | yes |  |
| as | int, 1-4294967295 | required | as | `local as <n>` | MVP | flap | All peers restart |
| router-id | IPv4 address, or `auto` | auto | router-id | `router id` | MVP | flap | `auto` is `/routing/bird router-id`: a loopback's IPv4 /32, or a value made once and kept (A-621), never a PPP or DHCP address, so a reconnect can't change it. RFC 6286 takes any non-zero 32-bit value, so an IPv6-only box needs no IPv4 address. Node-scoped on an HA pair ([ha.md](ha.md#config-sync)) |
| ha-router-id | IPv4 address | unset | - | `router id` in each active-only peer's `protocol bgp` | MVP | flap | On an HA pair, the router id of this instance's peers on the `active-only` list, on whichever box is active, so their neighbours see one BGP identifier across a failover. Shared by the pair, unlike `router-id`. Dual-session peers keep each box's own. Ignored off a pair. Unset, each box uses its own, which W-HA-9 reports at connect when they differ (A-659, [decisions](../14-decisions.md)) |
| vrf | string | main | vrf | `vrf "name"`, or `vrf default` | MVP | restart | Every protocol in the instance |
| routing-table | value, or main, local, default | main | routing-table | Channel `table t4_<id>`, `t6_<id>` | MVP | flap | Peers may override. local and default are refused: they are the kernel's own (A-3354) |
| cluster-id | IPv4 address | unset | cluster-id | `rr cluster id` | MVP | flap | Route reflector |
| confederation | int | unset | as (`confederation/as`) | `confederation` | MVP | flap |  |
| distance-external | int, 1-255 | 20 | distance | Channel `preference`, `krt_metric` | MVP | flap |  |
| distance-internal | int, 1-255 | 200 | distance | Channel `preference`, `krt_metric` | MVP | flap |  |
| ignore-as-path-len | yes, no | no | ignore-as-path-len | `path metric off` | MVP | flap |  |
| med-metric | yes, no | no | - | `med metric` | MVP | flap | Compare MED between ASes |
| deterministic-med | yes, no | no | - | `deterministic med` | MVP | flap | Not compatible with some table options; see BIRD |
| igp-metric | yes, no | yes | - | `igp metric` | MVP | flap |  |
| prefer-older | yes, no | no | - | `prefer older` | MVP | flap |  |
| comment | string | unset | comment | Flintwall store | MVP | yes |  |
| disabled | yes, no | no | disabled | `disabled` on each peer | MVP | flap |  |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| router-id-actual | `show status` | router-id | MVP |  |
| peer-count | Config | - | MVP |  |
| established-count | `show protocols`, code 1002 | - | MVP | Left out when the daemon did not answer, beside the true `peer-count` |
| routes-ipv4 | `show route count` per table, code 0014 | - | MVP |  |
| routes-ipv6 | `show route count` per table, code 0014 | - | MVP |  |

### Actions
| Action | What it does | Tier |
|---|---|---|
| show-config | This instance's generated BIRD config, secrets masked. | MVP |

### Validation
- Error: `as` 23456 (RFC 6793's AS_TRANS).
- Error: two instances with the same `vrf` and `as`.
- Error: `vrf` other than `main` (A-42).
- Error: `routing-table` belonging to a different VRF from `vrf`, or a managed table (`return-*`, `check-*`).
- Error: `router-id` 0.0.0.0.
- Error: `ha-router-id` 0.0.0.0 or 255.255.255.255.
- Warning W-HA-10: `ha-router-id` is this box's own router id ([ha.md](ha.md#validation)).
- Error: `confederation` equal to `as`.
- Warning: `router-id` is an address on an interface that can disappear.
- Warning: equal `distance-*` and an OSPF instance's `distance` in the same table. Ties are decided by BIRD's protocol rules, not by rank.
- Warning: a default of any origin (static, PPP, DHCP, router advertisement) at or below `distance-external` in a table where a peer learns a default, naming both: it wins inside BIRD and in the kernel (the audit's Wrong 20).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| `threads`, `graceful-restart-wait`, `multipath`, `multipath-limit` here | Earlier drafts | Daemon-wide or per table in BIRD, so they're on `/routing/bird` and `/routing/table`, where two instances can't disagree |
| `configure-check` and `graceful-restart` here | Earlier drafts | Whole-daemon actions, on `/routing/bird` |
| Per-direction CPU affinity | Other BGP implementations | BIRD schedules this itself |
| VPLS and L2VPN formats | BGP address families | Needs MPLS, not planned |
| `.pcap` capture per connection | Other BGP implementations | `/tool/capture` on port 179 covers the need |

---

## /routing/bgp/template

Peer settings shared by several peers (A-353). A peer names one with `template=`. Its own values win, and `inherited` in its status says which came from where. A template can carry `remote-as` for peers that name none, and a template set `disabled` disables every peer that names it (the peers' sessions are shut, their own rows are untouched).

**Backend:** none of its own. Each peer's values are resolved, its own over its template's over the default, and written whole into its `protocol bgp` block, so BIRD's own `template bgp` isn't used (A-627). Changing a template rewrites the blocks of the peers that take that value, and only those flap.

### Settings

Every setting of `/routing/bgp/peer` except `name`, `template` and `remote-address`, with the same type and impact, unset by default: an unset value is the peer's own default. Only the rows below are its own.

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | name | Flintwall store, protocol name by id | MVP | yes |  |
| instance | `/routing/bgp/instance` name | unset | instance | `protocol bgp ... from <template>` | MVP | flap |  |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| used-by | BIRD | - | MVP | Peers that name it. |
| bird-name | BIRD | - | MVP | The BIRD template's name. |

### Actions
None.

### Validation
- Error: anything a peer's validation would refuse, for a value no peer naming it overrides.
- **N-BGP-TEMPLATE-UNUSED:** a template no peer names.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Templates of templates | Peer groups elsewhere | One level is what BIRD compiles. A chain of them would hide where a value came from |

---

## /routing/bgp/peer

One BGP neighbour, with the session, policy and limits for it.

**Backend:** one BIRD `protocol bgp bgp_<id>` per peer (A-620), `from tpl_<id>` when it names a template.

### Behaviour

**Announcing prefixes.** `network` is the straightforward setting. List prefixes, and the router announces each one while a matching route exists:

```text
/ip/route     dst-address=198.51.100.8/29 type=blackhole
/ipv6/route     dst-address=2001:db8:1000::/48 type=blackhole
/routing/bgp/peer  name=transit-a remote-address=192.0.2.2 remote-as=64500 network=198.51.100.8/29,2001:db8:1000::/48
```

The blackhole route reaches BIRD through `learn`, as `source=RTS_INHERIT`. The compiled export filter accepts exactly those prefixes first, then runs `out-filter`. Because the route has no gateway, BIRD advertises the session's local address as next hop (`bgp_update_next_hop_ip` in `packets.c`). If the blackhole is disabled, or gets withdrawn because a check fails, the announcement stops. A connected network counts as the route too: BIRD's `direct` protocol has it as `source=RTS_DEVICE`, so a box announcing a LAN it has an address on needs no extra route (found on the HA pair's lab run). `network-require-route=no` announces unconditionally via a BIRD `protocol static` route that the kernel protocol never installs. `network-blackhole=yes` creates the kernel blackhole as well, with no separate route row.

**Policy is always explicit.** BIRD refuses an eBGP channel with no policy (`EBGP requires explicit import policy`, and the same for export, in `bgp.c`). Flintwall always writes both: `in-filter` and `out-filter` compile into the channel, wrapped by the shortcuts below, in this order. On import: limits, `enforce-first-as` and role checks in BIRD; on eBGP the generated guard (below); `in-filter`; `input-local-pref`; `distance`, `krt_metric`. On export: `network`, `default-originate` and `redistribute` selection; `out-filter`; `output-prepend`, `output-communities`, `output-med`, and `blackhole-communities` on announced blackholes.

**The guard.** On eBGP, ahead of `in-filter`, a generated function drops what RFC 7454 says an internet peering mustn't bring, and shows as implicit rows in the chain's view: special-purpose prefixes from the IANA registries, prefixes longer than `max-prefix-length` (24) and `max-prefix-length-ipv6` (48), the peer's own `network` prefixes coming back, and paths with private ASNs unless the peer's role is customer or route server client. It removes received communities, standard and large, with this box's AS in the first part, except `keep-own-communities` and `keep-own-large-communities`, and not on a customer or route server client unless `scrub-own-communities` says yes, sets LOCAL_PREF 0 on paths with GRACEFUL_SHUTDOWN (RFC 8326), ignores BLACKHOLE (RFC 7999) unless `accept-blackhole=yes`, which installs those routes as blackholes inside what the peer may announce, with NO_EXPORT, and once a `/routing/rpki` cache exists rejects RPKI-invalid routes (A-358). Each part can be turned off, with a warning.

**Limits by default.** Every eBGP peer has a `receive-limit` per family (A-356): 1,000 when its chain accepts only defaults or named prefixes, otherwise 1,200,000 on IPv4 and 300,000 on IPv6, with `disable` as the action, an alarm at `limit-warning` percent, and the peer enabled again after `limit-restart-after`. The defaults show in `effective-receive-limit`, and `none` is a warning.

**Multihop and PPP.** A direct session over PPP names its interface with `source-interface` and BIRD waits for the address to appear. The PPP interface is named stably through pppd's `ifname`, so the config survives every reconnect. When the interface and its address come back, the core enables the session at once, so a reconnect doesn't wait for `connect-retry`. `remote-address=peer%ppp0` takes the far end's IPv6 link-local address from the session at each connect, as IPv6CP negotiates a new one each time.

**Checks.** A peer whose `check` is down is written `disabled` in the generated config, so a BIRD restart can't bring it up for a moment (A-624).

**Peer settings that restart.** Settings marked `flap` make BIRD restart this peer's session and no other. Which ones BIRD reconfigures in place is measured on 3.4.0 by a generated test, and this column is corrected from it. The commit preview names the sessions that will drop.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | name | Flintwall store, protocol name by id | MVP | yes |  |
| instance | `/routing/bgp/instance` name | unset | instance | `protocol bgp ... from <template>` | MVP | restart |  |
| template | `/routing/bgp/template` name | unset | - | `protocol bgp ... from tpl_<id>` | MVP | flap | Settings this peer doesn't set come from here. |
| remote-address | IP, `IP%interface`, or `peer%interface` | required | remote.address | `neighbor <ip>` | MVP | restart | `fe80::1%eth0` form for link-local. `peer%ppp0` takes the PPP far end's link-local at each connect |
| remote-range | prefix | unset | remote.address with a prefix | `neighbor range` | Later | restart | Dynamic peers, with dynamic neighbours not planned for M11 (A-352). When this moves out of Later it needs a limit of its own: on BIRD 3.4.0 any host in the range gets a protocol from a plain TCP connect, about 9 KiB each, kept until a commit or a stop, with no limit seen ([tests](../../../test/spikes/memory/README.md#can-a-peer-trigger-it-through-dynamic-bgp)). A firewall connection limit on 179 from the range would be that limit |
| allowed-as | list | unset | remote.allowed-as | Compiled with `dynamic` peers | Later | flap | With `remote-range` |
| remote-port | int, 1-65535 | 179 | remote.port | `neighbor ... port` | MVP | flap |  |
| remote-as | int, or `internal`, `external` | unset | remote.as | `neighbor ... as` | MVP | flap | Taken from the template when unset, and required then (E-REQUIRED) |
| local-as | int | unset | as | `local as` | MVP | flap | Override per peer |
| local-address | string | auto | local.address | `source address`, and `local <ip>` | MVP | flap | An address, `auto`, or an interface, which is written as its one static address of the peer's family in `/ip/address` (E-BGP-LOCAL when there is none or several, or the peer is link-local). `interface@pool` is refused for the same code: a pool's address changes and BIRD's config takes only an address. Recommended on multihop. With `auto` the core asks the kernel which source address its route lookup gives for the neighbour (IPv4 and IPv6, a link-local neighbour or one on an interface excepted) and writes it as BIRD's `source address`, so the status and the wire agree even with several addresses of the box in one subnet (A-2837). It follows an address or route change (the session restarts when the answer changes), and keeps the applied one while the kernel has no route. Node-scoped on an HA pair, in a template too, so each box of a dual-session pair peers from its own address ([ha.md](ha.md#config-sync)) |
| local-port | int | 179 | local.port | `local ... port` | MVP | flap | The port BIRD listens on for the neighbour's connections. The connections it opens leave from a port the system picks, read on BIRD 3.4.0 (the neighbour saw an ephemeral source port with this set to 17900), so this is not a source port (A-1764) |
| source-interface | string | unset | - | `interface "name"` | MVP | flap | BIRD: only for direct sessions, or link-local |
| onlink | yes, no | no | - | `onlink` | MVP | flap | BIRD warns it can behave oddly without extra routes. Needs an interface |
| multihop | auto, no, yes | auto | multihop | `multihop` | MVP | flap |  |
| ttl | int, 1-255 | unset | local.ttl | `multihop <n>` | MVP | flap | Plain `multihop` uses 64 (`config.Y`). BIRD counts edges: two speakers with one router between them is 2 |
| ttl-security | yes, no | no | remote.ttl | `ttl security` | MVP | flap | RFC 5082. Must be on both sides |
| password | secret string | unset | tcp-md5-key | `password`, `authentication md5` | MVP | flap | Masked in all output |
| authentication | auto, none, md5, ao | auto | - | `authentication` | MVP | flap | `ao` is TCP-AO, RFC 5925 |
| passive | yes, no | no | connect=no | `passive` | MVP | flap | Listens, and never starts the connection |
| hold-time | int, seconds, 0 or 3+ | 180 | hold-time | `hold time` | MVP | flap | BIRD default 240; design default 180. 0 disables keepalives. Effective value is the minimum of both sides |
| keepalive-time | int, seconds | unset | keepalive-time | `keepalive time` | MVP | flap | Scaled if the hold time is negotiated down |
| min-hold-time | int, seconds | unset | - | `min hold time` | MVP | flap | Session refused below this |
| min-keepalive-time | int, seconds | unset | - | `min keepalive time` | MVP | flap |  |
| send-hold-time | int, seconds | unset | - | `send hold time` | MVP | flap | RFC 9687. 0 disables |
| startup-hold-time | int, seconds | 240 | - | `startup hold time` | MVP | flap |  |
| connect-retry | int, seconds | 120 | - | `connect retry time` | MVP | flap |  |
| connect-delay | int, seconds | 5 | - | `connect delay time` | MVP | flap |  |
| error-wait-time | string | 60,300 | - | `error wait time` | MVP | flap | min,max seconds, BIRD's default. A session that loses its link while Established counts it as an error, so failback waits the minimum, doubling to the maximum on each error inside `error-forget-time` (A-630) |
| error-forget-time | int, seconds | 300 | - | `error forget time` | MVP | flap | BIRD's default (A-630) |
| disable-after-error | yes, no | no | - | `disable after error` | MVP | flap |  |
| disable-after-cease | yes, no, or flag list | unset | - | `disable after cease` | MVP | flap |  |
| check-link | auto, yes, no | auto | - | `check link` | MVP | flap |  |
| strict-bind | yes, no | no | - | `strict bind` | MVP | flap |  |
| free-bind | yes, no | no | - | `free bind` | MVP | flap | Listen before the local address exists |
| tx-size-warning | size, 1 MiB to 2147483647 | 2097152 | - | `tx size warning` | MVP | flap | The `bgp-tx-queue` alarm is raised while the data waiting to be sent to this peer is at or over this size. BIRD 3.4.0 takes the line and raises no warning itself (lab, 2026-11-21), so the alarm is the product's: BIRD's `TX pending` for the session (one packet at most: 2.6 KB with 270,000 routes queued behind a neighbour that stopped reading) plus the kernel's send queue of the session's connection, read from `/proc/net/tcp` and `tcp6`, where a stalled neighbour's data piles up. That queue is bounded by the box's TCP send buffer (`tcp_wmem`, 4 MiB by default), so a warning above it never fires, which is why the default is 2 MiB (A-2833). BIRD refuses a number above 2147483647. |
| use-bfd | no, yes, graceful | no | use-bfd | `bfd on`, `bfd graceful` | MVP | flap | `graceful` triggers graceful restart instead of a plain restart |
| bfd-min-rx | duration | unset | - | `bfd { min rx interval }` | MVP | flap | Per-peer override |
| bfd-min-tx | duration | unset | - | `bfd { min tx interval }` | MVP | flap |  |
| bfd-idle-tx | duration | unset | - | `bfd { idle tx interval }` | MVP | flap | This peer's own. |
| bfd-multiplier | int | unset | - | `bfd { multiplier }` | MVP | flap |  |
| bfd-passive | yes, no | unset | - | `bfd { passive }` | MVP | flap | This peer's own. |
| check | `/routing/check` name | unset | - | CLI `disable`, `enable` on the protocol | MVP | yes | Peer is disabled while the check is down. Re-asserted after each reconfigure |
| address-families | list of ipv4, ipv6 | unset | afi | `ipv4 { }`, `ipv6 { }` channels | MVP | flap | Both families can run over one session |
| family-mandatory | list of ipv4, ipv6 | unset | - | Channel `mandatory` | MVP | flap |  |
| routing-table | value, or main, local, default | unset | routing-table | Channel `table` | MVP | flap | local and default are refused (A-3354) |
| in-filter | string | unset | input.filter | Channel `import filter` | MVP | yes | Applied with `configure soft` and `reload filters`. Empty on eBGP is an error |
| in-filter-ipv6 | string | unset | - | IPv6 channel `import filter` | MVP | yes | Per-family override |
| out-filter | string | unset | output.filter-chain | Channel `export filter` | MVP | yes |  |
| out-filter-ipv6 | string | unset | - | IPv6 channel `export filter` | MVP | yes |  |
| network | list of prefixes | unset | output.network | Compiled into the export filter | MVP | yes | Family per prefix. The default prefix is refused: it is default-originate's (A-3347) |
| network-require-route | yes, no | yes | output.network | Export filter on `source` | MVP | yes |  |
| network-blackhole | yes, no | no | output.network-blackhole | Adds a static blackhole in `/ip/route` or `/ipv6/route` | MVP | yes |  |
| default-originate | never, if-installed, always | never | output.default-originate | Compiled into the export filter, plus static for `always` | MVP | yes |  |
| redistribute | list of connected, static, ospf, bgp, dhcp, ppp | unset | output.redistribute | Export filter on `source` and `krt_source` | MVP | yes | `network` is preferred at the edge |
| next-hop-self | no, yes, ibgp, ebgp | no | nexthop-choice=force-self | Channel `next hop self` | MVP | flap |  |
| next-hop-keep | no, yes, ibgp, ebgp | no | nexthop-choice=propagate | Channel `next hop keep` | MVP | flap |  |
| next-hop-address | list | unset | - | Channel `next hop address`, and for IPv6 `bgp_next_hop` in the export filter too | MVP | flap | Needed for two BGP sessions sharing a router identity, including across an HA pair, where a dual-session peer that announces anything wants a VIP of each family it runs (W-HA-8). An IPv6 one is also set in the export filter, ahead of `out-filter`, unless the next hop is kept: with the channel option alone, BIRD sends its interface's link-local beside it, a receiver forwards to that, and on a pair that was the standby's own (the lab, BIRD 3.4.0 and FRR 10.6.1). Set in the filter, it goes alone |
| next-hop-prefer | global, local | global | - | Channel `next hop prefer` | MVP | flap |  |
| link-local-next-hop-format | native, single, double | native | - | Channel `link local next hop format` | MVP | flap | How an IPv6 link-local next hop is sent. Some peers accept one form only. |
| gateway-mode | auto, direct, recursive | auto | - | Channel `gateway` | MVP | flap | BIRD allows one level of indirection |
| igp-table | value, or main, local, default | unset | - | Channel `igp table` | MVP | flap | local and default are refused (A-3354) |
| extended-next-hop | yes, no | no | - | Channel `extended next hop` | MVP | flap | RFC 8950 |
| route-reflector-client | yes, no | no | local.role=ibgp-rr | `rr client` | MVP | flap |  |
| cluster-id | IPv4 address | unset | cluster-id | `rr cluster id` | MVP | flap |  |
| route-server-client | yes, no | no | - | `rs client` | MVP | flap |  |
| confederation-member | yes, no | no | - | `confederation member` | MVP | flap | This peer is in the same confederation. Such a peer in another sub-AS is interior: no external guard, the internal distance, rov=auto off (A-3348). |
| add-paths | no, rx, tx, yes | no | input.add-path, output.add-path | Channel `add paths` | MVP | flap | Both sides must agree |
| require-add-paths | yes, no | no | - | Channel `require add paths` | MVP | flap |  |
| graceful-restart | no, aware, yes | aware | - | `graceful restart` | MVP | flap | `aware` is helper only. `yes` also needs `graceful restart` on the kernel protocol |
| graceful-restart-time | int, seconds | 120 | - | `graceful restart time` | MVP | flap | Announced in the capability |
| require-graceful-restart | yes, no | no | - | `require graceful restart` | MVP | flap |  |
| min-graceful-restart-time | int, 0-4095, seconds | unset | - | `min graceful restart time` | MVP | flap | Keep the peer's routes at least this long, whatever it asks. |
| max-graceful-restart-time | int, 0-4095, seconds | 120 | - | `max graceful restart time` | MVP | flap | Keep them at most this long, so a peer can't make this box keep routes longer than chosen. |
| long-lived-graceful-restart | no, aware, yes | no | - | `long lived graceful restart` | MVP | flap | Needs at least aware for regular graceful restart |
| long-lived-stale-time | int, seconds | 3600 | - | `long lived stale time` | MVP | flap |  |
| require-long-lived-graceful-restart | yes, no | no | - | `require long lived graceful restart` | MVP | flap |  |
| min-long-lived-stale-time | int, 0-16777215, seconds | unset | - | `min long lived stale time` | MVP | flap | Keep LLGR-stale routes at least this long. |
| max-long-lived-stale-time | int, 0-16777215, seconds | 0 | - | `max long lived stale time` | MVP | flap | Keep them at most this long. 0 means never, whatever the peer asks. |
| input-local-pref | int, 0-4294967295 | unset | bgp-local-pref | Import filter: `bgp_local_pref = n` | MVP | yes | Simple way to prefer a primary session |
| default-local-pref | int | 100 | bgp-local-pref | `default bgp_local_pref` | MVP | flap | Used on routes received with no value |
| allow-local-pref | yes, no | no | - | `allow bgp_local_pref` | MVP | flap | Accept it from eBGP |
| output-med | int, 0-4294967295 | unset | bgp-out-med | Export filter: `bgp_med = n` | MVP | yes |  |
| default-med | int | 0 | - | `default bgp_med` | MVP | flap |  |
| allow-med | yes, no | no | - | `allow bgp_med` | MVP | flap |  |
| output-prepend | int, 0-16 | 0 | bgp-path-prepend | Export filter: `bgp_path.prepend(local as)` that many times | MVP | yes | Backup path |
| output-communities | list of `a:b` | unset | append bgp-communities | Export filter: `bgp_community.add((a,b))` | MVP | yes |  |
| output-large-communities | list of `a:b:c` | unset | append bgp-large-communities | Export filter: `bgp_large_community.add((a,b,c))` | MVP | yes |  |
| output-ext-communities | list | unset | append bgp-ext-communities | Export filter: `bgp_ext_community.add(...)` | MVP | yes |  |
| remove-private-as | yes, no | no | output.remove-private-as | Export filter: `bgp_path.delete([64512..65534, 4200000000..4294967294])` | MVP | yes | Removes private ASNs from the path. Behaviour when a path mixes public and private ASNs to be fixed by test (unverified) |
| as-override | yes, no | no | output.as-override | Export filter: a `for` loop over `bgp_path` rebuilds it with each copy of the peer's AS replaced by the AS the peer sees (the confederation's to a peer outside it), in place; BIRD then prepends as usual | MVP | yes | In place (A-2663, A-2680): 64501 64500 sent from AS 64512 to a peer in 64500 arrives as 64512 64501 64512, same length, same origin position. A path holding the peer's AS together with a set of more than one AS or a confederation segment is not sent (the rebuild would flatten it; a one-AS set becomes a sequence of the same length). Read on FRR, IPv4 and IPv6, BIRD 3.2.4 and 3.4.0 |
| input-limit | int | unset | input.limit-process-routes | Channel `import limit` | MVP | flap | Counts accepted routes |
| input-limit-action | warn, block, restart, disable | disable | - | `import limit ... action` | MVP | flap | BIRD resets limits on reconfigure, reload or restart |
| receive-limit | value, or auto, none | auto | - | Channel `receive limit` | MVP | flap | Counts received routes, including filtered if `keep-filtered` is on. Protects memory |
| receive-limit-ipv6 | value, or auto, none | auto | - | IPv6 channel `receive limit` | MVP | flap | The same on IPv6. auto is 1,000 or 300,000. |
| receive-limit-action | warn, block, restart, disable | disable | - | `receive limit ... action` | MVP | flap |  |
| export-limit | int | unset | - | Channel `export limit` | MVP | flap | BIRD marks this experimental: the count can overrun during reload |
| export-limit-action | warn, block, restart, disable | disable | - | `export limit ... action` | MVP | flap |  |
| limit-warning | int, 1-100, percent | 80 | - | Flintwall, from the channel's `Routes:` counts | MVP | yes | `bgp-limit-warning` when an established peer's channel has this share of an import, receive (imported plus filtered) or export limit, before the limit acts. |
| limit-restart-after | duration | 15m | - | Flintwall: the action is `disable`, then `enable` | MVP | yes | A peer disabled by a limit is enabled again after this long. 0 waits for clear-limit. |
| role | none, provider, rs-server, rs-client, customer, peer | none | local.role | `local role` | MVP | flap | RFC 9234. eBGP only. Automatic OTC handling |
| require-role | yes, no | no | - | `require roles` | MVP | flap | Strict mode: both sides must set a role |
| allow-as-in | int, 0-255, or `any` | 0 | input.allow-as | `allow local as [n]` | MVP | flap | `any` turns the loop check off, and needs a warning |
| allow-as-sets | yes, no | no | - | `allow as sets` | MVP | flap | Off by default since BIRD 3.2: AS sets are deprecated, and treated as a withdraw |
| enforce-first-as | yes, no | yes | - | `enforce first as` | MVP | flap | Design: on. BIRD's default is off. Must be off for route servers, which do not add their own AS. eBGP only: BIRD refuses it on iBGP and never applies it there, so it isn't written on an iBGP peer |
| extended-messages | yes, no | no | - | `enable extended messages` | MVP | flap | RFC 8654 |
| require-extended-messages | yes, no | no | - | `require extended messages` | MVP | flap |  |
| route-refresh | yes, no | yes | - | `enable route refresh` | MVP | flap |  |
| enhanced-route-refresh | yes, no | yes | - | `enable enhanced route refresh` | MVP | flap |  |
| enable-as4 | yes, no | yes | - | `enable as4` | MVP | flap |  |
| capabilities | yes, no | yes | - | `capabilities` | MVP | flap | Falls back on errors |
| interpret-communities | yes, no | yes | - | `interpret communities` | MVP | flap | Honours `no-export` and the like |
| advertise-hostname | yes, no | no | - | `advertise hostname` | MVP | flap |  |
| keep-filtered | yes, no | yes | - | Channel `import keep filtered` | MVP | flap | Needed for `filtered` count and inspector |
| import-table | yes, no | yes | - | Channel `import table` | MVP | flap | Stores pre-filter routes, Adj-RIB-In. Filter changes then need no route refresh. On BIRD 3 it costs nothing settled, and about 80 MiB at peak per full peer |
| export-table | yes, no | yes | - | Channel `export table` | MVP | flap | Stores routes as sent, Adj-RIB-Out, right before the wire |
| guard | yes, no | yes | - | Generated import function ahead of `in-filter` | MVP | flap | The generated inbound guard on eBGP, before in-filter (RFC 7454). Off is a warning. |
| guard-special-purpose | yes, no | yes | - | Guard: `net ~ [ ... ]` from the IANA registries | MVP | yes | Drop special-purpose prefixes from the IANA registries. |
| max-prefix-length | int, 8-32 | 24 | - | Guard: `net.len > n` | MVP | yes | Drop longer IPv4 prefixes. |
| max-prefix-length-ipv6 | int, 16-128 | 48 | - | Guard: `net.len > n` | MVP | yes | Drop longer IPv6 prefixes. |
| guard-own-prefixes | yes, no | yes | - | Guard: `net ~ [ network ]` | MVP | yes | Drop the peer's own network prefixes coming back. |
| guard-private-as | auto, yes, no | auto | - | Guard: `bgp_path ~ [64512..65534, 4200000000..4294967294]` | MVP | yes | Drop paths with private ASNs. auto is yes unless role is customer or rs-client. |
| scrub-own-communities | auto, yes, no | auto | - | Guard: `bgp_community.delete([(<as>, *)])` and `bgp_large_community.delete([(<as>, *, *)])` | MVP | yes | Remove received communities, standard and large, with this box's AS in the first part. auto is yes unless role is customer or rs-client, whose own communities are how they ask for something. A four-octet AS has only the large form. no is a warning. |
| keep-own-communities | list | unset | - | Guard: left out of the standard delete | MVP | yes | Own standard communities kept anyway, for signalling. |
| keep-own-large-communities | list | unset | - | Guard: left out of the large delete | MVP | yes | Own large communities kept anyway, for signalling, each written in full as a:b:c. |
| honour-graceful-shutdown | yes, no | yes | - | Guard: `(65535,0) ~ bgp_community` sets `bgp_local_pref = 0` | MVP | yes | RFC 8326: paths with GRACEFUL_SHUTDOWN get LOCAL_PREF 0. |
| accept-blackhole | yes, no | no | - | Guard: `(65535,666)` sets `dest = RTD_BLACKHOLE` and adds `(65535,65281)` | MVP | yes | RFC 7999: install BLACKHOLE routes as blackholes, only inside what the peer may announce, with NO_EXPORT. |
| blackhole-communities | list | unset | - | Export: `bgp_community.add(...)` on announced blackholes | MVP | yes | A blackhole /ip/route or /ipv6/route inside a network prefix and longer is announced to this peer with these and NO_EXPORT, and to no other. |
| rov | auto, yes, no | auto | - | Import: `roa_check()`, ahead of the chain | MVP | yes | Reject RPKI-invalid routes, whether or not guard is on. auto follows /routing/bird rov on eBGP, and is no on iBGP and on a confederation member; yes turns it on for iBGP too. A path with no ordinary AS (iBGP, or confederation segments alone) is checked against the confederation's AS, else the local AS (A-3348). |
| debug | none, or list of states, routes, filters, interfaces, events, packets | unset | - | `debug` | MVP | yes | Writes to the BIRD log |
| comment | string | unset | comment | `description` | MVP | yes |  |
| disabled | yes, no | no | disabled | `disabled` | MVP | flap |  |

### Status (read-only)
Live status is in `/routing/bgp/session`.

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| session | `/routing/bgp/session` | - | MVP | Link to the live record |
| compiled-filter-names | Generated config | - | MVP | Names for debugging |
| resolved-interface | Device lookup | - | MVP | The interface the session uses, or `waiting` |
| resolved-remote-address | BIRD | - | MVP | The address peer%interface stands for now. |
| effective-receive-limit | BIRD | - | MVP | Per family, with where it came from (A-356). |
| inherited | BIRD | - | MVP | Each setting taken from the template, with its value. A user who may not read the template sees the names only (A-3352). |
| bird-name | BIRD | - | MVP | The BIRD protocol's name. |

### Actions
| Action | What it does | Tier |
|---|---|---|
| enable | Enables the session now. A down check still disables it. | MVP |
| disable | Disables the session until enable or the next commit. | MVP |
| show-config | This peer's generated BIRD config, secrets masked. | MVP |

See `/routing/bgp/session` for the route inspector and resets.

### Validation
- Error: `in-filter` is unset on eBGP, in line with RFC 8212 and BIRD. Name a chain that says what to accept.
- Error: `source-interface` on a multihop session, or `onlink` with no `source-interface` (BIRD).
- Error: `remote-address` with a zone and no matching `source-interface`, or `peer%<interface>` naming an interface that isn't a PPP client.
- Error: two peers with the same remote address, VRF and local address.
- Error: no `instance`, on the peer or its template.
- Error: `local-as` and `remote-as` differ, and `route-reflector-client` is set (route reflection is iBGP).
- Error: `role` on iBGP. `require-role` with `role=none`.
- Error: `hold-time` 1 or 2; `keepalive-time` above `hold-time`.
- Error: `use-bfd` set while `/routing/bfd` has its only block in the peer's VRF disabled. With no block at all, an implicit one with the defaults is used, shown read-only in `/routing/bfd`.
- Error: `network` prefix family not in `address-families`.
- Error: `in-filter` or `out-filter` naming no chain, or a chain with an OSPF-only match or setting.
- Error: `authentication=ao` with a `password`, or with no `/routing/bgp/ao-key`. `authentication=md5` with no `password`.
- Error: `routing-table` or `igp-table` a managed table (`return-*`, `check-*`).
- Error: `min-graceful-restart-time` above `max-graceful-restart-time`, or the same for the long-lived times.
- Error: what BIRD's `bgp_postconfig` (`proto/bgp/bgp.c`) refuses or warns about, so `bird -p` never sees it: `long-lived-graceful-restart` on with `graceful-restart=no`; `require-graceful-restart` with `graceful-restart=no`; `require-long-lived-graceful-restart` with `long-lived-graceful-restart=no`; `require-extended-messages` without `extended-messages`; `route-server-client` on iBGP; `send-hold-time` above 0 and below `hold-time`; `min-hold-time` above `hold-time`; `min-keepalive-time` above the keepalive time; on a multihop session, `check-link=yes`, a link-local or `%interface` peer, or `use-bfd` with no `local-address`; a four-octet `remote-as` with `enable-as4` or `capabilities` off.
- Warning: `keepalive-time` above half of `hold-time` (BIRD warns too).
- Warning: `enforce-first-as` set on the peer or its template, on iBGP: it's eBGP's, and isn't written.
- Error: `vrf` other than `main` through its instance (A-42).
- Warning W-BGP-NETWORK-ROUTE: `network` with no matching route while `network-require-route=yes` and `network-blackhole=no`: no `/ip/route` or `/ipv6/route` to exactly the prefix and no address whose connected network it is. It stays unannounced.
- Warning: `router-id` duplicates `remote-address`.
- Warning: `allow-as-in=any`.
- Warning: `import-table` on a peer sending a full table, with a memory estimate.
- Warning: `hold-time` shorter than the PPP keepalive failure time of the session's interface, so BGP drops before PPP notices. Reports both values.
- Warning: `export-limit`, experimental in BIRD.
- Warning: `use-bfd=yes` over a tunnel with `bfd-min-tx` or `bfd-min-rx` below 100 ms.
- Warning: `receive-limit=none`, or `guard=no`, or any guard part off, on eBGP.
- Warning: `advertise-hostname=yes` on eBGP: it tells the peer the box's name.
- Warning: an `out-filter` that accepts BGP-learned routes to an eBGP peer, making this box a transit, unless its `role` allows it (RFC 7454), naming the chain.
- Warning: two peers that back each other up, by the same `network`, whose interfaces are in different firewall zones: the established pin drops every flow on failover between them.
- Warning: `rov=no`, or `/routing/bird rov=no`, with an RPKI cache configured.
- **N-BGP-GTSM:** `ttl-security=no` on a direct eBGP peer. RFC 7454 recommends it, and both sides must agree.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| `direct` | BIRD | The same as `multihop=no`, so one setting says it |
| `tx class`, `tx dscp` | Earlier drafts, from 3.2.4 | Not in BIRD 3.4.0's BGP grammar (`proto/bgp/config.Y`), so there's nothing to set |
| `missing-lladdr`, `missing lladdr` | Earlier drafts | BIRD 3.4.0 warns it's deprecated and ignored (`proto/bgp/config.Y`), so it does nothing |
| `ao-keys` as a list here | Earlier drafts | Keys are secrets with their own state, so they're rows of `/routing/bgp/ao-key` |
| Local AS migration (no-prepend, replace-as) | Connection properties | BIRD has `local as` per protocol only |
| `ignore otc` | BIRD | Accepts routes RFC 9234 says are leaks, which its guide says "knowingly violates" the RFC |
| Hard reset, the N bit | RFC 8538 | Not in BIRD's list of RFCs. Until it is, a hold timer expiry ends graceful restart rather than keeping routes |
| Route flap dampening | RFC 7454 section 7 | BIRD lists it as future work |
| Dynamic neighbours, BGP unnumbered | BIRD `neighbor range`, `neighbors` channel | Later, with `remote-range` |
| MPLS, L3VPN, EVPN, flowspec channels | BIRD | Not planned (A-352) |
| `listen` | Connection properties | BIRD always listens for a configured neighbour. `passive` covers the other direction |
| `setkey` | BIRD | BSD only |
| `hostname` per peer, `require hostname` | BIRD | Diagnostic only; `advertise-hostname` is enough |
| `validate`, `base table`, flowspec channels | BIRD | Flowspec is not planned |
| `secondary` channel | BIRD | Only for sorted-table route-server designs |
| `aigp`, `cost` | BIRD | Rarely useful outside one provider's own design |
| Community pre-parse filters | Connection properties | `in-filter` handles communities after parsing |
| `input.filter-unknown` | Connection properties | No BIRD equivalent |
| `bgp-weight` | Filter attributes | Non-standard local attribute. `distance` and local-pref cover selection |
| Hold time `infinity` | Connection properties | `hold-time=0` means the same |

---

## /routing/bgp/ao-key

TCP-AO keys (RFC 5925) for a peer with `authentication=ao`. RFC 7454 prefers TCP-AO where both sides have it.

**Built, and refused at commit for now.** The image's kernel, Alpine's `linux-lts` on 3.24, is built without `CONFIG_TCP_AO` (read on the lab VM in M11's first round; `CONFIG_TCP_MD5SIG=y`), so a session using it would never come up. TCP-MD5, the peer's `password`, works. The owner decided TCP-AO is to be exposed (A-628): the object, its checks and the generator are built, and the refusal goes once the image's kernel has `CONFIG_TCP_AO`, which needs a kernel choice not yet made. The rows are built, and so are `MVP`; only the refusal waits for the kernel.

**Backend:** the peer's `authentication ao; keys { key { ... } }`.

### Behaviour

Only adding a key, or marking one `deprecated`, reconfigures without a flap, per BIRD's guide. A rollover is: add the new key on both sides, make it `preferred`, mark the old one `deprecated` on both sides, then remove it.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| peer | `/routing/bgp/peer` name | required | - | The peer's `authentication ao; keys { }` | MVP | flap | The peer. |
| key-id | int, 0-255 | unset | - | `key { id }` | MVP | yes | The send and receive id together. |
| send-id | int, 0-255 | unset | - | `send id` | MVP | yes | Instead of id. |
| recv-id | int, 0-255 | unset | - | `recv id` | MVP | yes | Instead of id. |
| secret | secret string | required | - | `secret` | MVP | yes | The key. |
| algorithm | hmac-md5, hmac-sha1, hmac-sha224, hmac-sha256, hmac-sha384, hmac-sha512, cmac-aes128 | hmac-sha1 | - | `algorithm` | MVP | yes | The MAC algorithm. |
| preferred | yes, no | no | - | `preferred` | MVP | yes | Use this key to send. |
| deprecated | yes, no | no | - | `deprecated` | MVP | yes | Keep accepting, never send, then remove. |
| comment | string | unset | - | Flintwall store | MVP | yes | A note for operators. Has no effect. |
| disabled | yes, no | no | - | Left out of `keys` | MVP | flap | Keep the configuration, but don't apply it. |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| current | BIRD | - | MVP | BIRD sends with it now. |
| rnext | BIRD | - | MVP | The peer asked for it next. |

### Actions
None.

### Validation
- Error: neither `key-id` nor both `send-id` and `recv-id`, or `key-id` with either.
- Error: two keys of one peer with the same send id, or the same receive id.
- Error: a key for a peer whose `authentication` isn't `ao`, or a peer with `authentication=ao` and no key.
- Error: TCP-AO on a peer with a `password`.
- Warning: a peer with two `preferred` keys.
- Warning: removing a key that isn't `deprecated`: the session drops.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| TCP-AO on dynamic sessions | BIRD | BIRD doesn't have it, and dynamic neighbours are Later |

---

## /routing/bgp/session

Live state of each BGP peer, read from BIRD and the kernel socket. Status only.

**Backend:** BIRD control socket, `show protocols all "<name>"`, reply code 1006, text parsed by field label; TCP counters from `INET_DIAG`.

There is no JSON. See "Talking to BIRD" in the shared model. Field labels below were read from v3.2.4 and are checked against 3.4.0 by the parsers' fixtures, which the first lab round takes from the built binary (A-623). A label that changed fails a test by name.

### Settings
None. Status only. Everything is set on `/routing/bgp/peer`.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| name | `show protocols`, code 1002 | name | MVP |  |
| state | `BGP state:` | established | MVP | Idle, Connect, Active, OpenSent, OpenConfirm, Established, Close |
| protocol-state | `show protocols` State and Info columns | - | MVP | up, down, start, stop, with Info text |
| uptime | `show protocols` Since column, compared with now | uptime | MVP | Only while Established. `timeformat protocol` with the offset |
| last-started | `Since` column, tracked by the controller | last-started, last-stopped | MVP | BIRD gives only the time of the last change |
| last-stopped | `Since` column, tracked by the controller | last-started, last-stopped | MVP | BIRD gives only the time of the last change |
| last-error | `Last error:` | last-notification | MVP | Full string |
| last-error-class | Prefix of `Last error:` | - | MVP | `Error:`, `Socket:`, `Received:`, `BGP Error:`, `Automatic shutdown:`, from `bgp_err_classes` |
| last-notification-received | `Last error:` when the class is `Received:` | input.last-notification | MVP | BIRD keeps only the last error. Empty if a newer non-notification error replaced it |
| last-notification-sent | `Last error:` when the class is `BGP Error:` | output.last-notification | MVP | Same limit |
| notification-history | BIRD log, `debug states` | - | MVP |  |
| neighbor-address | `Neighbor address:` | remote.address | MVP |  |
| neighbor-as | `Neighbor AS:` | remote.as | MVP |  |
| local-as | `Local AS:` | local.as | MVP |  |
| neighbor-id | `Neighbor ID:` | remote.id | MVP |  |
| source-address | `Source address:` | local.address | MVP |  |
| session-flags | `Session:` | ibgp, ebgp | MVP | Words such as external, internal, multihop, route-reflector, AS4, when present |
| local-capabilities | Block under `Local capabilities` | local.capabilities | MVP | Multiprotocol, Route refresh, Extended next hop, Extended message, Graceful restart, 4-octet AS numbers, ADD-PATH, Enhanced refresh, Long-lived graceful restart, Hostname, Role, with their sub-lines |
| neighbor-capabilities | Block under `Neighbor capabilities` | remote.capabilities | MVP | Same list |
| negotiated-role | `Role:` in capability blocks | remote.role | MVP |  |
| hold-time | `Hold timer:` `<remaining>/<limit>` | hold-time, restart-timer | MVP | Limit is the negotiated value |
| hold-timer-remaining | `Hold timer:` `<remaining>/<limit>` | hold-time, restart-timer | MVP | Limit is the negotiated value |
| keepalive-time | `Keepalive timer:` `<remaining>/<limit>` | keepalive-time, keepalive-timer | MVP |  |
| keepalive-timer-remaining | `Keepalive timer:` `<remaining>/<limit>` | keepalive-time, keepalive-timer | MVP |  |
| send-hold-timer | `Send hold timer:` | - | MVP |  |
| tx-pending | `TX pending:` | - | MVP | Bytes in the socket buffer. A growing value means a stalled peer |
| error-wait-timer | `Error wait:` | - | MVP |  |
| connect-delay-timer | `Connect delay:` | - | MVP |  |
| restart-timer | `Restart timer:` | restart-timer | MVP |  |
| neighbor-graceful-restart | `Neighbor graceful restart active`, `Neighbor GR:` | remote.gr-restart | MVP |  |
| ll-stale-timer | `LL stale timer:` | - | MVP |  |
| tcp-ao-state | `TCP-AO:` block | - | MVP | Keys and packet counts |
| channel-state | `State:` in each `Channel` block | - | MVP | Per family |
| import-state | `Import state:`, `Export state:` | - | MVP | Per family |
| export-state | `Import state:`, `Export state:` | - | MVP | Per family |
| channel-table | `Table:` | routing-table | MVP | Per family |
| channel-preference | `Preference:` | - | MVP | Per family |
| input-filter-name | `Input filter:`, `Output filter:` | - | MVP | Per family |
| output-filter-name | `Input filter:`, `Output filter:` | - | MVP | Per family |
| limits | `Import limit`, `Receive limit`, `Export limit`, `Action:` lines | limit-exceeded | MVP | With a flag if hit |
| prefixes-received | `show route import table <p>.<c> count`, code 0014 | prefix-count | MVP | Per family. Needs `import-table=yes`. Otherwise `Import updates` received minus withdraws, marked approximate |
| prefixes-accepted | `Routes:` `<n> imported` | prefix-count | MVP | Per family |
| prefixes-filtered | `Routes:` `<n> filtered` | - | MVP | Per family. Needs `keep-filtered=yes`, otherwise that word is absent |
| prefixes-advertised | `Routes:` `<n> exported` | - | MVP | Per family |
| prefixes-preferred | `Routes:` `<n> preferred` | - | MVP | Per family. How many of ours won selection |
| route-change-stats | `Route change stats:` table | - | MVP | Per family: received, rejected, filtered, ignored, RX limit, limit, accepted, for Import updates, Import withdraws, Export updates, Export withdraws |
| updates-in | `Route change stats:`, sums | input.messages | MVP | These are route changes, not BGP UPDATE messages |
| updates-out | `Route change stats:`, sums | input.messages | MVP | These are route changes, not BGP UPDATE messages |
| bytes-in | `INET_DIAG` `tcp_info`, `tcpi_bytes_received`, `tcpi_bytes_acked` | remote.bytes, local.bytes | MVP | Socket found by its 4-tuple. Resets with the session |
| bytes-out | `INET_DIAG` `tcp_info`, `tcpi_bytes_received`, `tcpi_bytes_acked` | remote.bytes, local.bytes | MVP | Socket found by its 4-tuple. Resets with the session |
| segments-in | `INET_DIAG` `tcp_info`, `tcpi_segs_in`, `tcpi_segs_out` | - | MVP | Transport level |
| segments-out | `INET_DIAG` `tcp_info`, `tcpi_segs_in`, `tcpi_segs_out` | - | MVP | Transport level |
| established-transitions | BIRD's log, `debug states` | - | MVP | Counted from the log, so a flap between polls isn't missed |
| bfd-state | `show bfd sessions`, by the peer's address | - | MVP | The BFD session serving this peer, and its state. |
| limit-hit | The channel's limit `Action:` lines, and the core's own record | - | MVP | A limit acted, and clear-limit or limit-restart-after hasn't undone it. |
| messages-in, messages-out | Not printed by BIRD 3.4.0, as far as its source was read | remote.messages, local.messages | Later | BIRD counts these, but the code that prints them is inside `#if 0` in `bgp_show_proto_info`. Kept Later by A-03 unless the first lab round finds the block enabled in 3.4.0. Options: carry a patch that enables it, whose labels are `Rcvd messages:` and `Sent messages:`, or leave out. `updates-in` and `updates-out` stand in |
| end-of-rib | Not printed by BIRD | remote.eor, local.eor | Later | Could be derived from `debug` logs (unverified) |

### Actions
| Action | What it does | Tier |
|---|---|---|
| show-routes | The route inspector. | MVP |
| reset | Restarts the session. | MVP |
| refresh-in | Asks the peer to send its routes again. | MVP |
| resend-out | Sends this side's routes again. | MVP |
| reload-filters | Runs the chains again on what's held. | MVP |
| clear-limit | Enables a peer a limit stopped. | MVP |
| stop | Disables the session until reset or the next commit. | MVP |
| lookup | Every candidate for an address or prefix, from every peer, with its attributes. | MVP |
| capture | `/tool/capture` preset for this session's TCP port | Later |

**Route inspector.** `show-routes peer=<name> view=<view> [family] [prefix] [limit]`:

| View | Meaning | BIRD command | Needs |
|---|---|---|---|
| received | Everything received, before import filter | `show route import table <p>.<c> all` | `import-table=yes` |
| accepted | After import filter, in the table | `show route protocol <p> all` | |
| filtered | Rejected by the import filter | `show route filtered protocol <p> all` | `keep-filtered=yes` |
| candidates-out | Before export filter | `show route preexport <p> all` | |
| advertised | After export filter | `show route export <p> all` | |
| rejected-out | Rejected by the export filter | `show route noexport <p> all` | |
| sent | Exactly as sent, after BGP changes the attributes | `show route export table <p>.<c> all` | `export-table=yes` |

Each route also shows its flags: GR-stale and LLGR-stale, OTC, and its RPKI state when a cache is configured. `/ip/route explain` (or `/ipv6/route explain`) on a BGP route compares the winner with each candidate step by step, in BIRD's order (local preference, AS path length, origin, MED, eBGP over iBGP, IGP distance, router id), labelled as computed by Flintwall from that order.

Output is structured: prefix, next hop, AS path, origin, local-pref, MED, communities, large communities, plus the raw text of each route. Parsed from reply codes 1007 and 1008. Results are limited to 1000 routes by default (design), with a paged API, because BIRD's guide warns that demanding queries can overload the daemon. A read that BIRD answered with an error for one family (a peer that does not carry it) is left out while the other family answered; a read that ended some other way (a closed socket, a timeout, a reply over the limit) leaves what was read, with `incomplete` true and `error` saying why, so a cut list does not read as whole. Each page is read from the start of the table and skipped to `after`: page n costs n pages of BIRD's work (ROUTES-PAGE-1).

### Validation
Not applicable: this object has no settings. The inspector refuses a view whose required option is off and says which to enable.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Saved-advertisements dump | Session commands | `show-routes view=sent` shows the same content |
| `.affinity`, `.procid` | Session fields | Scheduling detail with no BIRD equivalent |
| `limit-exceeded` as its own command `clear` | Session commands | Provided as `clear-limit` |

---

## /routing/bgp/session/history

One row per established period of each session, on the state dataset, so it survives a reboot, as PPP's session history does.

**Backend:** the core, from BIRD's log with `debug states` on each peer, and the decoded notification.

### Settings
None. Status only.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| peer | BIRD | - | MVP | The peer's name. |
| start | BIRD | - | MVP | When it was established. |
| end | BIRD | - | MVP | When it ended, empty while it lasts. |
| duration | BIRD | - | MVP | How long it lasted. |
| end-reason | BIRD | - | MVP | What ended it. |
| notification-code | BIRD | - | MVP | By name. |
| notification-subcode | BIRD | - | MVP | By name. |
| shutdown-message | BIRD | - | MVP | RFC 9003's text, if any. |
| down-before | BIRD | - | MVP | How long it was down before this period. |

### Actions
None.

### Validation
Not applicable: this object has no settings.

### Omitted
None.

---

## /routing/ospf/instance

One OSPF process: OSPFv2 for IPv4, or OSPFv3 for IPv6 or IPv4.

**Backend:** BIRD `protocol ospf v2 <name>` or `protocol ospf v3 <name>`, with exactly one channel. To run both families, create two instances, as BIRD requires.

### Behaviour

**Redistribution and defaults.** BIRD has no `redistribute` keyword; both are compiled into the channel's export filter, on `source` and `krt_source`. `originate-default` compiles as follows: `always` adds a BIRD static default that the kernel protocol never installs and the export filter accepts. `if-installed` accepts the default only when `net = 0.0.0.0/0` is present in the table. Exports use `ospf_metric1` or `ospf_metric2`, and `ospf_tag`, with BIRD's default of `ospf_metric2 = 10000`, `ospf_tag = 0`.

**Firewall.** OSPF uses IP protocol 89 to multicast groups `224.0.0.5`, `224.0.0.6`, `ff02::5` and `ff02::6`. OSPF also sends unicast: to the DR and BDR, on NBMA and ptmp, and retransmissions. Each OSPF interface that isn't passive gets an implicit, visible firewall row (A-357): protocol 89 to the groups and to the interface's own addresses, from that link, shown in the commit preview and the simulator. It can be turned off, with a warning. See [firewall.md](firewall.md). Filtering is not silent.

**Over WireGuard.** WireGuard routes by destination, so hellos to the groups go nowhere unless a peer's allowed addresses cover them, and OSPFv3 needs a link-local address, which a WireGuard device has none of by default. Lint says what's missing: `type=ptp` on a one-peer tunnel or `ptmp` with `neighbors`, the group in the peer's allowed addresses, and for v3 a link-local address on the tunnel.

**Routes.** BIRD writes OSPF routes to the kernel with distance 110, rank 5 (metric 110005). See the shared model. BIRD's `check link` is on by default, so a link loss is seen immediately.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | name | Flintwall store, protocol name by id | MVP | yes |  |
| version | 2, 3 | 2 | version | `protocol ospf v2`, `protocol ospf v3` | MVP | restart |  |
| address-family | auto, ipv4, ipv6 | auto | - | Channel `ipv4 { }` or `ipv6 { }` | MVP | restart | v3 over IPv4 is RFC 5838. v2 is IPv4 only |
| router-id | IPv4 address, or `auto` | auto | router-id | `router id` (per protocol) | MVP | flap | `auto` as for BGP: picked once, never a PPP or DHCP address, and kept (A-107). Node-scoped on an HA pair: two routers with one id break OSPF. A change restarts the instance in BIRD; with BFD sessions in it, on a BIRD release not shown to take that (anything but 3.4.0), the daemon restarts instead (A-3087) |
| vrf | string | main | vrf | `vrf "name"` or `vrf default` | MVP | restart |  |
| routing-table | value, or main, local, default | main | routing-table | Channel `table` | MVP | flap | local and default are refused (A-3354). A change restarts the instance in BIRD; with BFD sessions in it, on a BIRD release not shown to take that (anything but 3.4.0), the daemon restarts instead (A-3087) |
| distance | int, 1-255 | 110 | distance | Channel `preference`, `krt_metric` | MVP | flap | Applies to intra-area, inter-area and external |
| in-filter | string | unset | in-filter-chain | Channel `import filter` | MVP | yes | Filters what goes in the table, not the LSDB |
| out-filter | string | unset | out-filter-chain | Channel `export filter` | MVP | yes | Runs after `redistribute` selection |
| redistribute | list of connected, static, bgp, dhcp, ppp, addon | unset | redistribute | Export filter on `source`, `krt_source` | MVP | yes |  |
| redistribute-metric | int, 1-16777215 | 10000 | - | Filter: `ospf_metric1` or `ospf_metric2` | MVP | yes | BIRD default |
| redistribute-metric-type | 1, 2 | 2 | - | Filter: `ospf_metric1` or `ospf_metric2` | MVP | yes |  |
| redistribute-tag | int, 0-4294967295 | 0 | - | Filter: `ospf_tag` | MVP | yes |  |
| originate-default | never, always, if-installed | never | originate-default | Export filter, plus static for `always` | MVP | yes |  |
| instance-id | int, 0-255 | 0 | instance-id | `instance id` | MVP | flap | Interface may override. A change restarts the instance in BIRD; with BFD sessions in it, on a BIRD release not shown to take that (anything but 3.4.0), the daemon restarts instead (A-3087) |
| rfc1583-compat | yes, no | no | - | `rfc1583compat` | MVP | flap | A change restarts the instance in BIRD; with BFD sessions in it, on a BIRD release not shown to take that (anything but 3.4.0), the daemon restarts instead (A-3087) |
| rfc5838 | yes, no | yes | - | `rfc5838` | MVP | flap | Restricts instance IDs. A change restarts the instance in BIRD; with BFD sessions in it, on a BIRD release not shown to take that (anything but 3.4.0), the daemon restarts instead (A-3087) |
| stub-router | yes, no | no | - | `stub router` | MVP | flap | RFC 6987. Takes this router out of transit, such as before maintenance. Always on, whatever this says, on an HA standby and during graceful shutdown (A-397, A-359) |
| tick | int, seconds | 1 | - | `tick` | MVP | flap | SPF batching |
| ecmp | yes, no | yes | - | `ecmp` | MVP | flap |  |
| ecmp-limit | int, 1-16 | 16 | - | `ecmp ... limit` | MVP | flap |  |
| merge-external | yes, no | no | - | `merge external` | MVP | flap |  |
| graceful-restart | no, aware, yes | aware | - | `graceful restart` | MVP | flap | RFC 3623. Local restart needs the kernel protocol option as well. Unpatched BIRD 3.4.0 sends no Grace LSA (its device protocol drops the interfaces first); the image's build carries a fix and sends one per OSPF version (A-3130) |
| graceful-restart-time | int, seconds | 120 | - | `graceful restart time` | MVP | flap | The grace period in the Grace LSA, read on the wire for OSPFv2 and OSPFv3 on the image's BIRD (A-3130) |
| passive-default | yes, no | no | - | `stub yes` on interfaces that don't say | MVP | flap | Every interface passive unless its row says passive=no. |
| lsa-alarm | int, 1-10000000 | unset | - | Flintwall, from `show ospf` | MVP | yes | `ospf-lsa-count` when the instance's LSDB holds more LSAs than this (the number `show ospf` prints as `Number of LSAs in DB:`), cleared when it falls back to it or under. BIRD has no limit of its own. |
| debug | none, or list | unset | - | `debug` | MVP | yes |  |
| comment | string | unset | comment | `description` | MVP | yes |  |
| disabled | yes, no | no | disabled | `disabled` | MVP | flap |  |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | `show protocols`, code 1002 | inactive | MVP | up, down, start, stop or flush, or not-running when the daemon has no such protocol. A state word alone. |
| state-info | `show protocols` Info | - | MVP | The daemon's own note beside the state, such as Running (text from outside, marked untrusted). |
| since | `show protocols` Since | - | MVP |  |
| last-error | `show protocols all` | - | MVP |  |
| rfc1583-compat | `show ospf`: `RFC1583 compatibility:` | - | MVP | Code 1014 |
| stub-router | `show ospf`: `Stub router:` | - | MVP |  |
| area-count | `show ospf`: `Number of areas:` | - | MVP |  |
| lsa-count | `show ospf`: `Number of LSAs in DB:` | - | MVP |  |
| routes-imported | `Routes:` in the channel block | - | MVP |  |
| routes-exported | `Routes:` in the channel block | - | MVP |  |
| route-change-stats | `Route change stats:` | - | MVP |  |
| router-id-actual | `show protocols all` | router-id | MVP |  |

### Actions
| Action | What it does | Tier |
|---|---|---|
| show-lsdb | The link state database, narrowed by the `area`, `type`, `router` and `self` arguments when given. | MVP |
| show-state | The computed network state. | MVP |
| show-topology | The topology. | MVP |
| restart | Restarts the instance. | MVP |
| reload-filters | Runs the chains again. | MVP |

### Validation
- Error: `version=2` with `address-family=ipv6`.
- Error: `vrf` other than `main` (A-42), or a managed `routing-table`.
- Error: `router-id` 0.0.0.0. An IPv6-only box needs no IPv4 address, as `auto` makes a value (A-621).
- Error: two instances of the same version and family in one VRF and one table, unless their `instance-id` differs.
- Error: `routing-table` belonging to a different VRF from `vrf`. This is the same check as BGP.
- Error: `instance-id` outside the RFC 5838 range for the family when `rfc5838=yes` on v3. Exact ranges are checked by BIRD at `configure check`.
- Error: an instance with no enabled `/routing/ospf/area`: BIRD refuses it ("No configured areas in OSPF").
- Warning: an instance with no `/routing/ospf/interface`.
- Warning: `redistribute` includes `bgp` with no `out-filter`: a full table may be injected.
- Warning: a `distance` that ties with a BGP instance in the same table.
- Warning: `originate-default=always` with no default route anywhere can blackhole traffic.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| `mpls-te-address`, `mpls-te-area` | Instance properties | MPLS traffic engineering is not planned |
| `domain-id`, `domain-tag`, `use-dn` | Instance properties | MPLS VPN loop prevention |
| `out-filter-select` | Instance properties | `redistribute` plus `out-filter` covers selection |
| Per-instance LSA throttle timers | Other OSPF implementations | BIRD has `tick` only |

---

## /routing/ospf/area

An OSPF area within one instance.

**Backend:** an `area <id> { }` block in the instance's BIRD protocol.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | name | Flintwall store | MVP | yes |  |
| instance | `/routing/ospf/instance` name | required | instance | Which protocol | MVP | restart |  |
| area-id | dotted quad (each part 0 to 255) or number to 4294967295 | required | area-id | `area <id>` | MVP | flap | 0.0.0.0 is the backbone |
| type | default, stub, nssa | default | type | `stub`, `nssa` | MVP | flap | All routers in the area must agree |
| no-summaries | yes, no | no | no-summaries | `summary` (inverted) | MVP | flap | Flintwall always writes `summary yes` or `summary no`, because **BIRD's own default is `summary no`**, the inverse of what the common name implies. Stub and NSSA only. `yes` makes a totally stubby area |
| default-cost | int, 1-16777215 | 1000 | default-cost | `default cost` | MVP | flap | BIRD default. Stub and NSSA only |
| default-cost2 | int | unset | - | `default cost2` | MVP | flap | Type 2 default on NSSA |
| default-nssa | yes, no | no | - | `default nssa` | MVP | flap |  |
| nssa-translator | candidate, yes | candidate | nssa-translator | `translator` | MVP | flap | `candidate` is `translator no`, with election. `yes` always translates |
| nssa-translator-stability | int, seconds | 40 | - | `translator stability` | MVP | flap |  |
| ranges | list of `prefix [hidden]` | unset | range (prefix, advertise) | `networks { <prefix> [hidden]; }` | MVP | flap | `advertise=no` is `hidden` |
| external-ranges | list of `prefix [hidden] [tag n]` | unset | - | `external { }` | MVP | flap | NSSA translation |
| stubnets | list of `prefix [hidden] [summary] [cost n]` | unset | - | `stubnet <prefix> { }` | MVP | flap | Alters what stub networks this router announces |
| comment | string | unset | comment | Flintwall store | MVP | yes |  |
| disabled | yes, no | no | disabled | Leaves the area out of generated config | MVP | flap |  |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| area-id | `show ospf`: `Area:` | area-id | MVP |  |
| is-stub | `Stub:` | - | MVP |  |
| is-nssa | `NSSA:` | - | MVP |  |
| transit-capable | `Transit:` | transit-capable | MVP |  |
| nssa-translation | `NSSA translation:` | - | MVP |  |
| interface-count | `Number of interfaces:` | - | MVP |  |
| neighbor-count | `Number of neighbors:` | - | MVP |  |
| adjacent-neighbor-count | `Number of adjacent neighbors:` | - | MVP |  |
| area-networks | `Area networks:` | - | MVP | With hidden and active state |
| area-external-networks | `Area external networks:` | - | MVP |  |

### Actions
| Action | What it does | Tier |
|---|---|---|
| show-lsdb | This area's link state database, read from the instance the area belongs to. | MVP |

### Validation
- Error: `area-id` repeated within one instance.
- Error: `type=stub` or `type=nssa` on the backbone.
- Error: `no-summaries` or `default-cost` on `type=default`. They apply only to stub and NSSA areas.
- Error: `external-ranges`, `nssa-translator`, `default-nssa` when `type` is not `nssa`.
- Error: a virtual link's interface row on the backbone (BIRD).
- Error: `ranges` family different from the instance's.
- Warning: an instance with several areas and no backbone.
- Warning: a stub or NSSA area containing the only path to a redistributing router.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| `nssa-translator=no` | Area properties | BIRD has no way to refuse election. The values are candidate or always |
| `cost` on a range | Area range properties | BIRD's `networks` set takes no per-range cost |
| Dynamic areas | Area flags | Areas are always configured |

---

## /routing/ospf/interface

Which interfaces run OSPF in an area, and how.

**Backend:** an `interface <pattern> [instance <n>] { }` or `virtual link <id> { }` block inside the area block.

### Behaviour

A row applies to `interfaces`, by name or pattern. Patterns survive PPP interfaces coming and going, and BIRD adds and removes the OSPF interface itself as the device appears. On OSPFv2, each network prefix on an interface is its own virtual interface, so `networks` narrows a row to specific prefixes, using BIRD's extended interface clauses. OSPFv3 runs per link and does not take `networks`.

An address-less tunnel on OSPFv2 runs as `type=ptp`. BIRD handles it as unnumbered and uses the interface ID in the router LSA.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| area | `/routing/ospf/area` name | required | area | Which `area` block | MVP | flap |  |
| interfaces | list of names or patterns | unset | interfaces | `interface "<pattern>"` | MVP | flap | A leading `-` leaves an interface out. BIRD takes the first pattern that matches, so exclusions are written first |
| networks | list of prefixes | unset | networks | Extended clause, `interface "x" <prefix>`, once for each pattern and network | MVP | flap | OSPFv2 only |
| instance-id | int, 0-255 | unset | instance-id | `interface ... instance <n>` | MVP | flap | Several OSPF instances on a link |
| type | broadcast, nbma, ptp, ptmp, auto | auto | type | `type broadcast`, `nonbroadcast`, `pointopoint`, `pointomultipoint` | MVP | flap | Auto: BIRD detects the network type. `broadcast` cannot be used on unnumbered networks |
| cost | int, 1-65535 | 10 | cost | `cost` | MVP | yes | BIRD default. 65535 on an HA standby, so the active wins on stub links too (A-397, A-657) |
| priority | int, 0-255 | 1 | priority | `priority` | MVP | flap | 0 is not eligible for DR |
| hello-interval | int, seconds | 10 | hello-interval | `hello` | MVP | flap | Must match on a link |
| dead-interval | int, seconds | 40 | dead-interval | `dead`, or `dead count` | MVP | flap | BIRD default `dead count` 4 (`DEADC_D` in `ospf.h`) times hello |
| retransmit-interval | int, seconds | 5 | retransmit-interval | `retransmit` | MVP | flap |  |
| transmit-delay | int, seconds | 1 | transmit-delay | `transmit delay` | MVP | flap |  |
| wait-interval | int, seconds | unset | - | `wait` | MVP | flap |  |
| poll-interval | int, seconds | 20 | - | `poll` | MVP | flap | NBMA |
| passive | auto, yes, no | auto | passive | `stub yes` | MVP | flap | Announced, sends no hellos, listens to nothing |
| auth | none, simple, keyed-md5, keyed-sha1, hmac-sha1, hmac-sha256, hmac-sha384, hmac-sha512 | none | auth | `authentication`, `algorithm` | MVP | flap | As BIRD names them, keyed and HMAC kept apart, as both exist for SHA-1. Compiled to `authentication cryptographic` with `algorithm keyed md5`, `hmac sha256` and so on. RFC 5709 and RFC 7166 recommend HMAC-SHA-256. `simple` is OSPFv2 only and weak |
| auth-key | secret string | unset | auth-key | `password` | MVP | flap | Masked |
| auth-id | int, 0-255 | 1 | auth-id | `password ... { id }` | MVP | flap | BIRD numbers by order when unset. Some implementations refuse 0 |
| use-bfd | yes, no | no | use-bfd | `bfd` | MVP | flap | One BFD session per neighbour. A change restarts what runs it: turning it on for an instance with no BFD session restarts that OSPF instance (its adjacencies drop and form again), and any change where the instance already holds BFD sessions is made inside the configure on BIRD 3.4.0 (the sessions end or start, the daemon stays), and restarts the routing daemon on any other version (every BGP and OSPF session drops and forms again), as BIRD 3.2.4 ends in a segmentation fault when an instance with BFD sessions is stopped or reconfigured out of them. |
| ecmp-weight | int, 1-256 | 1 | - | `ecmp weight` | MVP | flap |  |
| check-link | yes, no | yes | - | `check link` | MVP | flap |  |
| ttl-security | no, yes, tx-only | no | - | `ttl security` | MVP | flap | BIRD: interferes with virtual links |
| rx-buffer | value, or auto, normal, large | auto | - | `rx buffer` | MVP | flap | Not readable in the lab: with the buffer at 256 and tx-length 256, an adjacency to a router with sixty external routes behind it still reaches Full on both versions, as the lab router keeps its packets to the size the box announces. |
| tx-length | int | unset | - | `tx length` | MVP | flap | Default wording (unverified) |
| link-lsa-suppression | yes, no | no | - | `link lsa suppression` | MVP | flap | OSPFv3, ptp and ptmp |
| strict-nonbroadcast | yes, no | no | - | `strict nonbroadcast` | MVP | flap | NBMA only: no hello goes to a neighbour that is not listed. Not readable in the lab: a router that polls the box reaches Full with the setting on or off. |
| real-broadcast | yes, no | no | - | `real broadcast` | MVP | flap | Non-standard workaround. Acts on broadcast and point-to-point interfaces only (BIRD's interface code), where hellos go to the broadcast address instead of the OSPF multicast group; ignored on point-to-multipoint and non-broadcast. |
| ptp-netmask | auto, yes, no | auto | - | `ptp netmask` | MVP | flap | Interoperability only |
| ptp-address | auto, yes, no | auto | - | `ptp address` | MVP | flap | BIRD: no for unnumbered with graceful restart, otherwise yes |
| tx-class | int | unset | - | `tx class`, `dscp`, `priority` | MVP | flap |  |
| neighbors | list of IP `[eligible]` | unset | - | `neighbors { }` | MVP | flap | Required on NBMA and ptmp. Link-local on OSPFv3 |
| vlink-neighbor-id | IPv4 router ID | unset | vlink-neighbor-id | `virtual link <id>` | MVP | flap | The row is a virtual link. `interfaces` must be empty |
| vlink-transit-area | `/routing/ospf/area` name | unset | vlink-transit-area | Which area block holds the link | MVP | flap | Not the backbone |
| comment | string | unset | comment | Flintwall store | MVP | yes |  |
| disabled | yes, no | no | disabled | Leaves the block out | MVP | flap |  |

### Status (read-only)
Read from `show ospf interface`, code 1015.

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| interface | `Interface <name> ...` | interface | MVP | Also `(peer ...)`, `(prefix)` or `(IID n)` |
| network-type | `Type:` | type | MVP |  |
| area | `Area:` | area | MVP |  |
| state | `State:` | state | MVP | down, loopback, waiting, ptp, drother, backup, dr, with `(stub)` |
| priority | `Priority:` | priority | MVP |  |
| cost | `Cost:` | cost | MVP |  |
| ecmp-weight | `ECMP weight:` | - | MVP |  |
| hello-timer | `Hello timer:` | - | MVP | Configured seconds |
| poll-timer | `Poll timer:` | - | MVP |  |
| wait-timer | `Wait timer:` | - | MVP |  |
| dead-timer | `Dead timer:` | - | MVP |  |
| retransmit-timer | `Retransmit timer:` | - | MVP |  |
| dr-id | `Designated router (ID):`, `(IP):` | dr | MVP |  |
| dr-address | `Designated router (ID):`, `(IP):` | dr | MVP |  |
| bdr-id | `Backup designated router (ID):`, `(IP):` | bdr | MVP |  |
| bdr-address | `Backup designated router (ID):`, `(IP):` | bdr | MVP |  |
| matched-devices | Device lookup | - | MVP | What the pattern matches now |

### Actions
| Action | What it does | Tier |
|---|---|---|
| show-neighbors | The neighbours on this row's interfaces, as /routing/ospf/neighbor rows: the instance's neighbours whose interface the row's names and patterns take (the first that matches decides, a leading `-` leaves one out). | MVP |

### Validation
- Error: `interfaces` empty with no `vlink-neighbor-id`, or both set. Error: `interfaces` with only exclusions (`-` patterns), which run OSPF on nothing.
- Error: a virtual link in the backbone, or `ttl-security` on a virtual link.
- Error: `networks` on OSPFv3. `auth=simple` on OSPFv3.
- Error: `auth` not `none` with no `auth-key`, or the reverse.
- Error: `neighbors` mixing link-local and global on OSPFv3 (BIRD).
- Error: `dead-interval` at or below `hello-interval`.
- Error: `use-bfd` while the VRF's only `/routing/bfd` block is disabled. With none, the implicit block is used.
- Error: `auth` other than `none` with no `auth-key`, or `simple` on OSPFv3.
- Warning: an interface on WireGuard with what OSPF needs there missing, as Behaviour says.
- Error: a pattern matching a member of a different VRF from the instance's. BIRD would ignore it silently.
- **N-OSPF-PRIORITY:** `priority=0` on every router on a broadcast link: none becomes the designated router.
- Error: `type=broadcast` on an interface with no proper prefix (BIRD).
- Warning: `type=broadcast` on a tunnel, where PTP is the norm.
- Warning: `hello-interval` not matching another row in this config on the same link.
- Warning: an interface with `passive=no` and no firewall zone. The input allow cannot be placed.
- Warning: `passive=no` on an interface in an internet-facing zone.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| `ptp-unnumbered` type | Interface properties | BIRD treats a PTP interface with no address as unnumbered, so a separate type adds nothing |
| `auth-keys` as a list here | Earlier drafts | Keys are secrets with their own times, so they're rows of `/routing/ospf/auth-key` |
| `secondary` | Earlier drafts, from 3.2.4 | Not in BIRD 3.4.0's OSPF interface grammar (`proto/ospf/config.Y`) |
| Stub router for a time after boot | RFC 6987 | BIRD's `stub router` is on or off. `stub-router` is set for `graceful-shutdown-wait` before a planned reboot (A-359), and a timed one after boot is Later |
| `ptmp-broadcast` type | Interface properties | BIRD has only `ptmp` |
| `prefix-list` | Interface properties | `networks` covers selection |
| Per-area demand circuits, `lls` and similar | Other OSPF implementations | BIRD has no such option |

---

## /routing/ospf/auth-key

More keys for an OSPF interface row, each with times, so a key changes without dropping adjacencies.

**Backend:** the interface's `password "..." { id; algorithm; generate from; generate to; accept from; accept to; }` blocks, after the row's own `auth-key`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| interface | `/routing/ospf/interface` name | required | - | The interface's `password` blocks | MVP | flap | The OSPF interface row. |
| key-id | int, 0-255 | required | - | `password ... { id }` | MVP | flap | The key's id. |
| key | secret string | required | - | `password "..."` | MVP | flap | The key. |
| algorithm | none, simple, keyed-md5, keyed-sha1, hmac-sha1, hmac-sha256, hmac-sha384, hmac-sha512 | unset | - | `password ... { algorithm }` | MVP | flap | The interface's auth when unset. |
| generate-from | string | unset | - | `generate from` | MVP | flap | Send with it from this time, as BIRD's date format. |
| generate-to | string | unset | - | `generate to` | MVP | flap | Stop sending with it. |
| accept-from | string | unset | - | `accept from` | MVP | flap | Accept it from this time. |
| accept-to | string | unset | - | `accept to` | MVP | flap | Stop accepting it. |
| comment | string | unset | - | Flintwall store | MVP | yes | A note for operators. Has no effect. |
| disabled | yes, no | no | - | Left out | MVP | flap | Keep the configuration, but don't apply it. |

### Status (read-only)
Nothing to show: the key is a setting, and an interface's own status says whether it authenticates.

### Actions
None.

### Validation
- Error: a key for an interface row with `auth=none`.
- Error: two keys of one row with the same `key-id`, or one equal to the row's `auth-id`.
- Error: `generate-to` before `generate-from`, or `accept-to` before `accept-from`.
- Warning: a time not ahead of every key's, when nothing would be generated with.

### Omitted
None.

---

## /routing/ospf/neighbor

OSPF neighbours, read from BIRD. Status only.

**Backend:** BIRD control socket, `show ospf neighbors`, code 1013; columns `Router ID`, `Pri`, `State`, `DTime`, `Interface`, `Router IP`.

### Settings
None. Status only. Static neighbours are `neighbors` on `/routing/ospf/interface`.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| instance | Which protocol | instance | MVP |  |
| area | `show ospf interface`, joined by interface | area | MVP |  |
| router-id | `Router ID` column | router-id | MVP |  |
| priority | `Pri` column | priority | MVP |  |
| state | `State` column, left of the slash | state | MVP | Normalised to lower case: down, attempt, init, 2-way, exstart, exchange, loading, full |
| position | `State` column, right of the slash | - | MVP | ptp, dr, bdr, other |
| timeout | `DTime` column | timeout | MVP |  |
| interface | `Interface` column | interface | MVP |  |
| address | `Router IP` column | address | MVP |  |
| dr | `show ospf interface` | dr, bdr | MVP | Per link, so the same on all neighbours of that link |
| bdr | `show ospf interface` | dr, bdr | MVP | Per link, so the same on all neighbours of that link |
| adjacency-since | BIRD's log, `debug states` | adjacency | MVP | BIRD does not print it. Reset when BIRD restarts |
| state-changes | BIRD's log, `debug states` | state-changes | MVP | From the log, so a flap between polls isn't missed. A neighbour in ExStart or Exchange for 60 s raises an alarm naming an MTU mismatch as the likely cause |

### Actions
| Action | What it does | Tier |
|---|---|---|
| show-lsdb | The link state advertisements this neighbour's router originated (the instance's database, narrowed to that router). | MVP |

### Validation
Not applicable: this object has no settings.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| ls-retransmits, ls-requests, db-summaries | Neighbour fields | BIRD does not print these. Would need a patched daemon |

---

## /routing/bfd

BFD session parameters, per interface, per peer or for multihop, plus session status.

**Backend:** BIRD `protocol bfd`, one per VRF in use, with `/routing/bird`'s `bfd-*` options. Live sessions are `/routing/bfd/session`. Its worker runs on a dedicated thread in BIRD 3.

### Behaviour

BIRD chooses a session's config from exactly one definition: an `interface` block for a direct session, the `multihop` block for a multihop one, or defaults if none applies. There is no layering. So each `/routing/bfd` row maps to one block, and the most specific match wins when Flintwall generates them, with pattern order preserved.

BGP may set its own values in a `bfd { ... }` block on the peer (see `bfd-*` on `/routing/bgp/peer`). OSPF takes them only from `/routing/bfd`. A BFD session comes into being when BGP or OSPF asks for one, or from `neighbor` here. A row is not needed for a session to exist. If there is none, an implicit block with these defaults is used, shown as a read-only row with `implicit=yes` and never written to config, so nothing is made behind the operator's back (the audit's Wrong 21). A `/ip/route` or `/ipv6/route` with `check-gateway=bfd` asks for a `neighbor` session to its gateway, whose state withdraws and returns the route as a check does.

BIRD's default of 10 ms minimum receive invites unstable sessions over PPPoE and L2TP, so Flintwall writes explicit values. Defaults are a detection time of about 0.9 s (design).

**Source ports.** RFC 5881 says a single-hop session's control packets come from a source port in 49152-65535. BIRD 3.4.0 asks for a high port (`SKF_HIGH_PORT` in `proto/bfd/packets.c`), but `sk_set_high_port()` in `sysdep/unix/io.c` acts only where `IP_PORTRANGE` exists, which Linux doesn't have. So the port comes from the kernel's `net.ipv4.ip_local_port_range`, 32768-60999 by default, and a session may start from a port below 49152. Flintwall carries no patch for it and leaves the range alone (A-629). A peer that enforces the RFC's range may drop such a session; most don't check.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | - | Flintwall store | MVP | yes |  |
| scope | interface, multihop, neighbor | interface | - | `interface { }`, `multihop { }`, `neighbor` | MVP | flap | Only one `multihop` per VRF |
| vrf | string | main | vrf | `vrf "name"` or `vrf default` | MVP | restart | Creates the VRF's BFD protocol when first used |
| interfaces | list of names or patterns | unset | interfaces | `interface "<pattern>"` | MVP | flap | `scope=interface`. Patterns survive PPP reconnects. A leading `-` leaves one out, written first as BIRD takes the first match. Two blocks that can match one interface: the first in the list is used. Only exclusions is an error (E-BFD-SCOPE) |
| neighbor-address | IP | unset | addresses | `neighbor <ip>` | MVP | flap | `scope=neighbor`. Explicit session with no client protocol |
| neighbor-interface | string | unset | - | `neighbor ... dev` | MVP | flap |  |
| neighbor-local-address | string | unset | - | `neighbor ... local` | MVP | flap | An address or an interface (resolved as for a BGP peer's `local-address`, E-BFD-NEIGHBOR). Required by BIRD for a multihop neighbor. Node-scoped on an HA pair |
| neighbor-multihop | yes, no | no | - | `neighbor ... multihop` | MVP | flap |  |
| min-tx | duration | 300ms | min-tx | `min tx interval` | MVP | flap | Design. BIRD default 100 ms. Used only when up |
| min-rx | duration | 300ms | min-rx | `min rx interval` | MVP | flap | Design. BIRD default 10 ms |
| idle-tx | duration | 1s | - | `idle tx interval` | MVP | flap | Used while the session is not up |
| multiplier | int, 1-255 | 3 | multiplier | `multiplier` | MVP | flap | Design. BIRD default 5 |
| passive | yes, no | no | - | `passive` | MVP | flap | Sends nothing until the peer does |
| authentication | none, simple, keyed-md5, keyed-sha1, meticulous-keyed-md5, meticulous-keyed-sha1 | none | - | `authentication` | MVP | flap | Interface scope only in the synopsis |
| password | secret string | unset | keyring | `password` | MVP | flap | Masked |
| password-id | int | unset | keyring | `password ... { id }` | MVP | flap |  |
| comment | string | unset | comment | Flintwall store | MVP | yes |  |
| disabled | yes, no | no | disabled | Leaves the block out | MVP | flap |  |

### Status (read-only)
Source is `show bfd sessions all`. Field labels are literal.

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| sessions | BIRD | - | MVP | Sessions using this block. |
| implicit | BIRD | - | MVP | A block the core made for use-bfd with none configured, shown read-only and never written to config. |

### Actions

### Validation
- Error: more than one `scope=multihop` row in a VRF.
- Error: `scope=neighbor` with no `neighbor-address`.
- Error: `neighbor-multihop=yes` with no `neighbor-local-address` (BIRD). Error: `neighbor-local-address` an interface with no single static address of the neighbour's family, or a pool.
- Error: `min-tx`, `min-rx` of 0, or `multiplier` of 0.
- Error: `authentication` not `none` with no `password`.
- **N-BFD-FAST:** `min-tx` or `min-rx` below 100 ms. BIRD says practical minimums are tens of ms, and tunnels are usually slower.
- **N-BFD-MULTIHOP-AUTH:** a `scope=multihop` block with `authentication=none`: RFC 5883 says multihop sessions should authenticate, and `meticulous-keyed-sha1` is the strongest BIRD has.
- Warning: detection time above the BGP hold time, where BFD adds nothing.
- Warning: an interface pattern matching members of other VRFs.
- Warning: overlapping addresses across VRFs with multihop BFD. BIRD says any instance can pick up a matching request.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| `forbid-bfd` | BFD configuration properties | BIRD has no equivalent. Set `use-bfd=no` on the client, and `accept` narrows the rest |
| `accept`, `strict bind`, `zero udp6 checksum rx` here | BIRD's BFD protocol | Per protocol, not per block, so they're `/routing/bird bfd-*` |
| Echo mode, demand mode | RFC 5880 | BIRD doesn't implement echo, and shows demand mode in status only |
| Micro-BFD on bond members | RFC 7130 | BIRD doesn't have it. LACP covers member failure |
| `alias-list` | BFD configuration properties | A `neighbor` row covers explicit addresses. Would otherwise depend on the firewall list changing |
| `keyring` as a shared object | BFD authentication menus | BIRD keeps keys inline, with `password`. Could return in Later |
| Key lifetimes on BFD passwords | BIRD | Rarely needed for BFD, and available through a Later change to `password` |

---

## /routing/bfd/session

Each BFD session, read from BIRD. Status only. Triggers watch this, not `/routing/bfd`, whose rows are parameters.

**Backend:** `show bfd sessions all`, code 1020. Field labels are those of 3.4.0's source until the first lab round replaces the fixtures with the built binary's output (A-623).

### Settings
None. Status only.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| address | BIRD | - | MVP | From BIRD. |
| interface | BIRD | - | MVP | From BIRD. |
| session-type | BIRD | - | MVP | Direct or Multihop. |
| state | BIRD | - | MVP | AdminDown, Down, Init or Up. |
| multihop | BIRD | - | MVP | From BIRD. |
| state-changes | BIRD | - | MVP | From BIRD's log. |
| remote-state | BIRD | - | MVP | From BIRD. |
| last-change | BIRD | - | MVP | From BIRD. |
| local-diagnostic | BIRD | - | MVP | Why it went down. |
| remote-diagnostic | BIRD | - | MVP | From BIRD. |
| local-discriminator | BIRD | - | MVP | From BIRD. |
| remote-discriminator | BIRD | - | MVP | From BIRD. |
| transmit-timer | BIRD | - | MVP | From BIRD. |
| detect-timer | BIRD | - | MVP | From BIRD. |
| local-min-tx | BIRD | - | MVP | From BIRD. |
| local-min-rx | BIRD | - | MVP | From BIRD. |
| local-multiplier | BIRD | - | MVP | From BIRD. |
| remote-min-tx | BIRD | - | MVP | From BIRD. |
| remote-min-rx | BIRD | - | MVP | From BIRD. |
| remote-multiplier | BIRD | - | MVP | From BIRD. |
| local-demand | BIRD | - | MVP | From BIRD. |
| remote-demand | BIRD | - | MVP | From BIRD. |
| auth-type | BIRD | - | MVP | From BIRD. |
| client | BIRD | - | MVP | The peers, neighbours and routes that asked for it. |
| history | BIRD | - | MVP | Each change, with its diagnostic, from BIRD's log. |

### Actions
| Action | What it does | Tier |
|---|---|---|
| show-sessions | Filtered by address, interface, family, direct or multihop. | MVP |

### Validation
Not applicable: this object has no settings.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| packets-in, packets-out | BFD counters | BIRD doesn't print them. A firewall counter could, Later |

---

## /routing/filter

Structured route-policy chains compiled to BIRD filters; ordered rows, one match set and one action set per row.

**Backend:** BIRD `filter` and `function` definitions, generated once per family per chain as typed BIRD 3 functions, checked with `bird -p` (A-622), applied with `configure soft` and `reload filters`.

### Behaviour

**Evaluation.** Rows run in their order in the list, moved with `place-before` as other ordered objects are. If every `match-*` on a row holds, its `set-*` values apply, then its `action`. `accept` and `reject` end the evaluation. `continue` goes to the next row. `jump` calls another chain: an `accept` or `reject` there ends everything, and a `return` row or falling off its end comes back to the row after the jump. Falling off the end of the chain a peer or instance names applies that chain's `default-action`, which starts at `reject` (A-625). On export, a route `network`, `default-originate` or `redistribute` selects is announced unless the chain rejects it, and any other route only if the chain accepts it (A-626). Compiled output always ends in an explicit `accept` or `reject`, since BIRD filters are required to.

**Per-family compile.** A BIRD prefix set is one family. Each chain is compiled once per family, with rows for the other family dropped. So a single chain can hold IPv4 and IPv6 rows.

**Attaching.** Chains are used by `in-filter` and `out-filter` on BGP peers and OSPF instances. Direction is known from where it is used, so `set-next-hop` compiles to `bgp_next_hop = ip` on export, which BIRD keeps because it is set explicitly (`bgp_use_next_hop`), and to `gw = ip` on import. Changing a gateway in a *kernel* protocol export filter does not work, per BIRD, so all import-side changes are done on the source channel, and never there.

**`set-pref-src`** compiles to `krt_prefsrc = ip`. This is how a BGP-learned default gets a source address:

```text
/routing/filter chain=from-transit order=10 match-prefix=0.0.0.0/0 set-pref-src=192.0.2.1 action=accept
/routing/filter chain=from-transit default-action=reject
/routing/bgp/peer name=transit-a in-filter=from-transit
```

BIRD requires it to be an address on the router. If it is not, the kernel rejects the route and the dynamic view shows `apply-error`. The commit warns about this ahead of time.

**As-path regex.** BIRD has `bgpmask`, not regular expressions: `?` for one AS, `*` for any sequence, `+` for one or more of the previous. `match-as-path` accepts the common regex subset and compiles it to a mask:

| Pattern | Means | Compiles to |
|---|---|---|
| `^$` | Empty path | `bgp_path.len = 0` |
| `^64500_` | First AS | `[= 64500 * =]` |
| `_64500$` | Origin AS | `[= * 64500 =]` |
| `_64500_` | Contains AS | `[= * 64500 * =]` |
| `^64500_64501$` | Exact path | `[= 64500 64501 =]` |
| `^64500_._64502$` | One AS between | `[= 64500 ? 64502 =]` |
| `^64500+_` | Repeats | `[= 64500+ * =]` |

Anything else (alternation, classes, partial ASNs) is a **commit error** naming the unsupported part. A filter that quietly matched the wrong thing would be worse. Use `match-as-path-mask` for a mask directly, or `raw`.

**Raw escape hatch.** A row with `action=raw` holds literal BIRD filter statements in `raw`. It is marked in every view as `raw BIRD text` and has no validation beyond `configure check`, and the impact preview cannot reason about it. It is also tied to the BIRD major version, so a BIRD upgrade may break it. Upgrades list every raw row. BIRD 3 needs braces on `case` labels with several statements, for one.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| chain | string | required | chain | `filter fw_<id>` | MVP | yes |  |
| default-action | accept, reject | reject | - | Final statement | MVP | yes | Set on the chain, shown once per chain |
| match-prefix | list of prefix with optional `{low,high}`, `+`, `-` | unset | dst | `net ~ [ 192.0.2.0/24{24,28} ]` | MVP | yes | `{low,high}` matches lengths in range. `+` is the prefix and everything longer. `-` is the prefix and everything shorter |
| match-prefix-list | list | unset | - | `net ~ pl_<id>_4` | MVP | yes | /routing/prefix-list names. Any of them. |
| match-prefix-length | string | unset | dst-len | `net.len ~ [low..high]` | MVP | yes |  |
| match-as-path | string | unset | bgp-as-path | `bgp_path ~ [= ... =]` | MVP | yes | See the table above |
| match-as-path-mask | string | unset | - | `bgp_path ~ [= ... =]` | MVP | yes |  |
| match-as-path-list | list | unset | - | `bgp_path ~ <mask>` for each | MVP | yes | /routing/as-path-list names. Any of them. |
| match-as-path-length | string | unset | bgp-path-len | `bgp_path.len` | MVP | yes |  |
| match-first-as | int, or list | unset | - | `bgp_path.first` | MVP | yes |  |
| match-origin-as | int, or list | unset | - | `bgp_path.last` | MVP | yes |  |
| match-community | list of `a:b` | unset | bgp-communities | `(a,b) ~ bgp_community` | MVP | yes | Any of the list. Also `*` for a wildcard, compiled to a set |
| match-large-community | list of `a:b:c` | unset | bgp-large-communities | `(a,b,c) ~ bgp_large_community` | MVP | yes |  |
| match-ext-community | list | unset | bgp-ext-communities | `(kind,a,b) ~ bgp_ext_community` | MVP | yes |  |
| match-community-list | list | unset | - | `bgp_community ~ cl_<id>` | MVP | yes | /routing/community-list names. |
| match-community-mode | any, all, exact | any | - | `~` per item, joined by or or and, or `=` | MVP | yes | Any of the listed communities, all of them, or exactly them. The same for large and extended. |
| match-next-hop | IP or prefix list | unset | gw | `bgp_next_hop ~ [...]` | MVP | yes |  |
| match-gateway | IP or prefix list | unset | gw | `gw ~ [...]` | MVP | yes | Resolved next hop |
| match-origin | igp, egp, incomplete | unset | origin | `bgp_origin = ORIGIN_IGP` | MVP | yes |  |
| match-local-pref | string | unset | bgp-local-pref | `bgp_local_pref` | MVP | yes |  |
| match-med | string | unset | bgp-med | `bgp_med` | MVP | yes |  |
| match-protocol | list of bgp, ospf, ospf-ia, ospf-ext1, ospf-ext2, static, connected | unset | protocol | `source = RTS_*` | MVP | yes | Non-BIRD origins use `match-kernel-origin` |
| match-kernel-origin | list of static, ppp, dhcp, slaac, addon | unset | protocol | `krt_source` | MVP | yes |  |
| match-route-type | unicast, blackhole, unreachable, prohibit | unset | blackhole | `dest = RTD_*` | MVP | yes |  |
| match-interface | name, or list | unset | gw-interface | `ifname` | MVP | yes |  |
| match-peer | list | unset | bgp-input-remote-as | `proto = "..."` | MVP | yes |  |
| match-ospf-metric | string | unset | ospf-metric | `ospf_metric1`, `ospf_metric2` | MVP | yes |  |
| match-ospf-tag | int | unset | ospf-tag | `ospf_tag` | MVP | yes |  |
| match-rpki | valid, invalid, unknown | unset | rpki | `roa_check()` | MVP | yes | Needs RPKI protocol first |
| match-tag | int, 0-4294967295 | unset | - | `fw_tag = n`, a declared `attribute` | MVP | yes | The tag set-tag gave the route. |
| match-invert | yes, no | no | not | `!( ... )` | MVP | yes |  |
| set-local-pref | int | unset | bgp-local-pref | `bgp_local_pref = n` | MVP | yes |  |
| set-med | int | unset | bgp-med, bgp-out-med | `bgp_med = n` | MVP | yes |  |
| set-prepend | int, 1-16 | unset | bgp-path-prepend | `bgp_path.prepend(<local as>)` that many times | MVP | yes | Own AS |
| set-prepend-as | list of ints | unset | - | `bgp_path.prepend(n)` | MVP | yes |  |
| set-path-delete | AS, or list | unset | - | `bgp_path.delete(n)` | MVP | yes |  |
| add-community | list of `a:b` | unset | append bgp-communities | `bgp_community.add((a,b))` | MVP | yes |  |
| remove-community | list of `a:b`, with `*` | unset | delete bgp-communities | `bgp_community.delete(...)` | MVP | yes |  |
| set-community | list | unset | - | `bgp_community = -empty-.add(...)` | MVP | yes | Replaces them all. Empty clears. |
| add-large-community | list of `a:b:c` | unset | append bgp-large-communities | `bgp_large_community.add((a,b,c))` | MVP | yes |  |
| remove-large-community | list of `a:b:c`, with `*` | unset | delete bgp-large-communities | `bgp_large_community.delete(...)` | MVP | yes |  |
| set-large-community | list | unset | - | `bgp_large_community = -empty-.add(...)` | MVP | yes | Replaces them all. |
| add-ext-community | list | unset | append bgp-ext-communities | `bgp_ext_community.add(...)` | MVP | yes |  |
| remove-ext-community | list | unset | delete bgp-ext-communities | `bgp_ext_community.delete(...)` | MVP | yes |  |
| set-ext-community | list | unset | - | `bgp_ext_community = -empty-.add(...)` | MVP | yes | Replaces them all. |
| remove-community-list | list | unset | - | `bgp_community.delete(cl_<id>)` | MVP | yes | Removes what these lists hold. |
| set-next-hop | IP | unset | gw | `bgp_next_hop = ip` on export, `gw = ip` on import | MVP | yes | Rejected in a filter for a table-to-kernel path |
| set-pref-src | local IP | unset | pref-src | `krt_prefsrc = ip` | MVP | yes | Real requirement, see above |
| set-distance | int, 1-255 | unset | distance | `preference = 1024 - 2*n; krt_metric = n*1000 + rank` | MVP | yes | Keeps the mapping intact. Filter never sets either separately |
| set-origin | igp, egp, incomplete | unset | bgp-origin | `bgp_origin = ORIGIN_*` | MVP | yes |  |
| set-weight | int, 1-256 | unset | - | `weight = n` | MVP | yes | ECMP with `multipath` |
| set-route-type | blackhole, unreachable, prohibit | unset | blackhole | `dest = RTD_*` | MVP | yes | Remotely triggered blackhole, by community on import |
| set-tag | int, 0-4294967295 | unset | - | `fw_tag = n` | MVP | yes | A tag the route carries, for a later chain's match-tag. |
| set-ospf-metric1 | int | unset | ospf-ext-metric | `ospf_metric1 = n` | MVP | yes |  |
| set-ospf-metric2 | int | unset | ospf-ext-metric | `ospf_metric2 = n` | MVP | yes |  |
| set-ospf-tag | int | unset | ospf-ext-tag | `ospf_tag = n` | MVP | yes |  |
| set-mtu | int | unset | - | `krt_mtu = n` | MVP | yes |  |
| set-advmss | int | unset | - | `krt_advmss = n` | MVP | yes |  |
| set-window | int, 1-2147483647 | unset | - | `krt_window` | MVP | yes | krt_window. |
| set-rtt | duration | unset | - | `krt_rtt` | MVP | yes | krt_rtt. |
| set-rttvar | duration | unset | - | `krt_rttvar` | MVP | yes | krt_rttvar. |
| set-ssthresh | int, 1-2147483647 | unset | - | `krt_ssthresh` | MVP | yes | krt_ssthresh. |
| set-cwnd | int, 1-2147483647 | unset | - | `krt_cwnd` | MVP | yes | krt_cwnd. |
| set-reordering | int, 1-2147483647 | unset | - | `krt_reordering` | MVP | yes | krt_reordering. |
| set-hoplimit | int, 1-255 | unset | - | `krt_hoplimit` | MVP | yes | krt_hoplimit. |
| set-rto-min | duration | unset | - | `krt_rto_min` | MVP | yes | krt_rto_min. |
| set-initcwnd | int, 1-2147483647 | unset | - | `krt_initcwnd` | MVP | yes | krt_initcwnd. |
| set-initrwnd | int, 1-2147483647 | unset | - | `krt_initrwnd` | MVP | yes | krt_initrwnd. |
| set-quickack | yes, no | unset | - | `krt_quickack` | MVP | yes | krt_quickack. |
| set-fastopen-no-cookie | yes, no | unset | - | `krt_fastopen_no_cookie` | MVP | yes | krt_fastopen_no_cookie. |
| set-congctl | string | unset | - | `krt_congctl` | MVP | yes | krt_congctl. |
| set-ecn | yes, no | unset | - | `krt_feature_ecn` | MVP | yes | krt_feature_ecn. |
| set-realm | int, 0-65535 | unset | - | `krt_realm` | MVP | yes | krt_realm. |
| set-kernel-scope | global, site, link, host | unset | - | `krt_scope` | MVP | yes | krt_scope. |
| set-lock | list | unset | - | `krt_lock_<metric> = true` | MVP | yes | krt_lock_*: metrics path MTU discovery and the like mustn't change. |
| action | accept, reject, continue, jump, return, raw | accept | accept, reject, return, jump | `accept`, `reject`, `return`, function call | MVP | yes | `raw` means the row is literal BIRD text |
| jump-target | string | unset | jump | Function call | MVP | yes |  |
| raw | string | unset | - | Inserted verbatim | MVP | yes | **Raw BIRD text.** Marked everywhere as such. Validated only by `configure check` |
| comment | string | unset | comment | Comment in generated config | MVP | yes |  |
| disabled | yes, no | no | disabled | Row left out of compiled output | MVP | flap |  |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| compiled | Compiler | - | MVP | Compiled text, per family |
| bird-filter-name | Compiler | - | MVP |  |
| used-by | References | - | MVP | Peers and instances, with direction |
| contains-raw | Row scan | - | MVP | Raw rows are flagged at the chain level too |
| compile-error | Compiler, `configure check` | invalid | MVP |  |
| route-counts | `Route change stats:` of each user | - | MVP | Accepted and filtered counts per peer. BIRD has no per-row counters |
| runtime-errors | BIRD | - | MVP | From BIRD's log: each rejects the route. |
| row-hits | None | - | Later | Would need a generated counter or `debug filters`; not cheap |

### Actions
| Action | What it does | Tier |
|---|---|---|
| test | Runs the candidate's chains in a second BIRD started for the test, on each BGP peer's received routes, and says per peer and family what it would accept, reject and change, with examples (A-355, A-1590). What it leaves out is in the result (A-1592) Open to any reader and audited; one at a time, at most 500,000 routes of a peer and family and 1,000,000 in all, stopped after ten minutes (A-3939, A-3996). | MVP |
| show-compiled | The generated BIRD text for the chain. | MVP |

### Validation
- Error: `match-as-path` outside the supported subset, with the offending part named.
- Error: prefix with `{low,high}` where `low` is below the prefix length, or `high` is over the address width, or `low` is above `high`.
- Error: `action=jump` with no `jump-target`, or a chain that jumps into a loop.
- Error: `action=raw` with no `raw`, or `raw` with any other `action`. Error: `raw` holding `{{`, which is where the box fills in a secret or the router id and which raw text is never (E-FILTER-RAW). Text elsewhere in the BIRD config (names, descriptions) can't hold `{{` either.
- Error: `match-prefix-list`, `match-community-list`, `match-as-path-list` or `remove-community-list` naming no list.
- Error: `match-rpki` with no `/routing/rpki` cache.
- Error: `default-action` differing between rows of one chain.
- Error: `match-*` or `set-*` on a `raw` row.
- Error: `configure check` fails on the generated config. The whole commit is refused.
- Error: a BGP-only `match-*` or `set-*` in a chain used by an OSPF instance, or an OSPF one used by a BGP peer. The other side compiles to a type error in BIRD.
- Error: `set-local-pref` on an export to eBGP, where it is not sent.
- Error: `set-next-hop` on a kernel channel.
- Error: `set-distance` on export; it only makes sense for routes coming in.
- Error: `set-prepend` on import; it needs an export target.
- Warning: `set-pref-src` address is not on the router at commit time.
- Warning: `default-action=accept` on an eBGP chain.
- Warning: a row made unreachable by a wider earlier match with a terminal action.
- Warning: `raw` row present, shown on every commit that changes the chain.
- Warning: a chain not used anywhere.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Free-text filter language as the main form | Router filter menus | Structured rows can be validated and previewed. `raw` remains for the rest |
| `select-rule` chains | Router filter menus | BIRD's selection is controlled by preference and BGP options |
| Full regex on AS paths and communities | Router filter menus | BIRD offers masks, not regex. Subset, with an error, is safer than a wrong match |
| `set scope`, `set scope-target` | Router filter menus | BIRD 3 removed the `scope` attribute. `/ip/route` or `/ipv6/route` keeps these for static resolution |
| `set bgp-weight`, `bgp-igp-metric` | Router filter menus | Non-standard or computed. Use local-pref and distance |
| `set bgp-path-peer-prepend` | Router filter menus | Rarely useful. `set-prepend-as` can express it |
| `set gw-check` | Router filter menus | Use `/routing/check` |
| BGP `bgp_aggregator`, `bgp_aigp` | BGP attributes | BIRD says these are not accessible from filters |
| RIP matchers | Router filter menus | RIP is not planned for now, see the last section |

---

## /routing/prefix-list

A named set of prefixes, shared by many chains (A-354).

**Backend:** `define pl_<id>_4 = [ ... ];` and `pl_<id>_6`, so a chain's `match-prefix-list` is one set test.

### Behaviour

A list can take a firewall alias of type `network`, `url-import` or `url-refresh`. Its prefixes join the set, with `alias-lengths` for IPv4 entries and `alias-lengths-ipv6` for IPv6 ones, and when one fetched by URL changes, the core rewrites the file and sends `configure soft` and `reload filters`, with no commit.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | - | Flintwall store, `define pl_<id>_4` and `_6` | MVP | yes | Filters refer to this. |
| prefixes | list | unset | - | `define pl_<id>_4 = [ ... ]` | MVP | yes | Each a prefix, with {low,high} for lengths in range, + for it and everything longer, - for it and everything shorter. |
| alias | string | unset | - | The alias's prefixes added to the define | MVP | yes | A firewall alias of type network, url-import or url-refresh whose prefixes are in this list too. One fetched by URL refreshes with configure soft, with no commit. |
| alias-lengths | string | unset | - | `{low,high}`, `+` or `-` on each IPv4 entry | MVP | yes | Lengths for the alias's IPv4 prefixes, as for prefixes. Exact when unset. The entries are used as written, not merged into larger prefixes. A fetched entry that does not fit is left out and the `bird-alias-entries-skipped` alarm says how many (the first is named); it never stops a commit. A range past 32 is refused. |
| alias-lengths-ipv6 | string | unset | - | `{low,high}`, `+` or `-` on each IPv6 entry | MVP | yes | The same for the alias's IPv6 prefixes. A range past 128 is refused. |
| comment | string | unset | - | Flintwall store | MVP | yes | A note for operators. Has no effect. |
| disabled | yes, no | no | - | An empty set | MVP | flap | A row that names the list matches nothing (A-1870). |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| count-ipv4 | BIRD | - | MVP | IPv4 entries, with the alias's. |
| count-ipv6 | BIRD | - | MVP | IPv6 entries, with the alias's. |
| entries-left-out | BIRD | - | MVP | Fetched alias entries that do not fit the alias lengths and are left out. |
| used-by | BIRD | - | MVP | Filter chains that use it. |
| bird-name | BIRD | - | MVP | The defined set's name. |

### Actions
None.

### Validation
- Error: a `{low,high}` outside the prefix's length and the family's width, or low above high.
- Error: `alias` naming an alias that isn't of type `network`, `url-import` or `url-refresh`.
- Warning: a list no chain uses.
- Warning: over 100,000 entries, with the parse time measured in T-BGP-14.

### Omitted
None.

---

## /routing/community-list

A named set of standard, large and extended communities (A-354).

**Backend:** `define cl_<id> = [ ... ];`, with `_l` and `_e` for the large and extended ones.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | - | Flintwall store, `define cl_<id>` | MVP | yes | Filters refer to this. |
| communities | list | unset | - | `define cl_<id> = [ ... ]` | MVP | yes | a:b, with * in either half for any. Well-known names: no-export, no-advertise, no-export-subconfed, no-peer, blackhole, graceful-shutdown. |
| large-communities | list | unset | - | `define cl_<id>_l = [ ... ]` | MVP | yes | a:b:c, with * for any in a part. |
| ext-communities | list | unset | - | `define cl_<id>_e = [ ... ]` | MVP | yes | kind:a:b, kind one of rt, ro or generic. |
| comment | string | unset | - | Flintwall store | MVP | yes | A note for operators. Has no effect. |
| disabled | yes, no | no | - | An empty set | MVP | flap | A row that names the list matches nothing (A-1870). |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| used-by | BIRD | - | MVP | Filter chains that use it. |
| bird-name | BIRD | - | MVP | The defined sets' names. |

### Actions
None.

### Validation
- Warning: a list no chain uses.

### Omitted
None.

---

## /routing/as-path-list

A named list of AS path patterns, matching when any does (A-354).

**Backend:** one `bgp_path ~ [= ... =]` test per pattern, joined by or in the chain's function.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | - | Flintwall store | MVP | yes | Filters refer to this. |
| patterns | list | unset | - | A `bgp_path ~ [= ... =]` test each | MVP | yes | The regex subset, or a BIRD mask written as [= ... =]. |
| comment | string | unset | - | Flintwall store | MVP | yes | A note for operators. Has no effect. |
| disabled | yes, no | no | - | Matches nothing | MVP | flap | A row that names the list matches nothing (A-1870). |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| used-by | BIRD | - | MVP | Filter chains that use it. |
| compiled | BIRD | - | MVP | Each pattern as a BIRD mask. |

### Actions
None.

### Validation
- Error: a pattern outside the subset `match-as-path` takes, naming the part.
- Warning: a list no chain uses.

### Omitted
None.

---

## /routing/rpki

RTR caches for route origin validation (A-358). No validator runs on the box.

**Backend:** one `protocol rpki rpki_<id>` per cache, each feeding the ROA tables `roa4` and `roa6`, with `transport tcp`, as the image is built `--disable-libssh`.

### Behaviour

Once a cache is configured, eBGP import rejects RPKI-invalid routes, unless `/routing/bird rov=no` for the whole box or the peer's `rov=no`, each a warning. Several caches feed the same tables, so losing one doesn't end validation. Each peer keeps `import-table=yes` so a change in the data re-evaluates its routes without a session reset, as RFC 6811 asks. When a cache's data expires every route becomes NotFound, which is accepted, so both a cache going down and its data expiring raise alarms.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | - | `protocol rpki rpki_<id>` | MVP | yes | A name for the cache. |
| remote | address or hostname | required | - | `remote` | MVP | flap | The cache's address or name. |
| port | int, 1-65535 | 323 | - | `port` | MVP | flap | The cache's port. |
| local-address | IP address | unset | - | `local address` | MVP | flap | The source address. Node-scoped on an HA pair. |
| refresh | int, 1-86400, seconds | 3600 | - | `refresh` | MVP | flap | Seconds between serial queries. |
| refresh-keep | yes, no | no | - | `refresh keep` | MVP | flap | Keep refresh, whatever the cache asks for. |
| retry | int, 1-7200, seconds | 600 | - | `retry` | MVP | flap | Seconds before trying again after a failure. |
| retry-keep | yes, no | no | - | `retry keep` | MVP | flap | Keep retry, whatever the cache asks for. |
| expire | int, 600-172800, seconds | 7200 | - | `expire` | MVP | flap | Seconds the data lasts with no contact. After that every route is NotFound, which is accepted. |
| expire-keep | yes, no | no | - | `expire keep` | MVP | flap | Keep expire, whatever the cache asks for. |
| min-version | int, 0-2 | unset | - | `min version` | MVP | flap | The lowest RTR version to use. |
| max-version | int, 0-2 | unset | - | `max version` | MVP | flap | The highest RTR version to try. 2 carries ASPA. |
| ignore-max-length | yes, no | no | - | `ignore max length` | MVP | flap | Ignore each ROA's max length, as if it were 32 or 128. |
| authentication | none, md5 | none | - | `transport tcp { authentication }` | MVP | flap | TCP-MD5 to the cache. The image has no SSH transport. |
| password | secret string | unset | - | `transport tcp { password }` | MVP | flap | The MD5 key. |
| vrf | string | main | - | `vrf default` | MVP | flap | Refused other than main until VRFs exist (A-42). The generated config always says vrf default, so adding VRFs changes only values. |
| comment | string | unset | - | `description` | MVP | yes | A note for operators. Has no effect. |
| disabled | yes, no | no | - | `disabled` | MVP | flap | Keep the configuration, but don't apply it. |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | BIRD | - | MVP | From show protocols: up, down, start, stop or flush, or not-running when the daemon has no such protocol. A state word alone, so a trigger on `state=up` can be true. |
| state-info | BIRD | - | MVP | The daemon's own note beside the state, such as Established (text from outside, marked untrusted). |
| cache-state | BIRD | - | MVP | Established, Sync-Start, Fast-Sync, Error and so on, from show rpki. |
| serial | BIRD | - | MVP | The cache's serial number. |
| last-update | BIRD | - | MVP | When data last arrived. |
| roa-count-ipv4 | BIRD | - | MVP | ROAs in the IPv4 table. |
| roa-count-ipv6 | BIRD | - | MVP | ROAs in the IPv6 table. |
| expires-in | BIRD | - | MVP | How long until the data is dropped with no contact. |
| last-error | BIRD | - | MVP | From show protocols all. |

### Actions
None of its own. The generic `restart` empties the ROA tables until the cache answers, so routes the ROAs covered read as unknown for that time.

### Validation
- Error: `authentication=md5` with no `password`.
- Error: `min-version` above `max-version`.
- **N-RPKI-ONE:** a single cache: losing it leaves only stale data, then none.
- Warning: a peer with `import-table=no` that validates: changes in the data won't re-evaluate its routes.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| `transport ssh` | BIRD | The image is built `--disable-libssh` |
| `reload` action | BIRD 3.4.0 | BIRD 3.4.0 has no command that asks a cache for fresh data. A restart of the cache's protocol does it, but empties the ROA tables until the cache answers, which accepts invalid routes for that time (A-3951) |
| ASPA | BIRD's `aspa_check` functions | Still an IETF draft. Later, when it's an RFC |
| Signalling validation state to iBGP | RFC 8097 | No iBGP is planned at an edge |

---

## /routing/rpki/roa

Local ROAs, such as this box's own prefixes, beside what the caches send.

**Backend:** `protocol static roa_static4` and `roa_static6`, into the ROA tables.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| prefix | prefix | required | - | `protocol static roa_static` route | MVP | yes | The prefix. |
| max-length | int, 0-128 | unset | - | `max n` | MVP | yes | The longest length allowed. The prefix's own when unset. |
| as | int, 1-4294967295 | required | - | `as n` | MVP | yes | The origin AS allowed. |
| comment | string | unset | - | Flintwall store | MVP | yes | A note for operators. Has no effect. |
| disabled | yes, no | no | - | Left out | MVP | flap | Keep the configuration, but don't apply it. |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| in-cache | the RTR cache, from BIRD | - | Later | Whether the ROA is in the cache now. |

### Actions
None.

### Validation
- Error: `max-length` below the prefix's length, or over the family's width.

### Omitted
None.

---

## /routing/check

Health probes that replace gateway-check and netwatch-style monitoring, and drive route activation, BGP peer disable, or events.

**Backend:** a Go worker in the controller, with raw and UDP sockets. No BIRD involvement except calling `disable` and `enable`.

### Behaviour

**State machine.** `unknown`, then `up` or `down`. Each target has its own: `fail-threshold` consecutive failures, or a window over a loss or jitter threshold, take it to `down`, and `recover-threshold` consecutive successes take it to `up`. The check is `down` once `down-when` targets are down, and `up` once `up-when` are up; between the two it keeps its state, and a target not heard from yet counts neither way (A-5170). `hold-down` holds the check `down` for at least that long, so a flapping link does not move traffic each time; `startup-delay` and `initial-state` are the check's too. With one target this is the state machine a check always had. Editing the targets keeps what the check knows while at least one target stays: that target keeps its own run and a new one starts unknown, so a route the check drives is not withdrawn to find out again. Changing what a probe proves, or replacing every target, starts it again from `initial-state` (A-5340). A commit that edits the probe of a check that a management default route names asks for a confirm (A-5341).

**Several targets.** A check of a path through an uplink is surer with several far targets: one target's outage is not the uplink's. With three targets and the default `down-when=majority`, one target failing moves nothing, and two take the check down; with `up-when=auto` two answering bring it back. Two uplinks can probe the same targets, each by its own check, gateway and interface: each check has its own mark, private table and reply rules, so they never share a path, and the box's own traffic to those targets follows `main` (A-5174, below). W-CHECK-SHARED warns only when a single target's failure takes two checks down (A-5175):

```text
/routing/check  name=wan1-up target=198.51.100.1,198.51.100.2,198.51.100.3 down-when=2 gateway=192.0.2.254 source-interface=wan1 interval=5s
/routing/check  name=lte-up  target=198.51.100.1,198.51.100.2,198.51.100.3 down-when=2 gateway=203.0.113.1 source-interface=lte0 interval=5s
/ip/route  dst-address=0.0.0.0/0 gateway=192.0.2.254%wan1 check=wan1-up
/ip/route  dst-address=0.0.0.0/0 gateway=203.0.113.1%lte0 distance=250 check=lte-up
```

**What it drives.** A check does not name its targets. Other objects point at it:

| Drives | How | Effect on `down` |
|---|---|---|
| Route activation | `check=<name>` on `/ip/route` or `/ipv6/route` | Kernel route removed; config kept; `inactive-reason=check-failed`. BIRD sees it leave through `learn`, so `network` announcements that needed it also stop |
| BGP peer disable | `check=<name>` on `/routing/bgp/peer` | CLI `disable "<peer>"`, asserted again after every reconfigure |
| Event | `event=yes` on the check, default | Emits `routing.check.state` on the addon event bus and to the log |

There is no separate watch-a-host object: `/tool/netwatch` is omitted (see [services.md](services.md)), and a check nothing points at only raises events.

**Probing a path that is down.** A check for a route's path must still work while that route is withdrawn, or it would never recover. Three things make this hold:

- `source-interface` binds the socket with `SO_BINDTODEVICE`.
- `source-address` is bound as well.
- If `gateway` is set, the worker installs a private host route to `target` via `gateway` in a dedicated table, used through a fwmark (`SO_MARK`) rule at the top of the policy list. The mark and the table come from the identity store. So the probe's path never depends on the route it controls.
- A second rule sends the same mark to a blackhole, so a probe whose private route has gone can't find the route it controls, and call a dead path healthy.
- A third rule, on both families, `from <source> to <target> iif lo lookup <table>`, gets the reply past reverse-path filtering, which looks in `main` and drops it when nothing routes back, which is exactly when the route is out: the kernel's on IPv4, and a zone's `rpf` on both, as the kernel's IPv6 core has none of its own (A-44, A-1305). `<source>` is each address the probe can come from: `source-address`, else the addresses the config and the dynamic layer give `source-interface`, else those on the gateway's subnet. So only the replies to the probes take the private path, and this box's other traffic to the target takes `main` and fails over with it, as forwarded traffic does. With none in the config, the kernel's own global addresses there are the sources (one made from a router advertisement among them), as the firewall's dynamic aliases read them. With none known anywhere there is no such rule, and `probe-path` says so: a rule by the target alone took every packet this box sent to the target into a check's path (A-5174). One rule per source and target.
- `source-interface` alone isn't enough for a far target. Bound to a device with no route, the kernel takes the target as on the link, and asks for its neighbour there, so a check of a route it has withdrawn can't recover. Commit warns, and `gateway` is what fixes it. Found by test.

The firewall must allow probes, so each check generates an output rule, shown in the commit preview. That's M5's, along with the rest of the firewall.

**Fail-safe default.** `initial-state=down` means routes depending on a check stay out until it first succeeds. Traffic does not start on an unproven path after a reboot.

**Across a restart of the core** (A-1304). What each check knows (its state, since when, its run of failures or successes, and what it proves) is kept in a file on a tmpfs, `/run/flintwall/check-state.json`, written a second after a change. A restarted core takes a check's state back from it, before the first pass, only for what the check still proves, and only for as long as the check itself could not have changed it: from its last probe, the probes it would take to change, an interval apart, plus a timeout. A disabled check keeps its last state for as long as it stays disabled. Anything else, and every check after a reboot, starts at `initial-state`. So a core restart leaves a proven default in place, and a check that was down before it stays down. A BGP peer's `check`, and every other user of a check, takes the same: a check the core isn't running yet, as on the first pass after a restart or in the commit that adds it, is at its `initial-state`, never up (A-1304). A check whose target, type, path or what it sends and expects changes starts again at `initial-state`; a change of timing, thresholds or name keeps what it knows (A-1303).

**Reference use:** a probed LTE default as last resort:

```text
/routing/check  name=lte-up type=icmp target=198.51.100.53 source-interface=lte0 gateway=192.0.2.254 interval=5s fail-threshold=3 recover-threshold=5
/ip/route  dst-address=0.0.0.0/0 gateway=192.0.2.254%lte0 distance=250 check=lte-up
```

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string | required | - | Flintwall store | MVP | yes | |
| type | icmp, tcp, dns, http | icmp | type | Worker probe | MVP | yes | `https` is `http` with `http-tls=yes` |
| target | list of IP, `current-router`, or host name for dns and http; 1 to 16, one family | required | host | Worker probe | MVP | yes | Each target is probed on its own by the same path and settings, side by side, and judged on its own by `fail-threshold`, `recover-threshold` and the thresholds over its window; `down-when` and `up-when` make the check's state from theirs (A-5170). One value is a list of one, from a stored config, a staged change or an API client that sends a string (A-5171). A host name is refused: a check has no resolver path of its own, and the name could depend on the route it controls (A-42, A-1761). `current-router`, only as the sole target, probes the router that holds the IPv6 default advertised to `source-interface` now, and moves to the next router when the default does (A-3729); the interface's `ra-default-check` has to name this check, and with no router heard the check is down, with no probe sent (E-CHECK-RAGW) |
| down-when | int, 1-16, or majority, all | majority | - | State machine | MVP | yes | How many targets must be failing for the check to go down. `majority` is more than half. With one target every value is one, so a single-target check behaves as it did (A-5170) |
| up-when | int, 1-16, or majority, all, auto | auto | - | State machine | MVP | yes | How many targets must be passing for a down check to come back up. `auto` is the fewest that rule out `down-when`: the number of targets less `down-when`, plus one. Higher than `auto` is hysteresis: a set that flaps comes back only once more of it answers. Between the two the check keeps its state |
| port | int, 1-65535 | 53 dns, 80 http, required for tcp | port | Worker probe | MVP | yes | |
| source-address | local IP, or auto, or `<interface>` or `<interface>@<pool>` (A-107) | auto | src-address | `bind()` | MVP | yes | |
| source-interface | interface name | unset | interface | `SO_BINDTODEVICE` | MVP | yes | Reports `down` if the interface is missing |
| gateway | IP, `dhcp`, or `current-router` | unset | - | Private route and fwmark rule | MVP | yes | Forces the path. See above. `dhcp` follows the router of the DHCPv4 lease on `source-interface`, as the lease's default route does (option 121's default, else option 3's first router), and needs `source-interface`, an enabled `/ip/dhcp-client` there and an IPv4 target (E-CHECK-DHCPGW). With no lease yet the private table leads nowhere, so the check is down rather than probing by the route it controls, and `probe-path` says it is waiting for a lease (A-1749) `current-router` follows the router that holds the IPv6 default advertised to `source-interface` now (A-3729): the probe goes out by that router, so a target past it (such as one beyond the ISP's router) is judged by whichever router has the default, and when the default moves to another router the check moves with it and starts from its initial state, as any new path does. It needs an `ra-default-check` on that interface's settings that names this check and an IPv6 target (E-CHECK-RAGW); with no router heard the check is down. A check with a fixed `gateway` or `target` keeps probing it, and stays down while it is down |
| routing-table | `/routing/table` name, or main, local, default | main | routing-table | `SO_MARK` with a rule | MVP | yes | Looks up in this table when `gateway` is unset |
| vrf | `/routing/vrf` name | unset | vrf | `SO_BINDTODEVICE` to the VRF device | MVP | yes | Exclusive with `source-interface` unless that is in the VRF |
| fwmark | int | unset | - | `SO_MARK` | MVP | yes | Mark for the firewall or a user rule, in bits 0 to 11 or 20 to 23: the others are fields Flintwall's own rules match on (E-CHECK-MARK, A-1307) |
| dscp | int, 0-63 | 0 | - | `IP_TOS`, `IPV6_TCLASS` | MVP | yes | |
| ttl | int, 1-255 | 64 | ttl | `IP_TTL`, `IPV6_UNICAST_HOPS` | MVP | yes | |
| interval | duration, 1 s or more | 10 s | interval | Worker timer | MVP | yes | Jittered 10% to avoid sync |
| timeout | duration | 1 s | timeout | Worker | MVP | yes | |
| fail-threshold | int, 1-100 | 3 | - | State machine | MVP | yes | |
| recover-threshold | int, 1-100 | 3 | - | State machine | MVP | yes | |
| hold-down | duration | 0 | - | State machine | MVP | yes | Minimum time in `down` |
| initial-state | down, up | down | - | State machine | MVP | yes | |
| packet-count | int, 1-100 | 1 | packet-count | Worker | MVP | yes | Probes per interval, for loss with one sample per interval |
| packet-size | int, bytes | 56 | packet-size | ICMP payload | MVP | yes | |
| loss-threshold | int, percent, 0-100 | unset | thr-loss-percent | State machine | MVP | yes | Over the `window`. Down while above it, whatever `fail-threshold` says, and up again once under it with `recover-threshold` successes |
| latency-threshold | duration | unset | thr-avg | State machine | MVP | yes | Treats a slow reply as a failure |
| jitter-threshold | duration | unset | thr-jitter | State machine | MVP | yes | |
| packet-interval | duration | 50 ms | packet-interval | Worker | MVP | yes | Between packets of one sample |
| startup-delay | duration | 0 | startup-delay | State machine | MVP | yes | Holds off state changes after the check starts, which is boot for every check. Samples still count |
| flush-on-withdraw | yes, no | yes | - | conntrack netlink `IPCTNL_MSG_CT_DELETE` | MVP | yes | Every route this check withdraws that doesn't set its own `flush-on-withdraw` flushes as the route's does: only connections NATed to the failed interface's own addresses, never a BGP-announced block's or a `routed-prefix`'s (A-753, A-1302) |
| window | int, samples | 20 | - | Statistics | MVP | yes | For loss and latency |
| tcp-send | string | unset | - | Worker | MVP | yes | Bytes to send after connect |
| tcp-expect | string | unset | - | Worker | MVP | yes | Bytes required in the reply |
| dns-name | host name | required for dns | - | Worker | MVP | yes | Query name. Query is to `target`, not the local resolver |
| dns-type | A, AAAA, NS, MX, TXT, SOA | A | record-type | Worker | MVP | yes | |
| dns-expect | IP | unset | - | Worker | MVP | yes | Required answer |
| http-url-path | string | `/` | - | Worker | MVP | yes | Starts with `/`, no spaces (E-CHECK-HTTP): the probe appends it to `scheme://target:port`, so `@host/` would change the host dialled |
| http-host | host name | unset | - | Worker | MVP | yes | Host header and SNI. `target` if unset |
| http-tls | yes, no | no | - | Worker | MVP | yes | |
| http-tls-verify | yes, no | yes | check-certificate | Worker | MVP | yes | |
| http-tls-ca | `/system/certificate` name | system store | certificate | Worker | MVP | yes | Refused (E-NOT-YET) while the check does not read the certificate: `/system/certificate` exists, the probe uses the system store only (A-1761) |
| http-expect-status | list, or range | 200-399 | http-codes | Worker | MVP | yes | |
| event | yes, no | yes | - | Event bus | MVP | yes | |
| comment | string | unset | comment | Flintwall store | MVP | yes | |
| disabled | yes, no | no | disabled | Stops the probe. Dependents stay in their last state, with a warning | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | State machine | status | MVP | unknown, up, down |
| last-change | State machine | since | MVP | |
| last-probe | Worker | - | MVP | Time and result |
| last-error | Worker | - | MVP | timeout, refused, wrong-status, no-route (`ENETUNREACH`, `EHOSTUNREACH`), blocked-by-firewall (`EPERM`, the output hook dropped the probe), invalid-argument (`EINVAL`, with the kernel's words), interface-missing, and so on (A-1308) |
| latency | Last reply | http-resp-time, tcp-connect-time | MVP | |
| latency-avg, latency-min, latency-max, jitter | Over `window` | rtt-avg, rtt-min, rtt-max, rtt-jitter | MVP | |
| loss | Over `window` | loss-percent | MVP | Percent |
| sent, received | Worker | sent-count, response-count | MVP | Since last restart |
| probes-done, probes-failed | Worker | done-tests, failed-tests | MVP | |
| last-http-status | Worker | http-status-code | MVP | |
| consecutive-failures, consecutive-successes | State machine | - | MVP | |
| flap-count | State machine | - | Later | |
| drives | References, the kernel | - | MVP | Everything that depends on it, and its state: each route that names it, a DHCP or PPP client's default among them, `in the kernel` or `out of the kernel` by the kernel's routes, and each other row that names it (BGP peers `enabled` or `disabled`, HA `track-check` and `witness` `healthy` or `failing`, a shaper's `rate-by-check`), by what the check's state does to it (A-1309) |
| probe-path | Worker | - | MVP | Source, interface, gateway and table actually used. With `gateway=dhcp`, the lease's router, or "gateway waiting for a DHCP lease on <interface>". For a check with a private path, the sources its reply rules let replies back to, or that none is known (A-5174) |
| quorum | State machine | - | MVP | With several targets: how many are failing and passing, against `down-when` and `up-when`, such as `2 of 3 targets failing (down at 2 failing, up at 2 passing)`. Empty with one (A-5172) |
| targets | Worker, state machine | - | MVP | A row per target: target, state, last-probe, last-error, latency, latency-avg, loss, jitter, consecutive-failures, consecutive-successes, sent, received. The check's own sent, received, probes and loss and latency fields are over all its targets; with several, `consecutive-failures`, `consecutive-successes` and `jitter` are in the rows only, and `last-error` of a down check is the quorum with each failing target's error (A-5172) |

### Actions
| Action | What it does | Tier |
|---|---|---|
| probe-now | Probes every target once outside the schedule, side by side, and shows a row for each and how many answered | MVP |
| force | Sets the state to up or down until cleared, for maintenance | Later |
| clear-force | Removes a `force` | Later |

### Validation
- Error: `type=dns` with no `dns-name`. `type=tcp` with no `port`.
- Error: `target` family differs from `source-address` or `gateway`.
- Error: `source-interface` in a different VRF from `vrf`.
- Error: `interval` shorter than `timeout`.
- Error: `fwmark` with a `gateway` or a `routing-table` other than main, which mark the probes already, and an `fwmark` with any bit of the fields Flintwall's own rules match on: the routing marks (12 to 19), the return path (24 to 28) and the tools' probes (29 to 31), as its probes would take another path (E-CHECK-MARK).
- Error: `packet-count` times `packet-interval` not inside `interval` (E-CHECK-ROUND).
- Error: `dns-expect` of the other family from `dns-type` (E-CHECK-DNS), and a setting of another type of check, such as `tcp-send` or `tcp-expect` on one that is not tcp, `dns-name`, `dns-type` or `dns-expect` on one that is not dns, `packet-size` on one that is not icmp, the `http-` settings on one that is not http, or `port` on an icmp one, which is a condition on `type` (E-WHEN). An `http-url-path` that does not start with `/` or has a space is an error (E-CHECK-HTTP).
- Error: a host name as `target` with no resolver path available, since the check might depend on the route it controls.
- Error: an IPv6 link-local `target` with no `source-interface`, as its probes have no link to go out on (E-CHECK-TARGET).
- Error: a route's `check` whose path depends on that same route, with no `gateway` or `source-interface` to escape. The route would never recover.
- **E-CHECK-QUORUM:** a `down-when` or `up-when` number above the number of targets (`down-when=3, and the check has 2 targets. Use at most 2, or all`), or a pair that could both be true at once, their sum not above the number of targets (`with 3 targets, 1 failing (down-when) and 2 passing (up-when) can both be true at once. Make the two add up to more than 3, or leave up-when at auto`) (A-5170).
- **E-CHECK-TARGET:** targets of two families in one check (`the targets of one check are of one family, as its path is`), `current-router` with another target (`current-router follows one router, so it is the only target of its check`), as well as the address and link-local rules above (A-5170).
- **E-CHECK-RAGW:** `target` or `gateway` of `current-router` with no `source-interface`, with no enabled settings row on that interface whose `ra-default-check` names this check, with an IPv4 target, or with `target=current-router` and a `gateway` of another kind (A-3729).
- **E-CHECK-DHCPGW:** `gateway=dhcp` with no `source-interface` (`gateway=dhcp follows the router of a DHCP lease, so it needs source-interface, the interface the lease is on`), with no enabled `/ip/dhcp-client` on that interface (`gateway=dhcp needs an enabled /ip/dhcp-client on {interface}, whose lease gives the router`), or with an IPv6 target (`a DHCP lease gives an IPv4 router only, so gateway=dhcp needs an IPv4 target`) (A-1749).
- **W-CHECK-BOUND:** bound to the interface of a route it withdraws, with no `gateway` and a target off that interface's subnets: once the route is out, a far target can't recover it. `gateway`, or `gateway=dhcp` on a DHCP client's interface, is the fix.
- Warning: `initial-state=up` on a check driving a default route.
- Warning: `disabled` on a check that drives a route, leaving the route in its last state.
- Warning: `target` is on the far side of the same uplink's first hop, so tests only that hop.
- Warning: a `target` shared by all checks, so its failure moves every uplink at once, or by two or more of them, which it moves together (W-CHECK-SHARED). Only for checks that go down on one failing target, as a single-target check does: checks that share targets under a `down-when` of 2 or more need that many separate targets to fail (A-5175).
- Warning: `type=http` with `http-tls-verify=no`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Up, down and test scripts | Monitoring tools | Use a [trigger](triggers.md), or an addon for more complex logic. Arbitrary shell from a probe is a privilege risk |
| Early success and failure detection | Monitoring tools | Optimisation that ends a sample early. `packet-count` and thresholds cover the need |
| Accepting ICMP time-exceeded as success | Monitoring tools | Would call a broken path healthy |
| DNS answer fields as status (`ip`, `name-servers`, `mail-servers`) | Monitoring tools | `dns-expect` checks an answer, and `/tool/dns-lookup` shows them |
| ARP probe type | Gateway checks | Offered on routes as `check-gateway=arp`, from neighbour state |
| Probing from an unbound source through a route it controls | - | Refused by validation. It cannot recover |

---

## Reference topology

A generic multihomed edge, showing what the MVP tier must cover. Addresses and AS numbers are from documentation ranges.

| Need | Settings |
|---|---|
| `main` plus policy tables | `/routing/table`, `/ip/route routing-table=` or `/ipv6/route routing-table=` |
| Kill-switch egress | `/routing/rule action=lookup-only-in-table`, terminal blackhole in `/routing/table`, `/firewall/mangle` with an alias |
| Public /32 over a VLAN with no address | See [Public host on a VLAN with no address](#public-host-on-a-vlan-with-no-address) |
| Public /32 over a VLAN, with an address on the VLAN | `/ip/address address=192.0.2.10/32 network=198.51.100.1` |
| eBGP over a PPPoE session and an L2TP session | `/routing/bgp/peer source-interface= remote-address= remote-as=` |
| Default route learned | `in-filter` accepting `0.0.0.0/0`, `::/0` |
| Prefer primary | `input-local-pref` on the primary peer |
| Announce a /29 and a /48 | `/ip/route type=blackhole` or `/ipv6/route type=blackhole`, `network=` on each peer |
| Prepend on the backup | `output-prepend=3` |
| 3 s and 9 s timers | `keepalive-time=3 hold-time=9` |
| BFD on both sessions | `use-bfd=yes`, `/routing/bfd` |
| Static routes with a source address | `/ip/route pref-src=` or `/ipv6/route pref-src=` |
| Address-less tunnels | `/ip/route gateway=tun0 pref-src=192.0.2.1` or `/ipv6/route gateway=tun0 pref-src=192.0.2.1`, address on a loopback |
| `pref-src` on a BGP default | `/routing/filter set-pref-src=` |
| Probed LTE default as last resort | `/routing/check`, `/ip/route check= distance=250` or `/ipv6/route check= distance=250` |
| Blackholes for aggregates | `/ip/route type=blackhole` or `/ipv6/route type=blackhole` |
| Site-internal routing | `/routing/ospf/instance`, `area`, `interface` |
| Separated tenants | `/routing/vrf`, conntrack zones |

```text
/ip/address           address=192.0.2.1/32 interface=lo0
/ip/address           address=2001:db8:1::1/128 interface=lo0

/routing/bgp/instance name=edge as=64512 router-id=192.0.2.1

/routing/filter       chain=from-primary match-prefix=0.0.0.0/0 set-pref-src=192.0.2.1 set-local-pref=200 action=accept
/routing/filter       chain=from-primary match-prefix=::/0 set-pref-src=2001:db8:1::1 set-local-pref=200 action=accept
/routing/filter       chain=from-backup  match-prefix=0.0.0.0/0 set-pref-src=192.0.2.1 set-local-pref=100 action=accept
/routing/filter       chain=from-backup  match-prefix=::/0 set-pref-src=2001:db8:1::1 set-local-pref=100 action=accept

/routing/bgp/template name=transit instance=edge address-families=ipv4,ipv6 use-bfd=yes \
                      keepalive-time=3 hold-time=9 network=198.51.100.8/29,2001:db8:1000::/48 network-blackhole=yes
/routing/bgp/peer     name=primary template=transit remote-address=203.0.113.1 remote-as=64500 \
                      source-interface=ppp0 in-filter=from-primary
/routing/bgp/peer     name=backup template=transit remote-address=203.0.113.5 remote-as=64501 \
                      source-interface=l2tp0 in-filter=from-backup output-prepend=3
```

Both peers carry both families over IPv4 sessions, so each chain accepts both defaults, and `network-blackhole=yes` installs the blackholes for the announced block, which drop addresses in it that no rule or interface uses rather than sending them back out the default route (A-365). The chains accept only defaults, so each peer's `receive-limit` defaults to 1,000 (A-356).

## Protocols not in this catalogue

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| RIP, RIPng | BIRD `protocol rip` | Later. No current use; would map to BIRD when needed |
| Babel | BIRD `protocol babel` | Later at most. No current use |
| MPLS, LDP, L3VPN, EVPN, VPLS | BIRD `protocol l3vpn`, Linux MPLS | Omitted for now. No use on a single edge appliance. BIRD upstream also still reports open MPLS bugs in the 3.x series |
| IS-IS | Other routing suites | BIRD has no IS-IS |
| Multicast routing | Kernel, other daemons | Not in the platform's daemon list |
| BMP, periodic MRT dumps | BIRD `protocol bmp`, `protocol mrt` | Later diagnostics. BIRD marks BMP preliminary and incomplete. A one-off table dump is `/routing/table mrt-dump` |
| Flowspec | BIRD | Later at most. Filtering belongs in the firewall |
| BGP route aggregation protocol | BIRD `protocol aggregator` | Static blackhole plus `network` covers the aggregate case |

## Codes with no section of their own

Codes the checks raise that no object section above describes, in order. Each says what it is about; the object or setting is in the message the operator sees.

| Code | Kind | What it says |
|---|---|---|
| E-ADDR-DUP | error | The same address is listed twice on one interface. |
| E-ADDR-LIFE | error | A preferred-lifetime is above valid-lifetime, or is set on an IPv4 address with no valid-lifetime, which the kernel would silently make permanent. |
| E-ADDR-MAPPED | error | An interface cannot hold an IPv4-mapped IPv6 address such as ::ffff:192.0.2.1. |
| E-BFD-AUTH | error | BFD authentication is turned on but no password is set. |
| E-BFD-MULTIHOP | error | A VRF has more than one BFD block with scope multihop, and only one is allowed per VRF. |
| E-BGP-ADDRESS | error | A BGP peer's remote-address is not an IP address. |
| E-BGP-AO-ID | error | A TCP-AO key must set key-id, or both send-id and recv-id but not both forms, and no other key of the peer may share its ids. |
| E-BGP-AO-PEER | error | A TCP-AO key belongs to a BGP peer whose authentication is not ao, so the key would do nothing. |
| E-BGP-AS | error | A BGP AS number is 23456, the reserved AS_TRANS placeholder, or a four-octet remote-as is used without enable-as4 and the matching capability. |
| E-BGP-AUTH | error | A BGP peer's authentication is inconsistent: ao needs an ao-key, md5 needs a password, and TCP-AO and an MD5 password cannot share one session. |
| E-BGP-BFD | error | BFD on a multihop BGP session needs local-address given as an address, so that the session's source is known. |
| E-BGP-CAPS | error | The setting require-extended-messages is set but extended-messages is not on, so the peer could never meet the requirement. |
| E-BGP-CONFED | error | The BGP confederation's AS is the same as the member AS, and the two must differ. |
| E-BGP-GR | error | A graceful-restart setting is wrong: a require option needs its feature set to aware or yes, or two timers are in the wrong order. |
| E-BGP-HOLD | error | A BGP timer is out of range: hold-time must be 0 or at least 3 seconds, and the keepalive and minimum hold times must fit under it. |
| E-BGP-INSTANCE | error | A BGP peer names no instance of its own and its template names none either, so it has no BGP instance to belong to. |
| E-BGP-INSTANCE-DUP | error | Another BGP instance already uses this AS number in this VRF, and each AS may appear only once per VRF. |
| E-BGP-MULTIHOP | error | A setting for a direct BGP session (source-interface, check-link, or a link-local or interface-scoped peer) is used on a multihop session. |
| E-BGP-NETWORK-FAMILY | error | A network prefix is of an IP family that is not in the peer's address-families, so it would never be announced. |
| E-BGP-ONLINK | error | The setting onlink is set on a BGP peer with no source-interface to say which link the next hop is on. |
| E-BGP-PEER-DUP | error | Another BGP peer already has this remote address and local address, so the two sessions would clash. |
| E-BGP-PEER-LL | error | A peer address of the form peer%interface takes the far end's link-local address from a PPP session, but that interface is not a PPP client. |
| E-BGP-RFC8212 | error | An eBGP peer has no in-filter, but RFC 8212 requires a chain that says what to accept, or the session would take nothing. |
| E-BGP-ROLE | error | A BGP role is set on an iBGP peer, or require-role is set with no role, but roles apply only to eBGP (RFC 9234). |
| E-BGP-RR | error | The setting route-reflector-client is set on an external peer, but route reflection only applies to iBGP. |
| E-BGP-RS | error | The setting route-server-client is set on an internal peer, but a route server client must be an external neighbour. |
| E-BGP-STRICT-BIND | error | The setting strict-bind is on but there is no local-address given as an address, or source-interface, to bind to. |
| E-BGP-TABLE | error | A BGP instance names a routing table that Flintwall keeps by itself, or one that is not a plain kernel table, so BGP cannot use it. |
| E-BGP-ZONE | error | A BGP peer's address names an interface different from source-interface, or a link-local peer names no interface at all. |
| E-BIRD-ROUTER-ID | error | A router-id is 0.0.0.0 or 255.255.255.255, but it must be non-zero and peers refuse 255.255.255.255. |
| E-CHECK-FAMILY | error | A check's gateway or source address is not the same IP family as its target. |
| E-CHECK-GW | error | A check with a link-local gateway has no source-interface to say which link it is on. |
| E-CHECK-PORT | error | A tcp check has no port to connect to. |
| E-CHECK-STATUS | error | An http check's http-expect-status is out of range: statuses run from 100 to 599, lowest first. |
| E-CHECK-TIME | error | A check's interval is shorter than its timeout, so a probe could still be running when the next one starts. |
| E-COMMUNITY-WILDCARD | error | A community with a * is used where it cannot be, such as being added, set or sent, or with match-community-mode=all; give the whole community. |
| E-FILTER-AS-PATH | error | A route filter's AS path match is not valid, for example a bad pattern or a pattern that is not a subset the router can match. |
| E-FILTER-CHAIN | error | A BGP or other routing setting names a filter chain that has no /routing/filter row. |
| E-FILTER-DEFAULT | error | Rows of one filter chain disagree on default-action, but a chain has only one default. |
| E-FILTER-EXT-COMMUNITY | error | A filter extended-community list uses a wildcard or non-AS key, but the router's sets accept AS-number keys only; use match-ext-community for an IPv4 key. |
| E-FILTER-JUMP | error | A filter's action and jump-target disagree: action=jump needs a jump-target, a jump-target needs action=jump and an existing chain, and a chain cannot jump to itself. |
| E-FILTER-LIST | error | A routing filter row names a prefix, community or other list that does not exist. |
| E-FILTER-PREFIX | error | A routing filter prefix match has a length range that is not valid, for example one that runs backwards or goes past the address size. |
| E-FILTER-RPKI | error | A filter uses match-rpki but no enabled /routing/rpki cache or static ROA exists to validate against. |
| E-FILTER-SCOPE | error | A set-kernel-scope in a filter chain is applied to routes with a gateway, which the kernel refuses at that scope, so the route would be left out. |
| E-NEIGH-DUP | error | This interface already has a static neighbour entry for this address, so a second cannot be added. |
| E-NEIGH-MAC | error | A neighbour entry needs a MAC address, unless it is published or managed, or the device has no ARP. |
| E-OSPF-AREA | error | An OSPF area setting does not fit its type, for example the backbone is a stub or NSSA, or a stub-only or NSSA-only option is on the wrong type. |
| E-OSPF-AREA-DUP | error | Another area of this OSPF instance already has this area-id, and each must be unique. |
| E-OSPF-AUTH | error | OSPF authentication is set up wrongly, such as auth without an auth-key, a key with auth=none, a duplicate key-id or key times out of order. |
| E-OSPF-DUP | error | Another OSPF instance has the same version, address family, routing table and instance id, so the two would clash. |
| E-OSPF-FAMILY | error | The OSPF version and address family do not fit: OSPFv2 is IPv4 only, so use version 3 for IPv6 or for IPv4 with rfc5838. |
| E-OSPF-IF | error | An OSPF interface row names interfaces or is a virtual link, but not both, and must include at least one interface pattern. |
| E-OSPF-INSTANCE-ID | error | With rfc5838, OSPFv3's instance-id must be 0 to 31 for IPv6 and 64 to 95 for IPv4. |
| E-OSPF-NEIGHBORS | error | This OSPF network type needs a neighbors list, or its neighbors are not valid addresses or mix link-local and global ones. |
| E-OSPF-NO-AREA | error | An OSPF instance has no area, and the routing daemon refuses one, so add an /routing/ospf/area for it. |
| E-OSPF-TABLE | error | The routing-table chosen for OSPF is one that Flintwall keeps for itself, so use another table. |
| E-OSPF-TIMERS | error | The OSPF dead-interval has to be above the hello-interval, or neighbours would be declared dead between hellos. |
| E-OSPF-V2-ONLY | error | This OSPF interface setting, such as real-broadcast, only exists in OSPFv2, and the instance runs OSPFv3. |
| E-OSPF-V3 | error | This OSPF interface setting does not fit OSPFv3: it runs per link and takes no networks, only HMAC authentication, and a v3-only option needs v3. |
| E-OSPF-VLINK | error | A virtual link is set up wrongly: it must be in the backbone area and cross a non-backbone transit area, and OSPFv3 carrying IPv4 has none. |
| E-PREFIX-LIST-ALIAS | error | A prefix list's alias settings are invalid: a length range is not valid for its address family or does not fit the alias entries, or the alias is not of type network, url-import or url-refresh. |
| E-RET-MAX | error | More interfaces have a default route than the return path can pin, so some replies could leave by the wrong interface. |
| E-ROA-LENGTH | error | A static RPKI ROA's max-length is outside the range from its prefix length to its address family's width. |
| E-ROUTE-CHECK | error | A route's check-gateway is set on a route whose gateway is only an interface or that has no gateway, so there is no address to test. |
| E-ROUTE-DUP | error | Another route has the same table, destination, distance and type (or gateway), so this one would be a duplicate. |
| E-ROUTE-GW | error | A route's gateway is wrong for its type: a route type that takes none has one, a unicast route has neither a gateway nor a nexthop-group, or the gateway is IPv4-mapped. |
| E-ROUTE-MAPPED | error | A route's destination is an IPv4-mapped IPv6 prefix, which cannot be routed. |
| E-ROUTE-MULTIPATH | error | An IPv6 multipath route has a gateway that is only an interface; IPv6 can multipath only between gateways that have addresses. |
| E-ROUTE-ONLINK | error | A route sets onlink, but its gateway is only an interface, or has no interface to mark the address on-link. |
| E-ROUTE-SRC | error | A route's pref-src is invalid: an interface at pool on an IPv4 route, a pool that does not give exactly one address, or a family that differs from dst-address. |
| E-ROUTE-WEIGHT | error | A route's weight list does not have one value per gateway. |
| E-RPKI-AUTH | error | An RPKI cache sets authentication=md5 without a password. |
| E-RPKI-VERSION | error | An RPKI cache's min-version is above its max-version, so no protocol version could be used. |
| E-RULE-FAMILY | error | A routing rule's addresses and family disagree: src-address and dst-address are of different families, or the family is both with an address set. |
| E-RULE-MARK | error | A routing rule's marks conflict: routing-mark and fwmark are both set, fwmask is set without fwmark, or fwmark uses the bits reserved for named routing marks. |
| E-RULE-PORT | error | A routing rule's port is outside 0 to 65535, the range is not lowest first, or the protocol has no ports. |
| E-RULE-SUPPRESS | error | A routing rule's suppression would be unsafe: the terminal route is a /0 so the lookup could miss, or suppress-prefixlength is used on an IPv4 rule beyond 32. |
| E-RULE-TOS | error | A routing rule's tos has the two lowest ECN bits set, or on IPv4 is outside the 0x04 to 0x1c bits the kernel accepts. |
| E-TABLE-BUILTIN | error | A routing table is named like a built-in table, which already shows in the kernel view. |
| E-TABLE-FIB | error | A routing table has fib=no but a rule uses it, so nothing could be forwarded by it. |
| E-TABLE-ID | error | A routing table's table-id is reserved (253 to 255 are default, main and local) or another table already has that number. |
| E-TABLE-MANAGED | error | A routing table's name starts with a prefix kept for the tables Flintwall manages itself. |
| E-TABLE-TERMINAL | error | A rule that looks up only in this table would fall through, because the table has no terminal route for its family. |
| E-TUN-LOOP | error | A route through a tunnel covers the tunnel's far end and nothing more specific sends it another way, so the tunnel's own packets would go back into it. |
| W-ADDR-MTU | warning | The address is IPv6 on an interface whose MTU is under 1280, so the kernel removes IPv6 from it. |
| W-ADDR-NOROUTE | warning | With noprefixroute set and no route covering the address's prefix, nothing on that prefix is reachable. |
| W-ADDR-PEER | warning | The setting network is used together with a prefix shorter than the address, so the prefix is not used; peer-prefix sets the peer's length. |
| W-ADDR-SHARED | warning | The same address is also on another interface, which affects source address selection and ARP. |
| W-BGP-ALLOW-AS | warning | With allow-as-in any, the AS loop check is off for this peer, so a route carrying this box's own AS is accepted. |
| W-BGP-EXPORT-LIMIT | warning | BIRD marks the export limit as experimental, so the count can overrun during a reload. |
| W-BGP-FIRST-AS | warning | With enforce-first-as on an internal peer, the setting is not written to the BIRD config, as it is for external BGP only. |
| W-BGP-GUARD | warning | A part of the inbound route guard that BGP operations guidance recommends is turned off for this peer. |
| W-BGP-HOSTNAME | warning | With advertise-hostname on an external peer, the peer is told this box's hostname, which may not be something you want to share. |
| W-BGP-KEEPALIVE | warning | With keepalive-time above half of hold-time, one lost keepalive can drop the session. |
| W-BGP-NO-LIMIT | warning | The peer has no prefix limit, so a peer that sends a full table by mistake can fill this box's memory. |
| W-BGP-ROV | warning | Route origin validation does not protect this peer: rov is yes with no RPKI cache or static ROA to check against, or a cache exists and rov is off so invalid routes are accepted. |
| W-BIRD-ROV | warning | An RPKI cache or a static ROA is configured but rov is off, so invalid routes will be accepted. |
| W-BIRD-WATCHDOG | warning | With no watchdog-timeout set, a stuck BIRD keeps stale sessions until someone notices. |
| W-CHECK-DISABLED | warning | A route depends on this disabled check, so the route stays in whatever state the check last left it. |
| W-CHECK-HOP | warning | The check's target is the gateway, so the check only tests that first hop and not the path beyond it. |
| W-CHECK-INITIAL | warning | The check drives a default route, and initial-state=up starts traffic on a path nobody has proved. |
| W-CHECK-TLS | warning | With http-tls-verify off, the check accepts any certificate. |
| W-FILTER-RAW | warning | A raw filter row is checked only by BIRD's own config check, and may need changing when BIRD's version changes. |
| W-NEIGH-LOCAL | warning | The neighbour entry address is local on the same interface, so the box would be told its own address is elsewhere. |
| W-NEIGH-PROXY | warning | A published IPv6 neighbour entry needs proxy-ndp on its interface, which is off, so it is not answered. |
| W-OSPF-IFACE-PATTERN | warning | An interfaces pattern cannot be matched exactly by the firewall rows, so OSPF or BFD is accepted on more interfaces than BIRD runs on. |
| W-OSPF-REDIST-BGP | warning | Redistributing BGP into OSPF with no out-filter may put a full routing table into OSPF. |
| W-OSPF-REPLAY | warning | A hello-interval below 5 s leaves cryptographic authentication on OSPFv2 open to replay, as BIRD warns. |
| W-ROUTE-ADVMSS | warning | The setting advmss only affects TCP from this box, as forwarded traffic is clamped by the firewall. |
| W-ROUTE-CONNECTED | warning | The route destination overlaps a connected network, so it may take traffic meant for it. |
| W-ROUTE-IFACE | warning | No row defines the interface the gateway is on, so the route is saved and shows interface-missing until one appears. |
| W-ROUTE-LOOPBACK | warning | The route sends traffic out a loopback interface, where it is discarded. |
| W-ROUTE-RESOLVE | warning | Nothing configured reaches this gateway, so the route waits with gateway-unresolved. |
| W-ROUTE-SRC | warning | No row puts the pref-src address on the box, so the route waits until it is local. |
| W-RULE-BEFORE | warning | This rule runs ahead of the other rules, and a wide match can capture traffic meant for what they steer. |
| W-RULE-FAILOPEN | warning | The routing table this rule looks up has a default through a tunnel, so if the tunnel goes the lookup falls through; lookup-only-in-table would not. |
| W-RULE-LOCAL | warning | The setting uid-range and oif only match this box own sockets, and this rule also asks for an arriving interface, so it can never match. |
| W-RULE-RP | warning | The rule matches an arriving interface that has rp-filter=strict, which can drop the traffic this rule steers. |
| W-RULE-UNREACHABLE | warning | An earlier rule ends the search for everything this one matches, so this rule is never reached. |
| W-SET-PMTU | warning | The setting no-pmtu-disc is set to mode 3, which the kernel documentation warns not to enable globally. |
| W-SET-RA | warning | The setting accept-ra is set while disable-ipv6 is on, so router advertisements do nothing. |
| W-SET-RA1 | warning | Setting accept-ra=1 is ignored by the kernel while forwarding is on, so a SLAAC uplink needs accept-ra=2. |
| W-TABLE-ID | warning | The table-id is inside the range that automatic ids are handed out from, so it may be refused later if an automatic one has that number. |
| W-WG-MARK | warning | The tunnel fwmark is set but no routing rule refers to it, so it does nothing. |
| E-BGP-NETWORK-DEFAULT | error | The default prefix is listed under network, but it must be announced with default-originate instead. |
| E-BIRD-1 | error | The BIRD routing daemon is not running, so there are no routes to test or show. |
| E-BIRD-2 | error | No BGP session, OSPF area, interface row or neighbour has the name or id asked for, so there is nothing to act on. |
| E-BIRD-3 | error | A BIRD action's argument is invalid: a prefix, address, family, table or limit is malformed, or the named peer or table does not exist. |
| E-BIRD-4 | error | A BIRD action cannot run: the generated config does not compile, a filter test is already running, or the table has nothing to show. |
| E-BIRD-5 | error | No peer uses this BGP instance, so the routing daemon has no text generated for it to show. |
| E-BIRD-6 | error | This OSPF area is not in the running config, so no instance runs it yet and it has no link state database to show. |
| E-NET-1 | error | The network action needs a table, route or row to act on and was given none. |
| E-NET-2 | error | The network action names an interface that does not exist. |
| E-NET-3 | error | Pairing only applies to a USB tether row, and the row given is of another kind. |
| E-NET-4 | error | The action cannot run yet because something it needs is not there, such as a plugged-in device, a tunnel key or a running check. |
| E-NET-5 | error | The action cannot be done on this device, for example it is not an iPhone to pair, or a port has no permanent address or cannot blink. |
| E-NET-6 | error | This is a static entry that belongs to the configuration, so change the configuration instead of removing it here. |
| E-NET-7 | error | The destination or source given for the route query must be an IP address, and it is not. |
| E-NET-8 | error | The interface named is not a member of this bond, so the action cannot be done on it. |
| E-RA-1 | error | A router advertisement action was refused because radvd is not running, so nothing is being advertised. |
| E-RA-2 | error | The remove-now action needs a prefix row to be selected, and none was given. |
| E-RA-3 | error | The remove-now action was refused because the chosen prefix is not deprecating, so there is no remaining lifetime to cut short. |

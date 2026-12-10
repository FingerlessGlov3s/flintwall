# Design: IPv4 and IPv6 in their own areas (`/ip` and `/ipv6`)

Status: design only, nothing built. Decisions D-04 to A-5229 in
[14-decisions.md](../spec/14-decisions.md) carry the result; all but D-04 are proposed and wait for answers
to the questions below.

## The decision

The layout looked odd: an IPv6 address is added in `/ip/address`, while `/ipv6` holds only the pools, router
advertisements and DHCPv6. Asked to choose between merging everything into `/ip`, a full split, or a light split, the
choice was the **full split**: separate `/ip` and `/ipv6` tables wherever it makes sense (addresses, routes,
neighbours, settings and so on), the familiar layout, accepting a migration. The firewall keeps its `family` field per
rule (A-5070 to A-5072). Alias lists were not raised; this design keeps them holding both families (see
[What stays mixed](#23-what-stays-mixed-and-why)).

This reverses part of D-04 ("One path tree for IPv4 and IPv6 ... Separate `/ip` and `/ipv6` for everything" was the
rejected alternative). D-04's other half, rules are dual-stack unless told otherwise, stays.

## 1. Inventory: what holds both families today

Taken from the registry (`internal/schema/all.Objects()`), not from the docs.

### 1.1 Config objects that hold both families in one table

| Path | Package, file | Key | How the family is told | Fields that apply to one family only |
|---|---|---|---|---|
| `/ip/address` | `internal/schema/ipcfg/ipcfg.go` `Address` | none (row id) | inferred from `address` ("IPv4 and IPv6 addresses in one table, the family inferred from the value") | IPv4: `broadcast`, `label`, `scope`. IPv6: `advertise`, `from-pool`, `subnet-id`, `no-dad`, `eui-64`, `optimistic`, `home`, `mngtmpaddr`. Status `family`. Checks E-ADDR-V4, E-ADDR-V6, E-ADDR-V6-SCOPE exist only because of the mix |
| `/ip/neighbor` | `ipcfg.go` `Neighbor` | none | inferred from `address` | IPv6: `router` (E-NEIGH-ROUTER). `published` means proxy ARP or proxy NDP by family. Action `flush` takes `family=` |
| `/ip/settings` (singleton) | `ipcfg.go` `Settings` | singleton | by field name prefix | `ipv4-forward`/`ipv6-forward`, `ipv4-`/`ipv6-multipath-hash-policy`, `ipv4-`/`ipv6-neighbor-gc-thresh1..3`, `ipv6-hop-limit`, `icmp-ipv6-rate-limit`, `ipv6-route-max-size`, `ipv4-frag-*`, and many unprefixed IPv4-only knobs. Some fields write both families (below) |
| `/ip/settings/interface` | `ipcfg.go` `SettingsInterface` | `interface` | by field (help says "IPv6" group) | ARP and IPv4 conf knobs and ~25 IPv6 conf knobs in one row. `ipv6-mtu`, `disable-ipv6`, `stable-secret` (a secret, A-201) |
| `/routing/route` | `internal/schema/routing/routing.go` `Route` | none | inferred from `dst-address` ("Static routes for IPv4 and IPv6 in one table") | E-ROUTE-V4, E-ROUTE-V6, E-ROUTE-MAPPED. A whole-view object (`internal/api/objects.go` `wholeView`) mixing config and kernel rows of both families |

`internal/recon/netdev/sysctl.go` shows which `/ip/settings` fields write which family today. Fields that write
**both** families (they must be copied into both tables by the migration, or behaviour changes):

- global: `accept-source-route` (IPv6 written as -1 when off), `ip-nonlocal-bind`, `fwmark-reflect`,
  `multipath-hash-fields`, `neighbor-gc-stale-time`, `ipv4-forward` also drives `ipv4/conf/all/accept_redirects`;
- per interface: `forwarding` (with `ipv4-forward`/`ipv6-forward` as the inherited value), `accept-redirects`,
  `accept-source-route`, `ignore-routes-with-linkdown`, `arp-timeout` (writes both `base_reachable_time_ms`);
- kernel knobs kept under `net.ipv4` that the kernel applies to IPv6 sockets too: `tcp-syncookies`, `tcp-timestamps`,
  `tcp-mtu-probing`, `tcp-fwmark-accept`, `local-port-range`, `local-reserved-ports`, `unprivileged-port-start`,
  `tcp-`/`udp-`/`raw-l3mdev-accept`.

Per-interface fields that are not about one family's kernel files: `return-path` and `routed-prefix` (compiled for both
families, A-41, A-45), `domain` (DHCPv4, DHCPv6, RA and lease names all take it, A-535), `ra-default-check` (IPv6).

### 1.2 Objects already split by family (no change)

`/ip/dhcp-client` and `/ipv6/dhcp-client` (with their histories), `/ip/dhcp-server/*` and `/ipv6/dhcp-server/*`,
`/ip/dhcp-relay` and `/ipv6/dhcp-relay`, `/ip/pool` (DHCPv4 ranges) and `/ipv6/pool` (prefix pools), `/ipv6/nd`,
`/ipv6/nd/prefix`.

### 1.3 Objects that hold both families by design (stay, see section 3)

`/firewall/rule`, `/firewall/nat`, `/firewall/mangle` (a `family` field each), `/firewall/alias-list` and its entries,
`/firewall/zone`, `/firewall/policy`, `/firewall/service-list`, `/firewall/port-map`, `/ip/dns` and its children (A
and AAAA in one resolver), `/ip/mdns-relay` (a `family` field), `/routing/rule` (`family` auto, ipv4, ipv6, both),
`/routing/table` (`terminal-family`), `/routing/nexthop` (`family`), `/routing/check` (targets of either family),
BGP, OSPF (v2 and v3 are BIRD channels of one config), BFD, `/system/ha/vrrp` (VIPs of both families).

### 1.4 Who reads the mixed objects

Every reader below does `c.Rows("/ip/address")` (or the route or settings path) and expects both families. Each must
read both new tables after the split. Non-test Go files, from `grep` on this commit:

| Area | Files | What it reads |
|---|---|---|
| Kernel apply | `internal/recon/netdev/addrs.go`, `routes.go`, `routes_linux.go`, `rules.go`, `nexthops.go`, `nexthops_linux.go`, `sysctl.go`, `flush.go`, `radefault.go`, `checks.go`, `checkdrives.go`, `status_linux.go` | addresses, neighbours, routes, both settings objects |
| Firewall compile and checks | `internal/compile/nft/ha.go`, `routingproto.go`; `internal/schema/firewall/lint.go`, `natfamily.go`, `validate.go`, `mgmtdefault.go`; `internal/recon/fw/aliases.go`, `world.go` (through `liveaddr`) | own addresses for `self`, NAT family checks, management defaults, interface alias entries, the simulator's and trace's world |
| Address seam | `internal/schema/liveaddr/liveaddr.go` (`const Path = "/ip/address"`), used by `bird/conf`, `commit/staleaddr.go`, `kaddr`, `recon/certificate`, `recon/dns`, `recon/fw`, `recon/lldp`, `recon/netdev/rules.go`, `recon/snmpd`, `recon/web`, `schema/dns/aliasaddr.go`, `schema/services/ntp.go` | an interface's addresses |
| WAN and pools | `internal/wan/pieces.go` (`AddressPath`, `RoutePath`: writes managed `address` and `pref-src` overlays), `internal/recon/pools/pools.go` (subnet-id allocation keyed by row id) | `from-pool` rows, `pref-src=<if>@<pool>` routes |
| DHCP, RA, DNS | `internal/compile/kea/kea.go`, `v6.go`; `internal/recon/dhcp/model.go`, `state.go`; `internal/recon/ra/model.go`, `ra.go`; `internal/recon/dns/leasenames.go`, `render.go`; `internal/schema/dhcpsrv/validate.go`, `schema/dhcp/pool.go`, `schema/nd/nd.go` (`AddressPath`), `schema/dns/validate.go`, `view.go` | the served network's own address, `advertise`, domain |
| PPP and WAN status | `internal/recon/ppp/status.go`, `internal/schema/ppp/l2tp.go` | per-interface `accept-ra`, routes |
| BIRD | `internal/bird/conf/conf.go` (lines 326, 569), `schema/routing/validate_bird.go` | router id, source addresses |
| HA | `internal/schema/ha/scope.go` (`/ip/address` Node, the rest Shared), `ha/validate.go`, `ha/p7lint.go`, `internal/ha/keepalived/conf.go`, `internal/ha/conntrackd/conf.go`, `internal/ha/hatest/hatest.go` | sync and VIP subnets, scope of each path |
| Management guard | `internal/commit/users.go` (`addressPath`, `managementChanges`, `"/ip/settings " + ManagementFrom`), `internal/commit/lockout.go` | a commit that changes how management is reached needs a confirm |
| Triggers | `internal/schema/system/trigger.go`, `internal/recon/trigger/trigger.go` | condition `object=/routing/route` with `dst-address`; actions that enable or disable a `/routing/route` row |
| Services | `internal/schema/services/lldp.go`, `snmp.go`, `svcfw.go`, `mdns.go`; `internal/schema/system/web.go`, `addon.go`; `internal/schema/container/validate.go` | listen addresses, management address |
| Installer | `image/fwplatform/firstconfig.go` (lines 122 to 266): `/ip/settings` forward off, `/ip/settings/interface` `disable-ipv6` or `accept-ra=2`, `/ip/address` and `/routing/route` for the management port, `management-from=config` | the first config |
| Addons | `addons/ddns`, `addons/port-mapping`, `addons/vpn-manager` `manifest.json` (`read` and `publish` name `/ip/address`; vpn-manager publishes `/ip/address` rows scoped by interface); `cmd/flintwalld/addonevents.go` (`interface.address` and `neighbor` events are views of `/ip/address` and `/ip/neighbor`); `internal/addon/manifest/manifest.go` `MayPublish` (exact path match) | |
| REST and docs | `internal/api/objects.go` (`wholeView` `/routing/route`), `internal/docgen/restscen.go` (the REST scenarios use `/ip/address` throughout, a group with `/ip:read,write`), `internal/docgen/restobj.go` | examples |
| Codes | `internal/codes/codes.go`: every E-ADDR-, E-NEIGH-, E-ROUTE-, E-SET- entry names its path and its doc anchor (`settings/routing.md#ipaddress` and so on) | |
| Alarms | `internal/alarm/registry.go` (`/ip/settings/interface`, `/routing/route`) | |
| Schema tables keyed by path | `internal/schema/all/common.go` (common fields), `sections.go`, `listcolumns.go`, `viewpaging.go`; `internal/schema/iface/validate.go` lines 1077 to 1117 (interface-name references) | |
| Config storage | `internal/commit/managed.go` (managed records carry `Path`), `secretbind.go` (a stored secret is bound to its path and field, A-1488), `textio.go` (text import), `migrate_change.go` (`MigrateStaged`, candidates across an update, A-4072) | |
| Permissions | `internal/auth/auth.go`: a group rule or token scope is `<prefix>:<verbs>`, matched by whole path segment, so `/ip` never covered `/ipv6` and will not cover `/ipv6/address` | |
| Web UI | `ui/src/schema/menu.ts` (`SERVICES` mixes `/ip/dhcp-*` and `/ipv6/dhcp-*`), `tree.ts` (builds the tree from paths), `ui/src/windows/rowsummary.ts` (`/ip/address`, `/ip/neighbor`), `ui/src/fw/AddressWindow.tsx` (already asks `/ip/address` and `/ipv6/address`), `ui/src/shell/icons.tsx`, `ui/src/shell/pathicons.json`, `ui/src/fixtures/menu-paths.json`; tour `ui/e2e/tui.mjs`, `uxb.mjs`, `uxh2.mjs`; 29 files under `ui/src` mention the paths | |
| Tests | 160 files under `test/net` (663 mentions of `/ip/address` across `test/`), 4 under `test/e2e`, 11 OS tests (13, 33, 47, 54, 63, 64, 66, 72, 73, 74, 75), 12 lab scripts, `image/fwplatform/testdata/first-config*.json`, `internal/schema/all/testdata/*.txt` | |
| Docs | `docs/spec/settings/routing.md` (`/ip/address`, `/ip/neighbor`, `/ip/settings`, `/routing/route`, `/routing/rule`), `services.md`, `05-cli.md` (line 204 adds an IPv6 address in `/ip/address`), 111 Markdown files in all mention the paths | |

The CLI (`internal/cli`) is driven by the registry and has no hard-coded `/ip` path: navigation, completion and help
follow the new objects with no change. The text export (`/export`) writes objects in the registry's dependency order.

## 2. Target layout

### 2.1 Phase 1 (schema version 7): addresses, neighbours, settings

| Today | IPv4 | IPv6 |
|---|---|---|
| `/ip/address` | `/ip/address` | `/ipv6/address` |
| `/ip/neighbor` | `/ip/neighbor` | `/ipv6/neighbor` |
| `/ip/settings` | `/ip/settings` | `/ipv6/settings` |
| `/ip/settings/interface` | `/ip/settings/interface` | `/ipv6/settings/interface` |

`/ip/address` fields: `address` (IPv4 prefix or bare address, /32), `interface`, `network`, `peer-prefix` (0 to 32),
`broadcast`, `label`, `scope`, `preferred-lifetime`, `valid-lifetime`, `noprefixroute`, `route-metric`, `autojoin`,
`proto`. Status loses `family`, `tentative`, `temporary`, `global`, `link-local`, `dad-failed` (IPv6 only).

`/ipv6/address` fields: `address` (IPv6, /128 when bare), `interface`, `network`, `peer-prefix` (0 to 128),
`preferred-lifetime`, `valid-lifetime`, `noprefixroute`, `route-metric`, `autojoin`, `proto`, `advertise`,
`from-pool`, `subnet-id`, `no-dad`, `eui-64`, `optimistic`, `home`, `mngtmpaddr`. Status keeps the IPv6 ones, loses
`family`, `broadcast`-related text.

`/ip/neighbor`: `address` (IPv4), `interface`, `mac-address`, `state`, `published` (proxy ARP), `managed`,
`extern-learn`, `disabled`. `/ipv6/neighbor`: the same plus `router`; `published` is proxy NDP (needs `proxy-ndp` on the
interface, W-NEIGH-PROXY). The `flush` action loses `family=`.

`/ip/settings` and `/ipv6/settings` (a name keeps its kernel name in that family; a prefix that only said the family
is dropped):

| Today in `/ip/settings` | Goes to |
|---|---|
| `ipv4-forward` | `/ip/settings forward` |
| `ipv6-forward` | `/ipv6/settings forward` |
| `ipv4-multipath-hash-policy`, `ipv6-multipath-hash-policy` | `multipath-hash-policy` in each |
| `ipv4-neighbor-gc-thresh1..3`, `ipv6-neighbor-gc-thresh1..3` | `neighbor-gc-thresh1..3` in each (E-SET-GC in each) |
| `ipv4-frag-high-thresh`, `ipv4-frag-time` | `/ip/settings frag-high-thresh`, `frag-time` |
| `ipv6-hop-limit` | `/ipv6/settings hop-limit` |
| `icmp-ipv6-rate-limit` | `/ipv6/settings icmp-rate-limit` |
| `ipv6-route-max-size` | `/ipv6/settings route-max-size` |
| `accept-redirects`, `accept-source-route`, `ip-nonlocal-bind`, `fwmark-reflect`, `multipath-hash-fields`, `neighbor-gc-stale-time` (write both families) | the field in **both**, the stored value copied into both |
| `rp-filter`, `send-redirects`, `secure-redirects`, `log-martians`, `multipath-use-neighbor`, `no-pmtu-disc`, `icmp-rate-limit`, `icmp-rate-mask`, `icmp-errors-use-inbound-address`, `icmp-echo-ignore-broadcasts`, `icmp-echo-ignore-all`, `icmp-ignore-bogus-errors`, `ip-dynaddr`, `min-pmtu`, `forward-use-pmtu`, `default-ttl` (IPv4 only in the kernel) | stay in `/ip/settings` |
| `tcp-syncookies`, `tcp-timestamps`, `tcp-mtu-probing`, `tcp-fwmark-accept`, `local-port-range`, `local-reserved-ports`, `unprivileged-port-start`, `tcp-`/`udp-`/`raw-l3mdev-accept` (one `net.ipv4` knob that governs both families' sockets) | stay in `/ip/settings`, where the kernel keeps them, each help saying it applies to IPv6 too, and `/ipv6/settings`' help pointing there |
| `management-from` (node-specific, A-121) | stays in `/ip/settings`, its help saying it covers both families' management addresses and defaults |

`/ip/settings/interface` and `/ipv6/settings/interface`, both keyed by `interface`:

| Today | Goes to |
|---|---|
| `rp-filter`, `src-valid-mark`, `send-redirects`, `log-martians`, `arp-*`, `proxy-arp`, `proxy-arp-pvlan`, `promote-secondaries`, `accept-local`, `route-localnet`, `shared-media`, `drop-unicast-in-l2-multicast`, `medium-id`, `drop-gratuitous-arp` | `/ip/settings/interface` |
| `proxy-ndp`, `disable-ipv6`, `accept-ra`, `accept-ra-defrtr`, `accept-ra-pinfo`, `accept-ra-mtu`, `accept-ra-rt-info-max-plen`, `ra-default-check`, `ra-default-distance`, `autoconf`, `addr-gen-mode`, `stable-secret`, `accept-dad`, `keep-addr-on-down`, `use-tempaddr`, `dad-transmits`, `optimistic-dad`, `use-optimistic`, `router-solicitations`, `ndisc-notify`, `drop-unsolicited-na`, `accept-untracked-na` | `/ipv6/settings/interface`, same names |
| `ipv6-mtu` | `/ipv6/settings/interface mtu` |
| `forwarding`, `accept-redirects`, `accept-source-route`, `ignore-routes-with-linkdown` (write both families) | both, value copied |
| `arp-timeout` (writes both families' reachable time) | `/ip/settings/interface arp-timeout` and `/ipv6/settings/interface neighbor-timeout`, value copied |
| `return-path` | both, value copied: each family's return path is its own (proposed, Q5) |
| `routed-prefix` | split by the family of each prefix |
| `domain` | stays in `/ip/settings/interface`; `/ipv6/settings/interface domain` unset means the same as the IPv4 row's, so a dual-stack network sets it once and an IPv6-only one can set its own (proposed, Q3) |

Status fields follow their family (`effective-rp-filter`, `effective-arp-*` to IPv4; `ra-default-router`,
`stable-secret-state` to IPv6; `effective-forwarding`, `drift`, `return-table`, `return-dropped`, `wan-guard-dropped`
per family).

Gaps the split shows (the catalogue rule, A-114): `/ipv6/settings` has no `icmp echo_ignore_all`,
`echo_ignore_multicast`, `echo_ignore_anycast`, `icmp ratemask`, `ip6frag_high_thresh`/`ip6frag_time`,
`route/mtu_expires`, `route/min_adv_mss`, `flowlabel_*`, `auto_flowlabels`, `seg6_flowlabel`, `max_dst_opts_number`,
`max_hbh_opts_number` and friends. Each gets a catalogue row in `docs/spec/settings/routing.md` (MVP or omitted with
a reason) in the settings step, after the answer to Q6. None is added by the migration, so nothing changes on
upgrade.

### 2.2 Phase 2 (schema version 8): routes

| Today | IPv4 | IPv6 |
|---|---|---|
| `/routing/route` | `/ip/route` | `/ipv6/route` |

Each keeps every field of today's route; family-only checks (E-ROUTE-V4, E-ROUTE-V6, E-ROUTE-MAPPED) become a single
"wrong table" check. An IPv4 route through an IPv6 gateway (RFC 5549) is an IPv4 route: it is in `/ip/route`. The
kernel view of each lists that family's kernel routes. The trigger condition `object=` and the enable/disable action
take `/ip/route` and `/ipv6/route`. `/routing` keeps `/routing/table`, `/routing/rule`, `/routing/nexthop`,
`/routing/check` and the dynamic protocols. Phase 2 is a step of its own so the place can be confirmed (Q1) and so
the largest blast radius is not in the same version as the address move.

### 2.3 What stays mixed, and why

- **Firewall rules, NAT and mangle** keep `family` (A-5070 to A-5072). A policy is usually the same for both
  families; two tables would double every rule and invite a gap between them, which is the risk D-04 named.
- **Alias lists stay both-family.** An alias names hosts and networks by meaning (a server, a provider's block, an
  interface's own addresses, a country, an ASN, a URL feed), and most of those have both families: a name resolves to
  A and AAAA, an interface alias reads both families' live addresses, a GeoIP country or ASN has both. A rule that
  matches `dst-alias=servers` must match the server on both families without the operator keeping two lists in step.
  The alias already has `family` to narrow it (it is a common field on its form), and nft gets one set per family. It
  was not asked to change.
- **Zones, policies, service lists, the port map**: about interfaces and ports, not addresses.
- **`/ip/dns`** and its children: one resolver answers both families' questions over both families; A and AAAA are
  record types. **`/ip/mdns-relay`** keeps its `family` field. They stay under `/ip`, where a resolver lives in the
  familiar layout.
- **`/routing/rule`** keeps `family` (auto, ipv4, ipv6, both): a policy rule (a mark to a table) is usually wanted on
  both families, and the kernel gets one rule per family already.
- **`/routing/table`** (a table number is shared by both families in the kernel), **`/routing/nexthop`** (has
  `family`; an IPv6 next hop can serve an IPv4 route), **`/routing/check`** (a probe, referenced by routes of both
  families and by `ra-default-check`), BGP, OSPF, BFD, RPKI: protocols with channels per family in one BIRD config.
- **HA VRRP** instances hold VIPs of both families, as keepalived does.

## 3. How rows migrate

Schema version 7 (phase 1), in `internal/schema/migrate_v7.go`, registered in `internal/schema/version.go` as
`{From: 6, Apply: migrateV7}`, in the style of `migrate_v6.go`: a pure function over the decoded objects map, with
`migrate_v7_test.go`. Version 8 is the same for routes.

1. **A row moves by its value's family.** A `/ip/address` row whose `address` parses as IPv6 moves to
   `/ipv6/address`; a `/ip/neighbor` row by `address`; (v8) a `/routing/route` row by `dst-address` to `/ip/route` or
   `/ipv6/route`. A value that does not parse is a migration error naming the row (the running config was validated,
   so only damaged data gets here, and "a migration that can't be automatic stops the update before reboot").
2. **Ids are kept.** A moved row keeps its id and its position. Ids are ULIDs, unique across paths, so no clash is
   possible. This is what keeps everything keyed by row id unchanged: the auto `subnet-id` allocations
   (`recon/pools`, `wan.SubnetIDsNeeded`), the managed overlays from WAN pools, history diffs, and the netdev record
   (owned addresses are keyed by the kernel's address key, so the kernel is not touched).
3. **A settings row is split.** The singleton `/ip/settings` gives `/ipv6/settings` (singleton id) the IPv6 fields
   (renamed as above) and copies of the both-family fields; the IPv4 row keeps the rest. A `/ip/settings/interface`
   row: when it holds any IPv6-only field, a `/ipv6/settings/interface` row for the same interface is made with them
   and copies of the both-family fields. If the row holds IPv6-only fields alone, it moves whole with its id and no
   IPv4 row is left; otherwise the IPv4 row keeps the id and the IPv6 row gets an id made from it
   (`detID(id, "ipv6-split")`, as `migrate_v6.go` does for the port split), so a second read of the same config gives
   the same rows. `routed-prefix` items go to the row of their family. A both-family field that was unset stays unset
   in both (the default is the same in both tables).
4. **Comments are left alone.** A moved row means exactly what it did, so its comment is not touched (a note on every
   moved row would be noise in every list). A field that never had an effect and cannot exist on the new table (an
   IPv4-only field stored on an IPv6 row, which E-ADDR-V4 refused at commit, so only an old snapshot can hold one) is
   dropped, and only then the comment starts `Changed on upgrade:` with what was dropped, shown by the notice N-IP-1
   until the comment changes, as N-FW-1 and N-FW-2 do.
5. **Secrets.** `stable-secret` keeps its reference. The binding check (`internal/commit/secretbind.go`, A-1488)
   reads the running config and retained revisions, both of which are migrated in memory before they are read, so
   the reference is bound to `/ipv6/settings/interface stable-secret` after the move. The revision value index
   (`revValueKey(path, field)`) must be built from the migrated revision; a test re-imports the box's own pre-split
   JSON export with the reference and expects no change and no E-SECRET-1.
6. **References between rows.** No object references an address, neighbour or settings row by id (checked: no
   `schema.Ref` to them). References go the other way and by name: an address names an interface and a pool, a route
   names a table, a check and a nexthop, a check names a route by nothing. So no reference needs rewriting in phase 1.
   In phase 2, trigger conditions (`object=/routing/route` with `dst-address`) and trigger actions that name a route
   row move with the route's family; HA `ha-role` is a field of the route and moves with it.
7. **Group path rules and token scopes** (`/system/user/group path-rules`, `/system/user/api-token scope`) are
   rewritten so every user can do exactly what they could. Rules are matched by longest prefix and segment
   (`internal/auth/auth.go`), so `/ip:write` today covers IPv6 addresses and would not cover `/ipv6/address`. For each
   new path (`/ipv6/address`, `/ipv6/neighbor`, `/ipv6/settings`, `/ipv6/settings/interface`; in v8 `/ip/route` and
   `/ipv6/route`) and each verb, the migration evaluates the old rules on the path it came from (`auth.Check`) and, if
   the new rules would decide differently, adds one rule at the new path stating the old decision, `!` included. It
   never adds a whole `/ipv6` rule, which would widen access to pools and DHCPv6. Built-in groups (`/:...`) need
   nothing.
8. **Text export and import.** A text export with a `# Flintwall config, schema version 6` header (or older) is read
   by moving each row as the stored config is: the family is in the row, so unlike the port split this is a
   row-local, deterministic change. `internal/commit/textio.go` calls a new `schema.MigrateTextRowV7(path, fields)
   (newPath string, err error)` before `e.reg.Object(path)` (the path lookup must come after it, which is a change to
   that loop's order). A settings line that splits becomes two lines. An old `# subtree /ip` export covers the new
   twins too (`/ip` at version 6 meant both families' addresses, neighbours and settings), so a declarative import of
   it still replaces what it named and nothing else.
9. **Staged candidates** across the update (A-4072): `schema.MigrateStaged` (`migrate_change.go`) already runs each
   change through the migrations as a row; a change can now come out with a different `Path` (a set) or as two
   changes (a settings row that splits; the IPv4 half keeps the change's id). An unset of a moved field follows the
   rename table, extended to carry a path (`rename.ToPath`).
10. **The managed store** (`internal/commit/managed.go`, `managedFile.Format`): records carry `Path`. At load a record
    of an older format is moved by the same rule: an overlay record (WAN pool `address`, `pref-src`) follows the
    config row with its id; a published record (vpn-manager's tunnel address) follows its value's family. A record
    that still cannot be read is set aside with the existing alarm (A-2936), never dropped silently. The format number
    goes up so an older core reading it after a revert sets it aside instead of misreading it.
11. **HA.** `internal/schema/ha/scope.go` gets `/ipv6/address: Node` (each box's own, as `/ip/address` is) and
    `/ipv6/neighbor`, `/ipv6/settings`, `/ipv6/settings/interface` Shared (in v8 `/ip/route`, `/ipv6/route` Shared,
    `/routing/route` gone); the scope test already fails on a path that is not reviewed. `management-from` stays
    NodeSpecific on `/ip/settings`. Mixed versions follow A-1398 and A-1404 unchanged: a version 7 box migrates a
    version 6 primary's tree forward; a version 6 box refuses a version 7 tree with E-HA-52.

### 3.1 Old paths and scripts after the upgrade

Recommendation: **no aliases; refuse with a plain message that names the new place.** Flintwall has no public
release, A-1680 set the precedent (a rename with no alias), and every earlier schema change (versions 3 to 6) moved
the words without keeping the old ones. An alias would have to pick a table per row anyway, would keep two spellings
alive in help, completion and docs, and would make the next person ask the same question again.

What an old script sees:

| Input | Result |
|---|---|
| `/ip/address add address=2001:db8:1::1/64 interface=lan0` (CLI, REST, headerless snippet) | refused, **E-ADDR-OTHER-FAMILY**: "this is an IPv6 address: IPv6 addresses are in /ipv6/address" |
| the same with `from-pool=` | the field error says `from-pool is on /ipv6/address` (a moved-field table that `schema.UnknownField` consults) |
| `/ip/neighbor add address=2001:db8::5 ...` | **E-NEIGH-OTHER-FAMILY**, naming `/ipv6/neighbor` |
| `/ip/settings set ipv6-forward=no` | unknown field, the message naming `/ipv6/settings forward` |
| `/ip/settings/interface set lan0 accept-ra=2` | unknown field, naming `/ipv6/settings/interface` |
| (v8) `/routing/route ...` | "no such object type: routes are in /ip/route and /ipv6/route" (a moved-path table that the CLI's and REST's not-found answer consults) |
| a version 6 text export | migrated, as above |
| a JSON export or backup of any older version | migrated |

The moved-path and moved-field tables (`internal/schema/moved.go`, new) are data, read by the not-found and
unknown-field answers only; they never accept the old spelling.

## 4. Risks

| Risk | What could happen | How the design meets it | Test |
|---|---|---|---|
| Management lockout at the upgrade | With `management-from=config` (A-121) the management port's addresses and defaults are config rows. If the moved rows looked new to netdev, it would delete and re-add the IPv6 address (DAD, sockets closed) and the routes | Ids are kept; the owned-address record is keyed by kernel key; the reconciler's plan for the migrated config against the kernel the old version left must be empty | Unit: plan of migrated config vs. applied state of the old one is empty (golden corpus, below). OS test 76: an SSH session over IPv6 survives the update, and `ip monitor` sees no `Deleted` address or route |
| The management guard misses IPv6 | `internal/commit/users.go` reads only `addressPath`; after the split an IPv6 address change on a management port would not ask for a confirm | The guard (and `lockout.go`, `mgmtdefault.go`) read through the new seam helpers | Unit: changing the IPv6 management address needs a confirm (positive control: an IPv4 change does today) |
| A both-family knob lost on one family | e.g. `accept_source_route` on IPv6 back to 0 (which accepts type 2), or `ip_nonlocal_bind` off on IPv6 | Copy rule in section 3; `SysctlDesired` equivalence test | Unit: for every config in the golden corpus, `SysctlDesired`, the nft ruleset, the netdev plan, Kea, radvd and the BIRD config of the migrated config equal the goldens recorded on master before the change |
| HA pair on mixed versions | The secondary updated first reads the primary's version 6 tree | A-1398 (forward migration) and A-1404 (no down-conversion), unchanged | OS test 47 (update-pair) run across version 7 |
| Revert and retry (as OS test 72) | A revert to version 6 must find its own config untouched; a retry must give the same rows | Migrations run on a copy (03-config, A-343); derived ids are deterministic | OS test 76: revert, then retry, then keep and reboot; the rows and ids are the same on the retry |
| Stored secrets | `stable-secret` refused as a reference bound to another path | Section 3, step 5 | Unit: re-import of own pre-split export, no E-SECRET-1 |
| Managed store | WAN pool overlays and addon-published rows set aside, the LAN losing its delegated address until the WAN re-publishes | Section 3, step 10 | Unit: a version 6 managed file with a pool overlay and a published IPv6 row loads with no record set aside |
| Group rules | A group loses (or gains) access to IPv6 addresses | Section 3, step 7, decision by decision | Unit: allow, revoke (`!`) and nested prefixes, each checked with `auth.Check` before and after |
| Third-party addons | A manifest naming `/ip/address` can no longer publish an IPv6 address | `api-version` 1 manifests that name a moved path are read as naming its twins; the built-in manifests name both. What the addon may do is the same as before, so its approval is not widened | Unit on `internal/addon/manifest`; the vpn-manager net test publishes an IPv6 tunnel address |
| Users' scripts | They break | Accepted pre-1.0; every refusal names the new place | T-LINT style near-miss tests for each message |
| UI state | Favourites, columns and widths saved under `/ip/address` show IPv4 only | Personal settings are not migrated (03-config); a favourite still opens | none (accepted) |
| Big mechanical test change | 160 `test/net` files write IPv6 rows to `/ip/address` | Step 1 adds `testbox` helpers that pick the path from the value, so tests change once | The net suite in the confirmation wave |

## 5. Build order

Each step is mergeable alone, keeps every test passing, and is lab-tested before merge (`flintwall-merge`). Efforts
are agent-days of a Sonnet coder plus its own tests; lab passes are extra.

| Step | What | Version | Effort |
|---|---|---|---|
| 1. Seams and goldens | Helpers `ipcfg.AddressRows(c)`, `ipcfg.NeighborRows(c)`, `ipcfg.SettingsRows`, `routing.RouteRows(c)` and path constants; every raw `Rows("/ip/address")` and friends in the files of section 1.4 goes through them (no behaviour change; `liveaddr.Path` becomes a list); a repo test refuses a raw read outside `ipcfg` and `routing`. `testbox` helpers that choose the path from the value. Golden outputs (sysctl, nft, netdev plan, Kea, radvd, BIRD) for a corpus of configs (`internal/schema/all/testdata`, `testbox/reftopo`, the first configs) recorded at this commit | none | 1.5 |
| 2. Migration machinery | Row moves between paths in `Migrate`, `MigrateTextRow*` returning a path, `MigrateStaged` with a changed path and splits, managed-store format and record moves, group-rule rewrite by decision, the moved-path and moved-field tables, manifest twins. Proven under the `schematest` build tag with a test-only object move, as A-1398 did for versions | none | 2 |
| 3. Addresses and neighbours | `/ipv6/address`, `/ipv6/neighbor`, `/ip/*` IPv4-only, E-ADDR-OTHER-FAMILY, E-NEIGH-OTHER-FAMILY, E-ADDR-V4, E-ADDR-V6 and E-ADDR-V6-SCOPE retired (numbers never reused), catalogue sections in `routing.md`, codes, `common.go`/`sections.go`/`listcolumns.go`, HA scope, installer first config, addon manifests and events, docgen scenarios, `05-cli.md`. On one branch with step 4, merged together | 7 | 3 |
| 4. Settings | `/ipv6/settings`, `/ipv6/settings/interface`, the field map, `sysctl.go` reading both, per-family return path, `routed-prefix` split, `domain` rule, `stable-secret`, alarm registry, `recon/dhcp` and `recon/ppp` status, the new IPv6 knobs accepted under Q6 | 7 (same) | 2.5 |
| 5. UI and tour | Menu: `/ip` and `/ipv6` branches (Addresses, Neighbours, Settings, and in phase 2 Routes), the Services group unchanged; `rowsummary.ts`, `pathicons.json`, `menu-paths.json`; the tour's address and settings windows on both paths. Rides with steps 3 and 4 where a test would break; the menu work is its own commit | with 3/4 | 1 |
| 6. Confirmation of version 7 | OS test 76 (update across version 7, revert, retry, keep, management over IPv6 and IPv4), test 47 across it, the net suite once | | 1.5 lab |
| 7. Routes | `/ip/route`, `/ipv6/route`, version 8 migration, triggers, `wholeView`, `mgmtdefault.go`, `wan/pieces.go` `pref-src`, `radefault.go`, `flush.go`, HA, installer, the UI's Routes entries | 8 | 3 |
| 8. Confirmation of version 8 | OS test 77 (as 76 for routes, with a check, `ha-role` and a trigger on a route), test 75 (checks) | | 1 lab |

About 14 agent-days and 3 to 4 lab days in all, phase 1 about 9.

## 6. Tests

- **Unit, `internal/schema`**: `TestMigrateV7MovesRowsByFamily` (every moved object, both families, ids and positions
  kept, a second run gives the same rows), `TestMigrateV7SplitsSettings` (each field of the map, each both-family copy,
  a v6-only interface row moving whole, the derived id), `TestMigrateV7DropsNeverEffectiveFields` (N-IP-1, with a
  near miss that drops nothing), `TestMigrateTextRowV7` (old header moved, headerless refused with the message),
  `TestMigrateStagedV7` (a set, an unset, a split), `TestMovedTables` (every message names a real path and field).
- **Unit, elsewhere**: group-rule rewrite (`internal/commit` or `internal/auth`), managed-store load, manifest twins,
  the management guard over IPv6, the golden equivalence of step 1 for every corpus config (this is the test that can
  fail if a knob or a row is lost: the goldens come from the build before the split, not from the code under test).
- **Codes**: each new code has a test that raises it and a near miss that does not (T-LINT-1/2); the codes registry
  test catches retired entries.
- **OS lab, set 1**: test 76 (`test/os/tests/76-update-schema-v7.sh`, after 72's pattern: install the version 6
  image, commit addresses, neighbours, settings and a `/ip/settings/interface` row with both families' fields, a
  `stable-secret`, a group with `/ip:read,write`, a staged candidate, a `from-pool` address; update; read every row
  back against expected rows written in the test; IPv4 and IPv6 management reached all through; revert, retry,
  keep, reboot); test 47 across it; tests 13, 73 and 74 (management from config) on the new image. The expected rows
  are written in the test, not read from the box.
- **UI**: a T-UI test and tour step: the menu has IP and IPv6 with Addresses, Neighbours and Settings; adding an IPv6
  address from `/ipv6/address` works; adding one in `/ip/address` shows E-ADDR-OTHER-FAMILY's message; the address
  window (`AddressWindow.tsx`) still finds an IPv6 address's network. Both families.
- IPv6 is not an afterthought here: every test above runs both families, and the IPv6 side is where the new code is.

## 7. Questions

1. **Routes**: move them to `/ip/route` and `/ipv6/route` (recommended, the familiar layout, as phase 2 with its own
   version), or keep `/routing/route` holding both?
2. **Neighbours**: `/ip/neighbor` and `/ipv6/neighbor` (recommended, one word for one thing), or `/ip/arp` and
   `/ipv6/neighbor`?
3. **An interface's domain**: one value in `/ip/settings/interface` that `/ipv6/settings/interface` inherits unless it
   sets its own (recommended), one value in IPv4 only, or two independent values?
4. **Socket and TCP knobs the kernel keeps under `net.ipv4` but applies to both families** (`tcp-syncookies`,
   `local-port-range`, `tcp-timestamps` and the rest): stay in `/ip/settings` with help saying so (recommended, the
   kernel's truth), or move to `/system/settings`?
5. **Return path**: per family, each table its own `return-path` (recommended, the migration copies today's value),
   or one per interface?
6. **New IPv6 kernel settings** the split shows missing (echo ignore all, multicast and anycast; ICMPv6 rate mask;
   IPv6 fragment limits; route MTU expiry and minimum advertised MSS; flow label settings; extension header limits):
   MVP in the settings step (recommended, "expose every setting"), or later?
7. **Old paths**: refused with a message naming the new place (recommended), or accepted as an alias for one release?
8. **Field names**: drop the family prefixes in the new tables (`ipv6-forward` becomes `/ipv6/settings forward`,
   `ipv6-mtu` becomes `mtu`; recommended), or keep today's names?

Lesser points decided in the design unless answered otherwise: moved rows keep their comments (N-IP-1 only where
a field was dropped); `/routing/rule`, `/routing/table`, `/routing/nexthop` and `/routing/check` stay as they are;
`management-from` stays in `/ip/settings`; the IPv6 reachable time is called `neighbor-timeout`. Not in scope, noted
for later: `/ip/pool` (DHCPv4 ranges) and `/ipv6/pool` (prefix pools) share a leaf name for different things.

# Settings catalogue

This folder holds the settings each Flintwall feature exposes. A feature that covers only the common settings is a trap: a WireGuard tunnel you can configure but can't set the MTU on is missing a basic part of what a tunnel is. A feature here is not done until every row in its table is either implemented or explicitly omitted with a reason.

**Rule:** a setting is the union of what mature routing platforms expose and what the Linux backend can do. Anything left out is listed with a reason. Nothing is dropped silently.

## Files

| File | Covers |
|---|---|
| [interfaces-l2.md](interfaces-l2.md) | ethernet, vlan, bridge, bond, loopback, veth |
| [interfaces-vpn-ppp.md](interfaces-vpn-ppp.md) | wireguard, pppoe-client, l2tp-client, gre, ipip, sit, vxlan |
| [routing.md](routing.md) | addresses, neighbours, IP settings, tables, nexthops, routes, rules, BGP, BFD, route filters, health checks |
| [firewall.md](firewall.md) | zones, rules, stateless, NAT and NPTv6, connection tracking helpers, mangle, aliases, country and AS data, the service list, timeout policies, conntrack, flow offload, MSS |
| [qos.md](qos.md) | CAKE, HTB, IFB ingress shaping, and each interface's queue: fq_codel, fq, PIE, CoDel, SFQ, FIFOs, multiqueue and BQL |
| [services.md](services.md) | DHCP server and client, DHCPv6 server and client, prefix delegation, router advertisements, DNS, the mDNS relay, NTP, SNMP, LLDP, WoL, netwatch |
| [system.md](system.md) | identity, clock, users, management services, logging, certificates, backup, tools |
| [ha.md](ha.md) | VRRP, connection state sync, config sync |
| [containers.md](containers.md) | the optional container component |
| [triggers.md](triggers.md) | conditions and actions that respond to state changes |
| [platform.md](platform.md) | disks, snapshots, updates, boot environments, addons, box-wide settings, health |

## Format of each object

```markdown
## /interface/wireguard

One line on what this object is, and how it maps to the backend.

**Backend:** kernel wireguard via netlink (wgctrl).

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| mtu | int, 1280-65456 | 1420 | mtu | netlink IFLA_MTU | MVP | yes | Changing it must not recreate the interface |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| last-handshake | wgctrl peer | last-handshake | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|

### Validation
Cross-field and cross-object rules, each one a commit-time error or warning.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
```

**Column meanings**

- **Setting:** Flintwall's name, in kebab-case. Use the name network engineers already know when there is one, so skills transfer.
- **Known as:** the name this setting usually goes by on other network platforms, or `-` if none. No product is named. Settings only the Linux backend has are wanted too.
- **Backend knob:** the exact netlink attribute, config directive, sysctl or command flag.
- **Tier:** `MVP` (first usable release, needed for the reference deployment or basic completeness), `Later` (planned, not blocking), `Omit` (goes in the Omitted table instead). An MVP row that needs something a later milestone builds says which, as `MVP (M7)`, and its note says what it waits for (A-170). Nothing else goes in the cell.
  - **How the catalogue test reads it.** `TestSchemaMatchesCatalogue` fails on an `MVP` row its object doesn't have once the object exists. It lists an `MVP (M7)` row as waiting while [Progress](../13-roadmap.md#progress) doesn't say M7 is done, and fails on it like any `MVP` row once it does, so M7's own run has to build it. A row of a shared table, such as the firewall's match properties, counts as built when any object of its file has it. A tier that isn't one of these fails the test. Progress counts a milestone as done when its status begins `Done` or `Built`; `Mostly built` is not done. An `MVP` row of an object the schema doesn't have fails too, unless the object is listed in `KnownGaps` (`internal/schema/catalog/gaps.go`) with a reason and a todo, and an entry that excuses nothing fails (A-1150).
  - **Use it only for a real dependency,** such as a match on a helper that M7's `/firewall/helper` defines. A row that's simply not done yet stays `MVP`, and fails.
- **Live?:** can it change without disturbing traffic? `yes`, `flap` (brief disruption to this object only), or `restart` (a daemon restarts), `recreate` (the interface is destroyed and made again, so its ifindex changes) or `boot` (read when a module loads, so a change waits for the next boot with an alarm until then, A-251). `TestSchemaMatchesCatalogue` compares the cell with the schema's impact class, and refuses any other word. This feeds the commit impact preview.

**Address types.** An IP address, prefix, range or `[addr]:port` setting takes any valid spelling and stores one canonical form, RFC 5952 (D-76). A zone such as `fe80::1%eth0` is refused unless the row says otherwise.

**A status field may be absent (A-1697).** A status field of a row is there when the box can read it, with `""` or `0` only where that is the real value. When its source can't be read (a daemon that doesn't answer, a file that isn't there, a kernel switch that is off), the field is left out of the row and never replaced by a sentinel, as typed status leaves out a value that isn't known. A reader treats an absent field as unknown, not as empty. Where the reason is useful, a status field of its own says it, as `driver-unreported` does.

**A setting the box makes is `computed` (A-4432).** A config field that the box fills in when the row is added, such as an API token's id and creation time, is flagged `computed` in the schema, and its Notes cell says so. A client that gives one is refused (E-COMPUTED), the web form draws it read-only, and the CLI leaves it out of completion. It is still config: it is read, exported and restored like any other field, and it is never required and has no default.

**Be honest about evidence.** Mark anything not confirmed in a primary source with `(unverified)`. Don't invent properties or backend flags.

## Path tree

Paths are the same in the CLI, the REST API and the web UI menu. These are the agreed paths.

```text
/interface                   all interfaces, read-only combined view
/interface/ethernet
/interface/vlan
/interface/bridge            + /port  + /vlan
/interface/bond
/interface/loopback
/interface/veth
/interface/wireguard         + /peer
/interface/pppoe-client      + /session
/interface/l2tp-client       + /session
/interface/gre
/interface/ipip
/interface/sit
/interface/vxlan

/ip/address                  IPv4 addresses
/ip/neighbor                 ARP table
/ip/settings                 IPv4 sysctl-backed settings, global  + /interface
/ip/dhcp-client              + /lease-history
/ip/dhcp-server              Kea  + /network  + /lease  + /option  + /class  + /settings  + /active  + /lease-history
/ip/dhcp-relay
/ip/pool
/ip/dns                      + /static  + /forward  + /access
/ip/mdns-relay
/ipv6/address                IPv6 addresses
/ipv6/neighbor               neighbour discovery table
/ipv6/settings               IPv6 sysctl-backed settings, global  + /interface
/ipv6/nd                     router advertisements  + /prefix
/ipv6/dhcp-client            address and prefix delegation
/ipv6/dhcp-server            Kea  + /lease  + /option  + /class  + /settings  + /active  + /lease-history
/ipv6/dhcp-relay
/ipv6/pool

/routing/vrf
/routing/table
/routing/nexthop             nexthop objects and groups that routes name
/routing/rule
/routing/bgp/instance
/routing/bgp/peer
/routing/bgp/session         status only
/routing/ospf/instance
/routing/ospf/area
/routing/ospf/interface
/routing/ospf/neighbor     status only
/routing/bfd
/routing/filter
/routing/check               health probes that drive route activation

/firewall/zone
/firewall/policy             zone-pair defaults: action, tracking mode, logging, offload
/firewall/rule               ordered rules within a zone pair, and to or from the router
/firewall/nat
/firewall/mangle             marks, DSCP, TTL, MSS
/firewall/alias-list         + /entry
/firewall/ip-database        country and AS number databases for aliases
/firewall/service-list            named protocol and port groups
/firewall/ct-timeout-policy  named connection tracking timeouts, for rules and pairs
/firewall/helper             connection tracking helpers, attached rule by rule
/firewall/conntrack          settings
/firewall/connection         live table, status only
/firewall/connection-log     history of connections, status only
/firewall/listener           listening sockets and the zones that reach them, status only
/firewall/settings

/queue/shaper                CAKE per interface, including ingress through IFB
/queue/htb                   + classes
/queue/interface             the queue on an interface with no shaper
/queue/settings

/log                         log, searchable and read-only

/system/identity
/system/clock
/system/ntp/client           + /server
/system/ntp/server
/system/user                 + /group  + /ssh-key  + /api-token  + /settings  + /session  + /preferences
/system/service/ssh          + /web  + /api
/system/note
/system/resource
/system/cpu                   governor, frequency limits, energy preference
/system/reboot
/system/logging/settings
/system/logging/action
/system/logging/rule
/system/logging/audit
/system/snmp                 + /user  + /trap-target
/system/certificate          + /authority  + /management  + /acme-account  + /dns-update  + /challenge
/system/backup              + /target
/system/lldp                 + /settings
/system/trigger              + /condition  + /action
/system/shell
/system/ha                   + /vrrp  + /sync  + /status
/system/disk                 + /health  + /smart  + /device
/system/console
/system/snapshot
/system/settings
/system/update               + /boot-environment
/system/addon                + /settings
/system/health              + /history  + /settings  + /sensor  + /sensor-reading
/system/notification
/system/drift
/system/allocation
/system/addresses/stale-literals
/system/master-key
/system/secret
/container                   + /image  + /network  + /mount  + /env  + /registry  + /settings   optional component
/tool/ping  /tool/traceroute  /tool/capture  /tool/traffic  /tool/dns-lookup
/tool/bandwidth-test  /tool/wol
```

## Addresses that change

A PPP or DHCP WAN's address, and a delegated IPv6 prefix, change by themselves, and anything holding one of them as a fixed value goes stale. So (A-107):

- **A setting that takes an address of this box** takes one of three forms. Those are the rows marked A-107: tunnels' `local-address` and L2TP's `src-address`, `pref-src`, listen addresses, source addresses, router advertisements' `dns` and `ra-src-address`, and HA's local addresses.
  - A literal address, which never changes.
  - `<interface>`: that interface's one global address of the family the setting needs, such as a PPPoE session's IPv4. An error at commit if it can have more than one of that family.
  - `<interface>@<pool>`: that interface's one address taken from that `/ipv6/pool` (A-106).

  A reference follows its address with no commit. While there's no such address, what uses it waits, and its status says `waiting-for-address`. A service rebinds, and a tunnel is changed in place where the kernel allows, or made again where it doesn't.
- **Another host's address in a delegated prefix** is a `dynamic-ipv6-host` alias, in a firewall rule, a `dest-nat` target and a DNS AAAA record alike.
- **Router ids** are picked once by `auto`, never from a PPP or DHCP address, and kept.
- **Anything missed.** W-ADDR-1: a literal address or prefix anywhere in the config that's inside a prefix now delegated, or is an address a PPP or DHCP client now holds, is a warning at commit, naming the form to use instead. It is said for what the commit adds or changes, not for what the running config already has. A delegated prefix is seen where a pool's piece is on an interface (a pool with no piece yet, or one an interface does not take, is not), and a static pool's prefix is config and never said. A PPP session's address is its IPv4 local address, and an address a router advertisement gave is not read.
- **Reaching the box by name** while its address changes needs dynamic DNS, which is an addon ([07-addons.md](../07-addons.md)).

## What the platform provides

Flintwall runs on Alpine Linux with `linux-lts`, on x86_64. Daemons in use: kernel WireGuard through netlink, pppd for PPP, `go-l2tp` for L2TP control, BIRD for BGP, OSPF and BFD, nftables for the firewall, `tc` for shaping, Kea for DHCP on both families with the relays in the core, unbound for DNS, radvd for router advertisements, chrony for NTP, OpenSSH for login, snmpd if SNMP is enabled, and keepalived with conntrackd on an HA pair.

Interfaces are referenced by name, and configuration survives an interface disappearing, as a PPP interface does on every reconnect. Interface identity must be stable: a change that does not require recreating an interface must not recreate it.

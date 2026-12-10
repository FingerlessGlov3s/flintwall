---
title: "Objects"
description: "How an object is read and written, and an index of every object's REST section."
generated: true
weight: 3
---

Every object in the [settings reference](../../objects/) is served the same way, generated from its schema. Its page ends with a REST API section that lists its endpoints, says how a row is selected, and gives example request bodies.

| Kind | Endpoints |
|---|---|
| A table of rows | List and create at `/rest/PATH`, read, change, replace and remove at `/rest/PATH/{selector}`. |
| An ordered table | The same, and a row also has a position: `before` or `after` on a create, and `POST /rest/PATH/{selector}/move`. Order matters, as in a firewall rule list. |
| One row that always exists | Read, change and replace at `/rest/PATH`. It cannot be created or removed. |
| A view | Read only: what the system reports. |
| A personal object | Your own row, written at once with no candidate. |

Wherever there is a status, it is read at `/rest/PATH/status` or `/rest/PATH/{selector}/status`, and an action is a `POST` to `.../action/NAME`. Every object's list and read also take `view=effective`, which adds what managed state and dynamic sources contribute, with where each value came from.

A row is selected by `{selector}`: its id, which never changes, or, where the object has a key, that. A key with a slash in it is sent with the slash as `%2F`. Reading a list gives only the fields that differ from their defaults, and a secret as whether it is set, never as its value.

A body names fields exactly as the Fields table of the object's page does, and a field that is not there is an error. `PATCH` changes the fields it names. `PUT` replaces the row, so a field left out goes back to its default. A row that was read can be sent back as it is: its `id` and `pos` are accepted when they are unchanged.

## Every object

| Object | Kind | What it is |
|---|---|---|
| [`/container`](../../objects/container/#rest-api) | table | A container: an OCI image run by crun in its own namespaces and cgroup, attached to a firewall zone through a /container/network. |
| [`/container/env`](../../objects/container/env/#rest-api) | table | Environment variables for one container. |
| [`/container/image`](../../objects/container/image/#rest-api) | table | Images by digest. |
| [`/container/mount`](../../objects/container/mount/#rest-api) | table | Writable or persistent storage for one container: a ZFS dataset of its own, or a tmpfs. |
| [`/container/network`](../../objects/container/network/#rest-api) | table | Where containers attach: an existing /interface/bridge in a firewall zone. |
| [`/container/registry`](../../objects/container/registry/#rest-api) | table | Where images may come from, and the keys their signatures must be by. |
| [`/container/settings`](../../objects/container/settings/#rest-api) | one row | The optional containers component: off by default, and with no process, socket or firewall row while no container is enabled. |
| [`/firewall/alias-list`](../../objects/firewall/alias-list/#rest-api) | table | A named set of addresses of both families, with a type saying where they come from. |
| [`/firewall/alias-list/entry`](../../objects/firewall/alias-list/entry/#rest-api) | table | Rows of host, network and dynamic-ipv6-host aliases. |
| [`/firewall/connection`](../../objects/firewall/connection/#rest-api) | view | The live conntrack table. |
| [`/firewall/connection-log`](../../objects/firewall/connection-log/#rest-api) | view | One record per connection, written when it starts: what allowed it, what NAT did to it, and what mangle did. |
| [`/firewall/conntrack`](../../objects/firewall/conntrack/#rest-api) | one row | Connection tracking settings, each one sysctl or, under Helpers, one parameter of a helper's module. |
| [`/firewall/ct-timeout-policy`](../../objects/firewall/ct-timeout-policy/#rest-api) | table | Named timeouts for one protocol's states, set on the connections a rule or a pair accepts, in place of /firewall/conntrack's. |
| [`/firewall/helper`](../../objects/firewall/helper/#rest-api) | table | Helpers for protocols that carry addresses or ports in their traffic, such as FTP's data connection, so they work through NAT and a stateful pair. |
| [`/firewall/history`](../../objects/firewall/history/#rest-api) | view | What the firewall allowed and denied, newest first: each new connection, from its connection log record, and each denied attempt and each packet with no connection, from the connection log and the packet log. |
| [`/firewall/ip-database`](../../objects/firewall/ip-database/#rest-api) | one row | The country and AS number databases. |
| [`/firewall/listener`](../../objects/firewall/listener/#rest-api) | view | Every TCP socket listening and every UDP socket bound, read from the kernel, with the zones whose input policy lets traffic reach it. |
| [`/firewall/mangle`](../../objects/firewall/mangle/#rest-api) | ordered table | Marks, DSCP, TTL and MSS. |
| [`/firewall/nat`](../../objects/firewall/nat/#rest-api) | ordered table | Ordered, first match terminates. |
| [`/firewall/policy`](../../objects/firewall/policy/#rest-api) | table | One row per ordered pair of zones: default action, tracking, logging and offload. |
| [`/firewall/port-map`](../../objects/firewall/port-map/#rest-api) | table | A named map of protocol and external port to an internal address and port, filled by its entries, such as an addon's mappings. |
| [`/firewall/port-map/entry`](../../objects/firewall/port-map/entry/#rest-api) | table | One mapping: an IPv4 inside address is translated to from external-port, and an IPv6 one is a pinhole on its own port. |
| [`/firewall/rule`](../../objects/firewall/rule/#rest-api) | ordered table | One globally ordered list, evaluated first match terminates. |
| [`/firewall/service-list`](../../objects/firewall/service-list/#rest-api) | table | Named protocols and ports, for rules and NAT. |
| [`/firewall/settings`](../../objects/firewall/settings/#rest-api) | one row | Global firewall settings: flow offload, logging and the connection log. |
| [`/firewall/simulate`](../../objects/firewall/simulate/#rest-api) | one row | Says which route, zones, zone pair, rule and NAT a packet you describe would meet, without sending anything. |
| [`/firewall/zone`](../../objects/firewall/zone/#rest-api) | table | A named set of interfaces. |
| [`/interface`](../../objects/interface/#rest-api) | view | Every interface the kernel has, whatever its type. |
| [`/interface/bond`](../../objects/interface/bond/#rest-api) | table | A bond of Ethernet-type ports, in any of the kernel's modes. |
| [`/interface/bridge`](../../objects/interface/bridge/#rest-api) | table | A software bridge: layer 2 forwarding, with VLAN filtering available. |
| [`/interface/bridge/port`](../../objects/interface/bridge/port/#rest-api) | table | Membership of one interface in a bridge. |
| [`/interface/bridge/vlan`](../../objects/interface/bridge/vlan/#rest-api) | table | Which ports of a VLAN-filtering bridge carry which VLANs, tagged or untagged. |
| [`/interface/ethernet`](../../objects/interface/ethernet/#rest-api) | table | A physical port. |
| [`/interface/gre`](../../objects/interface/gre/#rest-api) | table | A point-to-point GRE tunnel carrying IP, on IPv4 or IPv6. |
| [`/interface/ipip`](../../objects/interface/ipip/#rest-api) | table | A point-to-point IPv4-in-IPv4 tunnel. |
| [`/interface/l2tp-client`](../../objects/interface/l2tp-client/#rest-api) | table | An L2TPv2 client over UDP, with the kernel carrying the data and pppd the PPP session inside. |
| [`/interface/l2tp-client/session`](../../objects/interface/l2tp-client/session/#rest-api) | view | One row per session of each L2TP client, kept across reboots. |
| [`/interface/loopback`](../../objects/interface/loopback/#rest-api) | table | A dummy interface for addresses that must stay up whatever the physical links do. |
| [`/interface/pppoe-client`](../../objects/interface/pppoe-client/#rest-api) | table | A PPPoE client on one Ethernet-like interface, run by pppd with the kernel carrying the session. |
| [`/interface/pppoe-client/session`](../../objects/interface/pppoe-client/session/#rest-api) | view | One row per session of each PPPoE client, kept across reboots. |
| [`/interface/sit`](../../objects/interface/sit/#rest-api) | table | An IPv6-in-IPv4 tunnel, for 6in4 and 6to4. |
| [`/interface/usb-tether`](../../objects/interface/usb-tether/#rest-api) | table | A phone's USB tethering, as a WAN or any other interface. |
| [`/interface/veth`](../../objects/interface/veth/#rest-api) | table | A virtual Ethernet pair: whatever enters one end leaves the other. |
| [`/interface/vlan`](../../objects/interface/vlan/#rest-api) | table | An 802.1Q or 802.1ad sub-interface on an Ethernet, bond or bridge parent. |
| [`/interface/vxlan`](../../objects/interface/vxlan/#rest-api) | table | A VXLAN segment: a layer 2 interface over UDP. |
| [`/interface/wireguard`](../../objects/interface/wireguard/#rest-api) | table | A WireGuard tunnel: one kernel interface with a key, a listen port and any number of peers, including none. |
| [`/interface/wireguard/peer`](../../objects/interface/wireguard/peer/#rest-api) | table | One remote peer on a tunnel. |
| [`/ip/address`](../../objects/ip/address/#rest-api) | table | IPv4 addresses on the interfaces: print lists these rows, and print kernel lists every IPv4 address the kernel has, whoever made it. |
| [`/ip/dhcp-client`](../../objects/ip/dhcp-client/#rest-api) | table | A DHCPv4 client on one interface: a WAN's address, routes and servers from a lease. |
| [`/ip/dhcp-client/lease-history`](../../objects/ip/dhcp-client/lease-history/#rest-api) | view | One row per lease of every DHCPv4 client, kept across restarts and reboots. |
| [`/ip/dhcp-relay`](../../objects/ip/dhcp-relay/#rest-api) | table | Relays DHCPv4 between clients on one interface and servers elsewhere (RFC 1542, RFC 3046), in the core. |
| [`/ip/dhcp-server`](../../objects/ip/dhcp-server/#rest-api) | table | A DHCPv4 service on one interface, served by kea-dhcp4. |
| [`/ip/dhcp-server/active`](../../objects/ip/dhcp-server/active/#rest-api) | view | Every lease kea-dhcp4 holds now, static and dynamic, read from its control socket. |
| [`/ip/dhcp-server/class`](../../objects/ip/dhcp-server/class/#rest-api) | table | A set of clients, by what they send or where they are, which can get their own options, boot settings, lease times and limits, or be the only ones a server or pool serves. |
| [`/ip/dhcp-server/lease`](../../objects/ip/dhcp-server/lease/#rest-api) | table | A static lease: a reservation by MAC, client id or relay circuit id, with an address, a host name, options and classes. |
| [`/ip/dhcp-server/lease-history`](../../objects/ip/dhcp-server/lease-history/#rest-api) | view | One row per binding: who had which address, from when to when. |
| [`/ip/dhcp-server/network`](../../objects/ip/dhcp-server/network/#rest-api) | table | Options handed out for one IPv4 prefix: a Kea subnet, with a permanent subnet id. |
| [`/ip/dhcp-server/option`](../../objects/ip/dhcp-server/option/#rest-api) | table | One DHCPv4 option with its value, sent wherever a network, static lease or class names it. |
| [`/ip/dhcp-server/settings`](../../objects/ip/dhcp-server/settings/#rest-api) | one row | What every DHCPv4 server shares: kea-dhcp4's lease handling, threads, sockets, logging and the forensic log. |
| [`/ip/dns`](../../objects/ip/dns/#rest-api) | one row | The resolver: unbound, forwarding or recursing, with DNSSEC, a cache, and the answers in /ip/dns/static. |
| [`/ip/dns/access`](../../objects/ip/dns/access/#rest-api) | table | Who may query the resolver. |
| [`/ip/dns/blocklist`](../../objects/ip/dns/blocklist/#rest-api) | table | Feeds of names to block, in hosts, domain-list or RPZ format, fetched like alias feeds: the last good list is kept, a failure raises an alarm, and a list that shrinks too far is refused. |
| [`/ip/dns/dynamic-server`](../../objects/ip/dns/dynamic-server/#rest-api) | view | DNS servers a WAN's DHCP lease or PPP session offered, used as forwarders after /ip/dns servers while /ip/dns has use-dynamic-servers=yes. |
| [`/ip/dns/forward`](../../objects/ip/dns/forward/#rest-api) | table | Conditional forwarding: a zone's queries go to its own servers, such as an internal domain or a reverse zone. |
| [`/ip/dns/static`](../../objects/ip/dns/static/#rest-api) | table | Local records unbound answers itself, and names it answers for with NXDOMAIN, no data, a null address or REFUSED. |
| [`/ip/dns/view`](../../objects/ip/dns/view/#rest-api) | table | A resolver of its own for one firewall zone's clients: it answers on the zone's interfaces in place of the main resolver, forwards only to its own servers and those published into it, such as a VPN provider's in-tunnel resolvers, and sends only from outgoing-interface's addresses. |
| [`/ip/dns/view-server`](../../objects/ip/dns/view-server/#rest-api) | table | Upstreams for a resolver view, after its own servers, while its use-published is on. |
| [`/ip/mdns-relay`](../../objects/ip/mdns-relay/#rest-api) | table | Relays mDNS discovery one way, by service type, from where devices are to where clients are. |
| [`/ip/neighbor`](../../objects/ip/neighbor/#rest-api) | table | Static ARP entries: print lists these rows, and print kernel lists the whole ARP table, learnt entries too. |
| [`/ip/pool`](../../objects/ip/pool/#rest-api) | table | A named set of IPv4 ranges a DHCP server hands out. |
| [`/ip/route`](../../objects/ip/route/#rest-api) | table | Static IPv4 routes: print lists these rows, and print kernel lists the kernel's IPv4 routes of every origin (connected, dynamic, managed and external as well). |
| [`/ip/settings`](../../objects/ip/settings/#rest-api) | one row | Sysctl-backed IPv4 settings for the whole box, and the socket and TCP settings the kernel keeps with IPv4 that apply to IPv6 as well. |
| [`/ip/settings/interface`](../../objects/ip/settings/interface/#rest-api) | table | Per-interface IPv4 settings. |
| [`/ipv6/address`](../../objects/ipv6/address/#rest-api) | table | IPv6 addresses on the interfaces: print lists these rows, and print kernel lists every IPv6 address the kernel has, link-local ones and learnt ones too. |
| [`/ipv6/dhcp-client`](../../objects/ipv6/dhcp-client/#rest-api) | table | A DHCPv6 client on one interface: an address, and a delegated prefix fed to an /ipv6/pool. |
| [`/ipv6/dhcp-client/prefix-history`](../../objects/ipv6/dhcp-client/prefix-history/#rest-api) | view | One row per delegated prefix of every DHCPv6 client, kept across restarts and reboots. |
| [`/ipv6/dhcp-relay`](../../objects/ipv6/dhcp-relay/#rest-api) | table | Relays DHCPv6 between clients on one interface and servers elsewhere, with RFC 8415 Relay-Forward and Relay-Reply messages, in the core. |
| [`/ipv6/dhcp-server`](../../objects/ipv6/dhcp-server/#rest-api) | table | Stateful DHCPv6 on one interface, served by kea-dhcp6: addresses from the interface's own /64s, prefixes delegated to routers behind it, and options for hosts on SLAAC. |
| [`/ipv6/dhcp-server/active`](../../objects/ipv6/dhcp-server/active/#rest-api) | view | Every lease kea-dhcp6 holds now: addresses and delegated prefixes, static and dynamic, and addresses hosts registered. |
| [`/ipv6/dhcp-server/class`](../../objects/ipv6/dhcp-server/class/#rest-api) | table | A set of DHCPv6 clients, by what they send or where they are, with their own options, lifetimes and limits. |
| [`/ipv6/dhcp-server/lease`](../../objects/ipv6/dhcp-server/lease/#rest-api) | table | A static DHCPv6 lease, by DUID or MAC: the host part of an address in each of the server's /64s, and the subnet-id of a delegated prefix, so both follow a prefix change. |
| [`/ipv6/dhcp-server/lease-history`](../../objects/ipv6/dhcp-server/lease-history/#rest-api) | view | One row per binding of an address or prefix: who had it, from when to when. |
| [`/ipv6/dhcp-server/option`](../../objects/ipv6/dhcp-server/option/#rest-api) | table | One DHCPv6 option with its value, sent wherever a server, static lease or class names it. |
| [`/ipv6/dhcp-server/settings`](../../objects/ipv6/dhcp-server/settings/#rest-api) | one row | What every DHCPv6 server shares: kea-dhcp6's lease handling, its DUID, threads, logging and the forensic log. |
| [`/ipv6/nd`](../../objects/ipv6/nd/#rest-api) | table | Router advertisements on one interface, from radvd: the prefixes on it, DNS, routes and timers. |
| [`/ipv6/nd/prefix`](../../objects/ipv6/nd/prefix/#rest-api) | table | A prefix advertised on an interface, literal or from a pool. |
| [`/ipv6/neighbor`](../../objects/ipv6/neighbor/#rest-api) | table | Static neighbour discovery entries: print lists these rows, and print kernel lists the whole neighbour table, learnt entries too. |
| [`/ipv6/pool`](../../objects/ipv6/pool/#rest-api) | table | A named IPv6 prefix: static, or fed by a DHCPv6 client's delegation. |
| [`/ipv6/route`](../../objects/ipv6/route/#rest-api) | table | Static IPv6 routes: print lists these rows, and print kernel lists the kernel's IPv6 routes of every origin (connected, dynamic, managed and external as well). |
| [`/ipv6/settings`](../../objects/ipv6/settings/#rest-api) | one row | Sysctl-backed IPv6 settings for the whole box. |
| [`/ipv6/settings/interface`](../../objects/ipv6/settings/interface/#rest-api) | table | Per-interface IPv6 settings. |
| [`/log`](../../objects/log/#rest-api) | view | What happened, and when: every memory and disk action's lines, newest last, searchable by time, topic, severity, object, event and text. |
| [`/queue/htb`](../../objects/queue/htb/#rest-api) | table | A hierarchy of rate-limited classes, for guarantees CAKE doesn't give. |
| [`/queue/interface`](../../objects/queue/interface/#rest-api) | table | The qdisc on an interface no /queue/shaper egress row shapes: its type, one per hardware queue or one for the device, and the driver's byte queue limits. |
| [`/queue/settings`](../../objects/queue/settings/#rest-api) | one row | The qdisc an interface with no /queue row gets. |
| [`/queue/shaper`](../../objects/queue/shaper/#rest-api) | table | CAKE per interface and direction. |
| [`/routing/as-path-list`](../../objects/routing/as-path-list/#rest-api) | table | A named list of AS path patterns, which match when any one does. |
| [`/routing/bfd`](../../objects/routing/bfd/#rest-api) | table | BFD session parameters for interfaces, for multihop sessions, or for a session to a neighbour with no client protocol. |
| [`/routing/bfd/session`](../../objects/routing/bfd/session/#rest-api) | view | Each live BFD session, read from the routing daemon. |
| [`/routing/bgp/ao-key`](../../objects/routing/bgp/ao-key/#rest-api) | table | TCP-AO keys for a peer with authentication=ao. |
| [`/routing/bgp/instance`](../../objects/routing/bgp/instance/#rest-api) | table | A BGP identity: the AS, router id, table and best path options its peers share. |
| [`/routing/bgp/peer`](../../objects/routing/bgp/peer/#rest-api) | table | One BGP neighbour: its session, policy and limits. |
| [`/routing/bgp/session`](../../objects/routing/bgp/session/#rest-api) | view | Each peer's live state, read from the routing daemon's control socket and the kernel's socket counters. |
| [`/routing/bgp/session/history`](../../objects/routing/bgp/session/history/#rest-api) | view | One row per period in which a session was established, kept on the state dataset so it survives a reboot. |
| [`/routing/bgp/template`](../../objects/routing/bgp/template/#rest-api) | table | Peer settings shared by the peers that name it. |
| [`/routing/bird`](../../objects/routing/bird/#rest-api) | one row | Settings of the BIRD routing daemon, shared by every BGP, OSPF, BFD and RPKI protocol. |
| [`/routing/check`](../../objects/routing/check/#rest-api) | table | Health probes. |
| [`/routing/community-list`](../../objects/routing/community-list/#rest-api) | table | A named set of standard, large and extended communities, used by match-community-list and remove-community-list. |
| [`/routing/filter`](../../objects/routing/filter/#rest-api) | ordered table | Route policy chains: ordered rows, each with matches, settings and an action, compiled to a BIRD function per chain and family. |
| [`/routing/nexthop`](../../objects/routing/nexthop/#rest-api) | table | The kernel's nexthop objects: one gateway, interface or blackhole, or a group of them with weights, that routes point at by name. |
| [`/routing/ospf/area`](../../objects/routing/ospf/area/#rest-api) | table | An OSPF area within one instance. |
| [`/routing/ospf/auth-key`](../../objects/routing/ospf/auth-key/#rest-api) | table | Extra OSPF keys beyond an interface's own auth-key, each with its own times, so keys can be changed without dropping adjacencies. |
| [`/routing/ospf/instance`](../../objects/routing/ospf/instance/#rest-api) | table | One OSPF process: version 2 for IPv4, or version 3 for IPv6 or IPv4. |
| [`/routing/ospf/interface`](../../objects/routing/ospf/interface/#rest-api) | table | Which interfaces run OSPF in an area, and how. |
| [`/routing/ospf/neighbor`](../../objects/routing/ospf/neighbor/#rest-api) | view | OSPF neighbours, read from the routing daemon. |
| [`/routing/prefix-list`](../../objects/routing/prefix-list/#rest-api) | table | A named set of prefixes, each with optional lengths, for filter rows to match with match-prefix-list. |
| [`/routing/rpki`](../../objects/routing/rpki/#rest-api) | table | An RTR cache that supplies validated route origins. |
| [`/routing/rpki/roa`](../../objects/routing/rpki/roa/#rest-api) | table | A local exception to what the caches say: this prefix, up to this length, may be originated by this AS. |
| [`/routing/rule`](../../objects/routing/rule/#rest-api) | ordered table | Ordered policy rules, first match first. |
| [`/routing/table`](../../objects/routing/table/#rest-api) | table | Named routing tables, each a kernel table number that never changes. |
| [`/system/addon`](../../objects/system/addon/#rest-api) | table | Addons: separate programs, each sandboxed under its own user, that manage parts of the box through the API within what the operator approved. |
| [`/system/addon/settings`](../../objects/system/addon/settings/#rest-api) | one row | Which keys may sign addons, and whether unsigned ones may be installed. |
| [`/system/addresses/stale-literals`](../../objects/system/addresses/stale-literals/#rest-api) | view | Literal addresses and prefixes in the running configuration that are inside a prefix delegated now, or equal an address a DHCP or PPP client holds now: each changes when the delegation or the lease does, and the setting would then point at an address the box no longer has. |
| [`/system/allocation`](../../objects/system/allocation/#rest-api) | view | Every number given out from a pool (marks, routing tables, zones and the rest) and whether its owner is still in the config. |
| [`/system/backup`](../../objects/system/backup/#rest-api) | one row | Backups of the configuration, sealed under a passphrase, kept on the box and pushed off it to the targets. |
| [`/system/backup/target`](../../objects/system/backup/target/#rest-api) | table | A place backups are pushed to after each run: an SFTP server or S3-compatible storage. |
| [`/system/certificate`](../../objects/system/certificate/#rest-api) | table | X.509 certificates and keys: issued by the box's own CA, self-signed, from an ACME CA, imported, or signed elsewhere from a request made here. |
| [`/system/certificate/acme-account`](../../objects/system/certificate/acme-account/#rest-api) | table | An account at an ACME CA, registered when a certificate first needs it. |
| [`/system/certificate/authority`](../../objects/system/certificate/authority/#rest-api) | one row | The box's own CA, made on first start. |
| [`/system/certificate/challenge`](../../objects/system/certificate/challenge/#rest-api) | view | Challenges open now. |
| [`/system/certificate/dns-update`](../../objects/system/certificate/dns-update/#rest-api) | table | An authoritative DNS server that takes dynamic updates (RFC 2136) signed with TSIG, for ACME's dns-01. |
| [`/system/certificate/management`](../../objects/system/certificate/management/#rest-api) | one row | The certificate management services use unless told otherwise, issued by the box CA for the box's name and the addresses of zones with management. |
| [`/system/clock`](../../objects/system/clock/#rest-api) | one row | The time zone, the clock as the kernel and the hardware clock see it, and setting the time by hand. |
| [`/system/console`](../../objects/system/console/#rest-api) | one row | The local consoles, serial and display, both at once: a login and kernel messages when the network is gone. |
| [`/system/cpu`](../../objects/system/cpu/#rest-api) | one row | The processor's speed policy on real hardware: the governor, how low and how high the clock may go, and the energy preference. |
| [`/system/disk`](../../objects/system/disk/#rest-api) | one row | The ZFS pool the box runs from: its settings, how it and its disks are doing, and the actions that change its disks. |
| [`/system/disk/device`](../../objects/system/disk/device/#rest-api) | view | Each disk as smartctl last read it. |
| [`/system/disk/health`](../../objects/system/disk/health/#rest-api) | one row | SMART readings and self-tests of every disk, and the pools' health from zpool, with an alarm for each sign of trouble. |
| [`/system/disk/smart`](../../objects/system/disk/smart/#rest-api) | table | One disk's settings where it differs from /system/disk/health, by its serial. |
| [`/system/drift`](../../objects/system/drift/#rest-api) | view | Differences between the kernel and the config. |
| [`/system/ha`](../../objects/system/ha/#rest-api) | one row | A two-box active/passive pair: VRRP moves the virtual addresses, conntrackd the firewall's state, and the replicator the shared config. |
| [`/system/ha/status`](../../objects/system/ha/status/#rest-api) | one row | The pair as this box sees it. |
| [`/system/ha/sync`](../../objects/system/ha/sync/#rest-api) | one row | The dedicated sync link: conntrackd's connection state sync, and the replicator's config and runtime streams. |
| [`/system/ha/vrrp`](../../objects/system/ha/vrrp/#rest-api) | table | One VRRPv3 virtual router per interface and family. |
| [`/system/health`](../../objects/system/health/#rest-api) | view | The alarms the box has now, worst first. |
| [`/system/health/history`](../../objects/system/health/history/#rest-api) | view | Alarms raised, cleared, changed in severity and acknowledged, newest first. |
| [`/system/health/sensor`](../../objects/system/health/sensor/#rest-api) | table | A sensor's own limits. |
| [`/system/health/sensor-reading`](../../objects/system/health/sensor-reading/#rest-api) | view | Every temperature, fan, voltage and thermal zone the box can read, with the limits it is judged against. |
| [`/system/health/settings`](../../objects/system/health/settings/#rest-api) | one row | How the box watches its own hardware and memory, and the count of alarms by severity. |
| [`/system/identity`](../../objects/system/identity/#rest-api) | one row | The router's name, which appears in the CLI prompt, syslog, SNMP, DHCP client hostname and LLDP. |
| [`/system/lldp`](../../objects/system/lldp/#rest-api) | table | LLDP on an Ethernet port or a bond, to override the default. |
| [`/system/lldp/neighbor`](../../objects/system/lldp/neighbor/#rest-api) | view | Every neighbour heard now, one row each, with the fields of its last frame. |
| [`/system/lldp/port`](../../objects/system/lldp/port/#rest-api) | view | Each port LLDP covers: the mode in force and why, what is being sent, and 802.1AB's counters. |
| [`/system/lldp/settings`](../../objects/system/lldp/settings/#rest-api) | one row | The defaults for ports with no row. |
| [`/system/logging/action`](../../objects/system/logging/action/#rest-api) | table | Where log messages go: a ring in memory, files on the log dataset, or a remote collector by syslog, CEF or GELF over UDP, TCP or TLS. |
| [`/system/logging/audit`](../../objects/system/logging/audit/#rest-api) | one row | Who changed what. |
| [`/system/logging/rule`](../../objects/system/logging/rule/#rest-api) | table | Sends messages, by topic and severity, to an action. |
| [`/system/logging/settings`](../../objects/system/logging/settings/#rest-api) | one row | Box-wide logging: what the built-in rules do, how long logs are kept, and what goes in each remote message. |
| [`/system/master-key`](../../objects/system/master-key/#rest-api) | one row | The secret store's master key: sealed to the TPM if the box has one, otherwise a root-only key file. |
| [`/system/note`](../../objects/system/note/#rest-api) | one row | Text shown around login: a banner before it, on SSH and the console, and a note after it, in the CLI's login summary. |
| [`/system/notification`](../../objects/system/notification/#rest-api) | table | Alarms by mail. |
| [`/system/ntp/client`](../../objects/system/ntp/client/#rest-api) | one row | Time synchronisation by chronyd. |
| [`/system/ntp/client/server`](../../objects/system/ntp/client/server/#rest-api) | table | One server or pool. |
| [`/system/ntp/server`](../../objects/system/ntp/server/#rest-api) | one row | Serving time to named zones and prefixes. |
| [`/system/reboot`](../../objects/system/reboot/#rest-api) | one row | Reboots or shuts the box down. |
| [`/system/resource`](../../objects/system/resource/#rest-api) | one row | What the box is and how it's doing, in one place. |
| [`/system/secret`](../../objects/system/secret/#rest-api) | table | Named secrets that settings refer to, such as a container's environment value or a registry password. |
| [`/system/service/api`](../../objects/system/service/api/#rest-api) | one row | The REST API over HTTPS, for bearer tokens. |
| [`/system/service/ssh`](../../objects/system/service/ssh/#rest-api) | one row | The SSH service: sshd, configured by the core. |
| [`/system/service/web`](../../objects/system/service/web/#rest-api) | one row | The HTTPS web UI, served by its own process. |
| [`/system/settings`](../../objects/system/settings/#rest-api) | one row | Box-wide settings that have no better home. |
| [`/system/shell`](../../objects/system/shell/#rest-api) | one row | A root bash on the box, for debugging. |
| [`/system/snapshot`](../../objects/system/snapshot/#rest-api) | view | ZFS snapshots of the config and data datasets. |
| [`/system/snapshot/settings`](../../objects/system/snapshot/settings/#rest-api) | one row | Hourly snapshots are at the top of the hour in UTC; daily, weekly (Sunday) and monthly (the 1st) at midnight in the box's zone. |
| [`/system/snmp`](../../objects/system/snmp/#rest-api) | one row | The SNMP agent, snmpd, off by default. |
| [`/system/snmp/trap-target`](../../objects/system/snmp/trap-target/#rest-api) | table | Where notifications go. |
| [`/system/snmp/user`](../../objects/system/snmp/user/#rest-api) | table | SNMPv3 users and v2c communities, all read-only. |
| [`/system/trigger`](../../objects/system/trigger/#rest-api) | table | Watches status values and acts when they change: holds objects enabled or disabled while active, and sends a webhook, a log line, an alarm, an addon event or a connection kill on each change. |
| [`/system/trigger/action`](../../objects/system/trigger/action/#rest-api) | table | What a trigger does. |
| [`/system/trigger/condition`](../../objects/system/trigger/condition/#rest-api) | table | One status value of one object. |
| [`/system/update`](../../objects/system/update/#rest-api) | one row | Updates notify only: nothing installs without an operator. |
| [`/system/update/boot-environment`](../../objects/system/update/boot-environment/#rest-api) | view | Each version of Flintwall installed on the box, read from ZFS properties alone. |
| [`/system/update/history`](../../objects/system/update/history/#rest-api) | view | Every update attempt, the last 50, from the trial records kept on the state dataset. |
| [`/system/user`](../../objects/system/user/#rest-api) | table | Local accounts. |
| [`/system/user/api-token`](../../objects/system/user/api-token/#rest-api) | table | Tokens for REST API access, scoped by path, with an expiry and the addresses they may be used from. |
| [`/system/user/group`](../../objects/system/user/group/#rest-api) | table | Groups of your own: path rules, permissions and the channels a member may log in on. |
| [`/system/user/preferences`](../../objects/system/user/preferences/#rest-api) | personal | Your own settings, for the CLI and the web UI. |
| [`/system/user/root-key`](../../objects/system/user/root-key/#rest-api) | table | Public keys root logs in over SSH with, only while /system/service/ssh root-login=key, and never by password. |
| [`/system/user/session`](../../objects/system/user/session/#rest-api) | view | Who's logged in, on every channel. |
| [`/system/user/settings`](../../objects/system/user/settings/#rest-api) | one row | Password policy and failed-login lockout, for every channel but the console. |
| [`/system/user/ssh-key`](../../objects/system/user/ssh-key/#rest-api) | table | Public keys for SSH login. |
| [`/system/user/ui-state`](../../objects/system/user/ui-state/#rest-api) | personal | What the web UI remembers for you: the layout you left open, expanded menus, pinned and recent windows, chosen columns, window sizes, choices such as showing implicit rows, and the dashboard. |
| [`/tool/bandwidth-server`](../../objects/tool/bandwidth-server/#rest-api) | one row | One iperf3 server, in the foreground of whoever runs it: its output shows as it comes, until Ctrl-C or the session ending stops it. |
| [`/tool/bandwidth-test`](../../objects/tool/bandwidth-test/#rest-api) | one row | Throughput to an iperf3 server, as iperf3's client, from Alpine main. |
| [`/tool/capture`](../../objects/tool/capture/#rest-api) | one row | Captures packets with tcpdump, run as an unprivileged account that holds only the right to read packets. |
| [`/tool/dns-lookup`](../../objects/tool/dns-lookup/#rest-api) | one row | Asks a DNS server one question and prints the answer as zone-file lines, with the flags, the response code and the time. |
| [`/tool/firewall-trace`](../../objects/tool/firewall-trace/#rest-api) | one row | Shows what the firewall does with real packets as they pass through it. |
| [`/tool/ping`](../../objects/tool/ping/#rest-api) | one row | Sends ICMP or ICMPv6 echo with ping from iputils, or ARP and neighbour solicitation requests with arping and ndisc6. |
| [`/tool/traceroute`](../../objects/tool/traceroute/#rest-api) | one row | Path discovery by ICMP, UDP or TCP probes with rising TTLs, written in Go. |
| [`/tool/traffic`](../../objects/tool/traffic/#rest-api) | one row | Live traffic on an interface, by flow: who talks to whom, on which port, how fast, in each direction. |
| [`/tool/wol`](../../objects/tool/wol/#rest-api) | one row | Sends a magic packet to wake a host: 6 bytes of ff, the MAC 16 times, and the password if one is set. |


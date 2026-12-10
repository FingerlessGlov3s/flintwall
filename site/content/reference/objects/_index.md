---
title: "Settings reference"
description: "Every object Flintwall can configure, with its fields, types, defaults and codes."
generated: true
hidechildren: true
---

This reference is generated from the schema the product itself runs on, so it always matches the version it was built for. Each page is one object, named by its path in the CLI and the REST API.

| Path | What it is |
|---|---|
| [`/container`](./container/) | A container: an OCI image run by crun in its own namespaces and cgroup, attached to a firewall zone through a /container/network. |
| [`/container/env`](./container/env/) | Environment variables for one container. |
| [`/container/image`](./container/image/) | Images by digest. |
| [`/container/mount`](./container/mount/) | Writable or persistent storage for one container: a ZFS dataset of its own, or a tmpfs. |
| [`/container/network`](./container/network/) | Where containers attach: an existing /interface/bridge in a firewall zone. |
| [`/container/registry`](./container/registry/) | Where images may come from, and the keys their signatures must be by. |
| [`/container/settings`](./container/settings/) | The optional containers component: off by default, and with no process, socket or firewall row while no container is enabled. |
| [`/firewall/alias-list`](./firewall/alias-list/) | A named set of addresses of both families, with a type saying where they come from. |
| [`/firewall/alias-list/entry`](./firewall/alias-list/entry/) | Rows of host, network and dynamic-ipv6-host aliases. |
| [`/firewall/connection`](./firewall/connection/) | The live conntrack table. |
| [`/firewall/connection-log`](./firewall/connection-log/) | One record per connection, written when it starts: what allowed it, what NAT did to it, and what mangle did. |
| [`/firewall/conntrack`](./firewall/conntrack/) | Connection tracking settings, each one sysctl or, under Helpers, one parameter of a helper's module. |
| [`/firewall/ct-timeout-policy`](./firewall/ct-timeout-policy/) | Named timeouts for one protocol's states, set on the connections a rule or a pair accepts, in place of /firewall/conntrack's. |
| [`/firewall/helper`](./firewall/helper/) | Helpers for protocols that carry addresses or ports in their traffic, such as FTP's data connection, so they work through NAT and a stateful pair. |
| [`/firewall/history`](./firewall/history/) | What the firewall allowed and denied, newest first: each new connection, from its connection log record, and each denied attempt and each packet with no connection, from the connection log and the packet log. |
| [`/firewall/ip-database`](./firewall/ip-database/) | The country and AS number databases. |
| [`/firewall/listener`](./firewall/listener/) | Every TCP socket listening and every UDP socket bound, read from the kernel, with the zones whose input policy lets traffic reach it. |
| [`/firewall/mangle`](./firewall/mangle/) | Marks, DSCP, TTL and MSS. |
| [`/firewall/nat`](./firewall/nat/) | Ordered, first match terminates. |
| [`/firewall/policy`](./firewall/policy/) | One row per ordered pair of zones: default action, tracking, logging and offload. |
| [`/firewall/port-map`](./firewall/port-map/) | A named map of protocol and external port to an internal address and port, filled by its entries, such as an addon's mappings. |
| [`/firewall/port-map/entry`](./firewall/port-map/entry/) | One mapping: an IPv4 inside address is translated to from external-port, and an IPv6 one is a pinhole on its own port. |
| [`/firewall/rule`](./firewall/rule/) | One globally ordered list, evaluated first match terminates. |
| [`/firewall/service-list`](./firewall/service-list/) | Named protocols and ports, for rules and NAT. |
| [`/firewall/settings`](./firewall/settings/) | Global firewall settings: flow offload, logging and the connection log. |
| [`/firewall/simulate`](./firewall/simulate/) | Says which route, zones, zone pair, rule and NAT a packet you describe would meet, without sending anything. |
| [`/firewall/zone`](./firewall/zone/) | A named set of interfaces. |
| [`/interface`](./interface/) | Every interface the kernel has, whatever its type. |
| [`/interface/bond`](./interface/bond/) | A bond of Ethernet-type ports, in any of the kernel's modes. |
| [`/interface/bridge`](./interface/bridge/) | A software bridge: layer 2 forwarding, with VLAN filtering available. |
| [`/interface/bridge/port`](./interface/bridge/port/) | Membership of one interface in a bridge. |
| [`/interface/bridge/vlan`](./interface/bridge/vlan/) | Which ports of a VLAN-filtering bridge carry which VLANs, tagged or untagged. |
| [`/interface/ethernet`](./interface/ethernet/) | A physical port. |
| [`/interface/gre`](./interface/gre/) | A point-to-point GRE tunnel carrying IP, on IPv4 or IPv6. |
| [`/interface/ipip`](./interface/ipip/) | A point-to-point IPv4-in-IPv4 tunnel. |
| [`/interface/l2tp-client`](./interface/l2tp-client/) | An L2TPv2 client over UDP, with the kernel carrying the data and pppd the PPP session inside. |
| [`/interface/l2tp-client/session`](./interface/l2tp-client/session/) | One row per session of each L2TP client, kept across reboots. |
| [`/interface/loopback`](./interface/loopback/) | A dummy interface for addresses that must stay up whatever the physical links do. |
| [`/interface/pppoe-client`](./interface/pppoe-client/) | A PPPoE client on one Ethernet-like interface, run by pppd with the kernel carrying the session. |
| [`/interface/pppoe-client/session`](./interface/pppoe-client/session/) | One row per session of each PPPoE client, kept across reboots. |
| [`/interface/sit`](./interface/sit/) | An IPv6-in-IPv4 tunnel, for 6in4 and 6to4. |
| [`/interface/usb-tether`](./interface/usb-tether/) | A phone's USB tethering, as a WAN or any other interface. |
| [`/interface/veth`](./interface/veth/) | A virtual Ethernet pair: whatever enters one end leaves the other. |
| [`/interface/vlan`](./interface/vlan/) | An 802.1Q or 802.1ad sub-interface on an Ethernet, bond or bridge parent. |
| [`/interface/vxlan`](./interface/vxlan/) | A VXLAN segment: a layer 2 interface over UDP. |
| [`/interface/wireguard`](./interface/wireguard/) | A WireGuard tunnel: one kernel interface with a key, a listen port and any number of peers, including none. |
| [`/interface/wireguard/peer`](./interface/wireguard/peer/) | One remote peer on a tunnel. |
| [`/ip/address`](./ip/address/) | IPv4 addresses on the interfaces: print lists these rows, and print kernel lists every IPv4 address the kernel has, whoever made it. |
| [`/ip/dhcp-client`](./ip/dhcp-client/) | A DHCPv4 client on one interface: a WAN's address, routes and servers from a lease. |
| [`/ip/dhcp-client/lease-history`](./ip/dhcp-client/lease-history/) | One row per lease of every DHCPv4 client, kept across restarts and reboots. |
| [`/ip/dhcp-relay`](./ip/dhcp-relay/) | Relays DHCPv4 between clients on one interface and servers elsewhere (RFC 1542, RFC 3046), in the core. |
| [`/ip/dhcp-server`](./ip/dhcp-server/) | A DHCPv4 service on one interface, served by kea-dhcp4. |
| [`/ip/dhcp-server/active`](./ip/dhcp-server/active/) | Every lease kea-dhcp4 holds now, static and dynamic, read from its control socket. |
| [`/ip/dhcp-server/class`](./ip/dhcp-server/class/) | A set of clients, by what they send or where they are, which can get their own options, boot settings, lease times and limits, or be the only ones a server or pool serves. |
| [`/ip/dhcp-server/lease`](./ip/dhcp-server/lease/) | A static lease: a reservation by MAC, client id or relay circuit id, with an address, a host name, options and classes. |
| [`/ip/dhcp-server/lease-history`](./ip/dhcp-server/lease-history/) | One row per binding: who had which address, from when to when. |
| [`/ip/dhcp-server/network`](./ip/dhcp-server/network/) | Options handed out for one IPv4 prefix: a Kea subnet, with a permanent subnet id. |
| [`/ip/dhcp-server/option`](./ip/dhcp-server/option/) | One DHCPv4 option with its value, sent wherever a network, static lease or class names it. |
| [`/ip/dhcp-server/settings`](./ip/dhcp-server/settings/) | What every DHCPv4 server shares: kea-dhcp4's lease handling, threads, sockets, logging and the forensic log. |
| [`/ip/dns`](./ip/dns/) | The resolver: unbound, forwarding or recursing, with DNSSEC, a cache, and the answers in /ip/dns/static. |
| [`/ip/dns/access`](./ip/dns/access/) | Who may query the resolver. |
| [`/ip/dns/blocklist`](./ip/dns/blocklist/) | Feeds of names to block, in hosts, domain-list or RPZ format, fetched like alias feeds: the last good list is kept, a failure raises an alarm, and a list that shrinks too far is refused. |
| [`/ip/dns/dynamic-server`](./ip/dns/dynamic-server/) | DNS servers a WAN's DHCP lease or PPP session offered, used as forwarders after /ip/dns servers while /ip/dns has use-dynamic-servers=yes. |
| [`/ip/dns/forward`](./ip/dns/forward/) | Conditional forwarding: a zone's queries go to its own servers, such as an internal domain or a reverse zone. |
| [`/ip/dns/static`](./ip/dns/static/) | Local records unbound answers itself, and names it answers for with NXDOMAIN, no data, a null address or REFUSED. |
| [`/ip/dns/view`](./ip/dns/view/) | A resolver of its own for one firewall zone's clients: it answers on the zone's interfaces in place of the main resolver, forwards only to its own servers and those published into it, such as a VPN provider's in-tunnel resolvers, and sends only from outgoing-interface's addresses. |
| [`/ip/dns/view-server`](./ip/dns/view-server/) | Upstreams for a resolver view, after its own servers, while its use-published is on. |
| [`/ip/mdns-relay`](./ip/mdns-relay/) | Relays mDNS discovery one way, by service type, from where devices are to where clients are. |
| [`/ip/neighbor`](./ip/neighbor/) | Static ARP entries: print lists these rows, and print kernel lists the whole ARP table, learnt entries too. |
| [`/ip/pool`](./ip/pool/) | A named set of IPv4 ranges a DHCP server hands out. |
| [`/ip/route`](./ip/route/) | Static IPv4 routes: print lists these rows, and print kernel lists the kernel's IPv4 routes of every origin (connected, dynamic, managed and external as well). |
| [`/ip/settings`](./ip/settings/) | Sysctl-backed IPv4 settings for the whole box, and the socket and TCP settings the kernel keeps with IPv4 that apply to IPv6 as well. |
| [`/ip/settings/interface`](./ip/settings/interface/) | Per-interface IPv4 settings. |
| [`/ipv6/address`](./ipv6/address/) | IPv6 addresses on the interfaces: print lists these rows, and print kernel lists every IPv6 address the kernel has, link-local ones and learnt ones too. |
| [`/ipv6/dhcp-client`](./ipv6/dhcp-client/) | A DHCPv6 client on one interface: an address, and a delegated prefix fed to an /ipv6/pool. |
| [`/ipv6/dhcp-client/prefix-history`](./ipv6/dhcp-client/prefix-history/) | One row per delegated prefix of every DHCPv6 client, kept across restarts and reboots. |
| [`/ipv6/dhcp-relay`](./ipv6/dhcp-relay/) | Relays DHCPv6 between clients on one interface and servers elsewhere, with RFC 8415 Relay-Forward and Relay-Reply messages, in the core. |
| [`/ipv6/dhcp-server`](./ipv6/dhcp-server/) | Stateful DHCPv6 on one interface, served by kea-dhcp6: addresses from the interface's own /64s, prefixes delegated to routers behind it, and options for hosts on SLAAC. |
| [`/ipv6/dhcp-server/active`](./ipv6/dhcp-server/active/) | Every lease kea-dhcp6 holds now: addresses and delegated prefixes, static and dynamic, and addresses hosts registered. |
| [`/ipv6/dhcp-server/class`](./ipv6/dhcp-server/class/) | A set of DHCPv6 clients, by what they send or where they are, with their own options, lifetimes and limits. |
| [`/ipv6/dhcp-server/lease`](./ipv6/dhcp-server/lease/) | A static DHCPv6 lease, by DUID or MAC: the host part of an address in each of the server's /64s, and the subnet-id of a delegated prefix, so both follow a prefix change. |
| [`/ipv6/dhcp-server/lease-history`](./ipv6/dhcp-server/lease-history/) | One row per binding of an address or prefix: who had it, from when to when. |
| [`/ipv6/dhcp-server/option`](./ipv6/dhcp-server/option/) | One DHCPv6 option with its value, sent wherever a server, static lease or class names it. |
| [`/ipv6/dhcp-server/settings`](./ipv6/dhcp-server/settings/) | What every DHCPv6 server shares: kea-dhcp6's lease handling, its DUID, threads, logging and the forensic log. |
| [`/ipv6/nd`](./ipv6/nd/) | Router advertisements on one interface, from radvd: the prefixes on it, DNS, routes and timers. |
| [`/ipv6/nd/prefix`](./ipv6/nd/prefix/) | A prefix advertised on an interface, literal or from a pool. |
| [`/ipv6/neighbor`](./ipv6/neighbor/) | Static neighbour discovery entries: print lists these rows, and print kernel lists the whole neighbour table, learnt entries too. |
| [`/ipv6/pool`](./ipv6/pool/) | A named IPv6 prefix: static, or fed by a DHCPv6 client's delegation. |
| [`/ipv6/route`](./ipv6/route/) | Static IPv6 routes: print lists these rows, and print kernel lists the kernel's IPv6 routes of every origin (connected, dynamic, managed and external as well). |
| [`/ipv6/settings`](./ipv6/settings/) | Sysctl-backed IPv6 settings for the whole box. |
| [`/ipv6/settings/interface`](./ipv6/settings/interface/) | Per-interface IPv6 settings. |
| [`/log`](./log/) | What happened, and when: every memory and disk action's lines, newest last, searchable by time, topic, severity, object, event and text. |
| [`/queue/htb`](./queue/htb/) | A hierarchy of rate-limited classes, for guarantees CAKE doesn't give. |
| [`/queue/interface`](./queue/interface/) | The qdisc on an interface no /queue/shaper egress row shapes: its type, one per hardware queue or one for the device, and the driver's byte queue limits. |
| [`/queue/settings`](./queue/settings/) | The qdisc an interface with no /queue row gets. |
| [`/queue/shaper`](./queue/shaper/) | CAKE per interface and direction. |
| [`/routing/as-path-list`](./routing/as-path-list/) | A named list of AS path patterns, which match when any one does. |
| [`/routing/bfd`](./routing/bfd/) | BFD session parameters for interfaces, for multihop sessions, or for a session to a neighbour with no client protocol. |
| [`/routing/bfd/session`](./routing/bfd/session/) | Each live BFD session, read from the routing daemon. |
| [`/routing/bgp/ao-key`](./routing/bgp/ao-key/) | TCP-AO keys for a peer with authentication=ao. |
| [`/routing/bgp/instance`](./routing/bgp/instance/) | A BGP identity: the AS, router id, table and best path options its peers share. |
| [`/routing/bgp/peer`](./routing/bgp/peer/) | One BGP neighbour: its session, policy and limits. |
| [`/routing/bgp/session`](./routing/bgp/session/) | Each peer's live state, read from the routing daemon's control socket and the kernel's socket counters. |
| [`/routing/bgp/session/history`](./routing/bgp/session/history/) | One row per period in which a session was established, kept on the state dataset so it survives a reboot. |
| [`/routing/bgp/template`](./routing/bgp/template/) | Peer settings shared by the peers that name it. |
| [`/routing/bird`](./routing/bird/) | Settings of the BIRD routing daemon, shared by every BGP, OSPF, BFD and RPKI protocol. |
| [`/routing/check`](./routing/check/) | Health probes. |
| [`/routing/community-list`](./routing/community-list/) | A named set of standard, large and extended communities, used by match-community-list and remove-community-list. |
| [`/routing/filter`](./routing/filter/) | Route policy chains: ordered rows, each with matches, settings and an action, compiled to a BIRD function per chain and family. |
| [`/routing/nexthop`](./routing/nexthop/) | The kernel's nexthop objects: one gateway, interface or blackhole, or a group of them with weights, that routes point at by name. |
| [`/routing/ospf/area`](./routing/ospf/area/) | An OSPF area within one instance. |
| [`/routing/ospf/auth-key`](./routing/ospf/auth-key/) | Extra OSPF keys beyond an interface's own auth-key, each with its own times, so keys can be changed without dropping adjacencies. |
| [`/routing/ospf/instance`](./routing/ospf/instance/) | One OSPF process: version 2 for IPv4, or version 3 for IPv6 or IPv4. |
| [`/routing/ospf/interface`](./routing/ospf/interface/) | Which interfaces run OSPF in an area, and how. |
| [`/routing/ospf/neighbor`](./routing/ospf/neighbor/) | OSPF neighbours, read from the routing daemon. |
| [`/routing/prefix-list`](./routing/prefix-list/) | A named set of prefixes, each with optional lengths, for filter rows to match with match-prefix-list. |
| [`/routing/rpki`](./routing/rpki/) | An RTR cache that supplies validated route origins. |
| [`/routing/rpki/roa`](./routing/rpki/roa/) | A local exception to what the caches say: this prefix, up to this length, may be originated by this AS. |
| [`/routing/rule`](./routing/rule/) | Ordered policy rules, first match first. |
| [`/routing/table`](./routing/table/) | Named routing tables, each a kernel table number that never changes. |
| [`/system/addon`](./system/addon/) | Addons: separate programs, each sandboxed under its own user, that manage parts of the box through the API within what the operator approved. |
| [`/system/addon/settings`](./system/addon/settings/) | Which keys may sign addons, and whether unsigned ones may be installed. |
| [`/system/addresses/stale-literals`](./system/addresses/stale-literals/) | Literal addresses and prefixes in the running configuration that are inside a prefix delegated now, or equal an address a DHCP or PPP client holds now: each changes when the delegation or the lease does, and the setting would then point at an address the box no longer has. |
| [`/system/allocation`](./system/allocation/) | Every number given out from a pool (marks, routing tables, zones and the rest) and whether its owner is still in the config. |
| [`/system/backup`](./system/backup/) | Backups of the configuration, sealed under a passphrase, kept on the box and pushed off it to the targets. |
| [`/system/backup/target`](./system/backup/target/) | A place backups are pushed to after each run: an SFTP server or S3-compatible storage. |
| [`/system/certificate`](./system/certificate/) | X.509 certificates and keys: issued by the box's own CA, self-signed, from an ACME CA, imported, or signed elsewhere from a request made here. |
| [`/system/certificate/acme-account`](./system/certificate/acme-account/) | An account at an ACME CA, registered when a certificate first needs it. |
| [`/system/certificate/authority`](./system/certificate/authority/) | The box's own CA, made on first start. |
| [`/system/certificate/challenge`](./system/certificate/challenge/) | Challenges open now. |
| [`/system/certificate/dns-update`](./system/certificate/dns-update/) | An authoritative DNS server that takes dynamic updates (RFC 2136) signed with TSIG, for ACME's dns-01. |
| [`/system/certificate/management`](./system/certificate/management/) | The certificate management services use unless told otherwise, issued by the box CA for the box's name and the addresses of zones with management. |
| [`/system/clock`](./system/clock/) | The time zone, the clock as the kernel and the hardware clock see it, and setting the time by hand. |
| [`/system/console`](./system/console/) | The local consoles, serial and display, both at once: a login and kernel messages when the network is gone. |
| [`/system/cpu`](./system/cpu/) | The processor's speed policy on real hardware: the governor, how low and how high the clock may go, and the energy preference. |
| [`/system/disk`](./system/disk/) | The ZFS pool the box runs from: its settings, how it and its disks are doing, and the actions that change its disks. |
| [`/system/disk/device`](./system/disk/device/) | Each disk as smartctl last read it. |
| [`/system/disk/health`](./system/disk/health/) | SMART readings and self-tests of every disk, and the pools' health from zpool, with an alarm for each sign of trouble. |
| [`/system/disk/smart`](./system/disk/smart/) | One disk's settings where it differs from /system/disk/health, by its serial. |
| [`/system/drift`](./system/drift/) | Differences between the kernel and the config. |
| [`/system/ha`](./system/ha/) | A two-box active/passive pair: VRRP moves the virtual addresses, conntrackd the firewall's state, and the replicator the shared config. |
| [`/system/ha/status`](./system/ha/status/) | The pair as this box sees it. |
| [`/system/ha/sync`](./system/ha/sync/) | The dedicated sync link: conntrackd's connection state sync, and the replicator's config and runtime streams. |
| [`/system/ha/vrrp`](./system/ha/vrrp/) | One VRRPv3 virtual router per interface and family. |
| [`/system/health`](./system/health/) | The alarms the box has now, worst first. |
| [`/system/health/history`](./system/health/history/) | Alarms raised, cleared, changed in severity and acknowledged, newest first. |
| [`/system/health/sensor`](./system/health/sensor/) | A sensor's own limits. |
| [`/system/health/sensor-reading`](./system/health/sensor-reading/) | Every temperature, fan, voltage and thermal zone the box can read, with the limits it is judged against. |
| [`/system/health/settings`](./system/health/settings/) | How the box watches its own hardware and memory, and the count of alarms by severity. |
| [`/system/identity`](./system/identity/) | The router's name, which appears in the CLI prompt, syslog, SNMP, DHCP client hostname and LLDP. |
| [`/system/lldp`](./system/lldp/) | LLDP on an Ethernet port or a bond, to override the default. |
| [`/system/lldp/neighbor`](./system/lldp/neighbor/) | Every neighbour heard now, one row each, with the fields of its last frame. |
| [`/system/lldp/port`](./system/lldp/port/) | Each port LLDP covers: the mode in force and why, what is being sent, and 802.1AB's counters. |
| [`/system/lldp/settings`](./system/lldp/settings/) | The defaults for ports with no row. |
| [`/system/logging/action`](./system/logging/action/) | Where log messages go: a ring in memory, files on the log dataset, or a remote collector by syslog, CEF or GELF over UDP, TCP or TLS. |
| [`/system/logging/audit`](./system/logging/audit/) | Who changed what. |
| [`/system/logging/rule`](./system/logging/rule/) | Sends messages, by topic and severity, to an action. |
| [`/system/logging/settings`](./system/logging/settings/) | Box-wide logging: what the built-in rules do, how long logs are kept, and what goes in each remote message. |
| [`/system/master-key`](./system/master-key/) | The secret store's master key: sealed to the TPM if the box has one, otherwise a root-only key file. |
| [`/system/note`](./system/note/) | Text shown around login: a banner before it, on SSH and the console, and a note after it, in the CLI's login summary. |
| [`/system/notification`](./system/notification/) | Alarms by mail. |
| [`/system/ntp/client`](./system/ntp/client/) | Time synchronisation by chronyd. |
| [`/system/ntp/client/server`](./system/ntp/client/server/) | One server or pool. |
| [`/system/ntp/server`](./system/ntp/server/) | Serving time to named zones and prefixes. |
| [`/system/reboot`](./system/reboot/) | Reboots or shuts the box down. |
| [`/system/resource`](./system/resource/) | What the box is and how it's doing, in one place. |
| [`/system/secret`](./system/secret/) | Named secrets that settings refer to, such as a container's environment value or a registry password. |
| [`/system/service/api`](./system/service/api/) | The REST API over HTTPS, for bearer tokens. |
| [`/system/service/ssh`](./system/service/ssh/) | The SSH service: sshd, configured by the core. |
| [`/system/service/web`](./system/service/web/) | The HTTPS web UI, served by its own process. |
| [`/system/settings`](./system/settings/) | Box-wide settings that have no better home. |
| [`/system/shell`](./system/shell/) | A root bash on the box, for debugging. |
| [`/system/snapshot`](./system/snapshot/) | ZFS snapshots of the config and data datasets. |
| [`/system/snapshot/settings`](./system/snapshot/settings/) | Hourly snapshots are at the top of the hour in UTC; daily, weekly (Sunday) and monthly (the 1st) at midnight in the box's zone. |
| [`/system/snmp`](./system/snmp/) | The SNMP agent, snmpd, off by default. |
| [`/system/snmp/trap-target`](./system/snmp/trap-target/) | Where notifications go. |
| [`/system/snmp/user`](./system/snmp/user/) | SNMPv3 users and v2c communities, all read-only. |
| [`/system/trigger`](./system/trigger/) | Watches status values and acts when they change: holds objects enabled or disabled while active, and sends a webhook, a log line, an alarm, an addon event or a connection kill on each change. |
| [`/system/trigger/action`](./system/trigger/action/) | What a trigger does. |
| [`/system/trigger/condition`](./system/trigger/condition/) | One status value of one object. |
| [`/system/update`](./system/update/) | Updates notify only: nothing installs without an operator. |
| [`/system/update/boot-environment`](./system/update/boot-environment/) | Each version of Flintwall installed on the box, read from ZFS properties alone. |
| [`/system/update/history`](./system/update/history/) | Every update attempt, the last 50, from the trial records kept on the state dataset. |
| [`/system/user`](./system/user/) | Local accounts. |
| [`/system/user/api-token`](./system/user/api-token/) | Tokens for REST API access, scoped by path, with an expiry and the addresses they may be used from. |
| [`/system/user/group`](./system/user/group/) | Groups of your own: path rules, permissions and the channels a member may log in on. |
| [`/system/user/preferences`](./system/user/preferences/) | Your own settings, for the CLI and the web UI. |
| [`/system/user/root-key`](./system/user/root-key/) | Public keys root logs in over SSH with, only while /system/service/ssh root-login=key, and never by password. |
| [`/system/user/session`](./system/user/session/) | Who's logged in, on every channel. |
| [`/system/user/settings`](./system/user/settings/) | Password policy and failed-login lockout, for every channel but the console. |
| [`/system/user/ssh-key`](./system/user/ssh-key/) | Public keys for SSH login. |
| [`/system/user/ui-state`](./system/user/ui-state/) | What the web UI remembers for you: the layout you left open, expanded menus, pinned and recent windows, chosen columns, window sizes, choices such as showing implicit rows, and the dashboard. |
| [`/tool/bandwidth-server`](./tool/bandwidth-server/) | One iperf3 server, in the foreground of whoever runs it: its output shows as it comes, until Ctrl-C or the session ending stops it. |
| [`/tool/bandwidth-test`](./tool/bandwidth-test/) | Throughput to an iperf3 server, as iperf3's client, from Alpine main. |
| [`/tool/capture`](./tool/capture/) | Captures packets with tcpdump, run as an unprivileged account that holds only the right to read packets. |
| [`/tool/dns-lookup`](./tool/dns-lookup/) | Asks a DNS server one question and prints the answer as zone-file lines, with the flags, the response code and the time. |
| [`/tool/firewall-trace`](./tool/firewall-trace/) | Shows what the firewall does with real packets as they pass through it. |
| [`/tool/ping`](./tool/ping/) | Sends ICMP or ICMPv6 echo with ping from iputils, or ARP and neighbour solicitation requests with arping and ndisc6. |
| [`/tool/traceroute`](./tool/traceroute/) | Path discovery by ICMP, UDP or TCP probes with rising TTLs, written in Go. |
| [`/tool/traffic`](./tool/traffic/) | Live traffic on an interface, by flow: who talks to whom, on which port, how fast, in each direction. |
| [`/tool/wol`](./tool/wol/) | Sends a magic packet to wake a host: 6 bytes of ff, the MAC 16 times, and the password if one is set. |

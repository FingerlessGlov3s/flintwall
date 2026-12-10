---
title: "IPv4 settings"
description: "Sysctl-backed IPv4 settings for the whole box, and the socket and TCP settings the kernel keeps with IPv4 that apply to IPv6 as well."
object: "/ip/settings"
generated: true
---

Path: `/ip/settings`

Sysctl-backed IPv4 settings for the whole box, and the socket and TCP settings the kernel keeps with IPv4 that apply to IPv6 as well. IPv6's are in /ipv6/settings; per-interface rows are in /ip/settings/interface.

There is exactly one of these, and it always exists.

## Fields

### IP {#group-ip}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `forward` | yes or no | `true` | live | Forward IPv4 packets between interfaces. Turned on last at boot, after the firewall and every interface, so nothing forwards unfiltered. |
| `default-ttl` | int, 1 to 255 | `64` | live | TTL of this box's own IPv4 packets. |
| `management-from` | one of boot, config | `boot` | live | Who keeps the management port's static addresses and default routes, of both families. boot: the boot sets them from what the installer recorded, before the core runs, and they are not config rows, so the port can't be one WAN of several. config: they are this config's /ip/address, /ipv6/address, /ip/route and /ipv6/route rows, with distance, checks and failover like any other WAN's, and the boot's are taken away when the core applies. The boot still brings the port up from its record either way, so a box whose core won't start is reached as before. A change needs a confirm. Stays on this box and isn't sent to an HA peer. |

### Filtering {#group-filtering}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `rp-filter` | one of no, strict, loose | `loose` | live | Reverse-path filtering for every interface: no, strict (drop a packet that wouldn't leave by the interface it came in on) or loose (drop only a packet with no route back at all). Loose by default, as BGP and policy tables are asymmetric. Set strict per interface on LANs. |
| `accept-redirects` | yes or no | `false` | live | Accept ICMP redirects, which let another router change this box's routes. Leave off. |
| `send-redirects` | yes or no | `false` | live | Send ICMP redirects that tell hosts of a better router. Off, as a firewall shouldn't teach hosts to bypass it. |
| `secure-redirects` | yes or no | `false` | live | Accept redirects only from gateways already in the routing table. No effect with accept-redirects off. |
| `accept-source-route` | yes or no | `false` | live | Accept packets that choose their own path (source routing). Leave off. |
| `log-martians` | yes or no | `false` | live | Log packets with impossible source addresses. Off to avoid log floods: turn it on per interface while debugging. |

### Multipath {#group-multipath}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `multipath-hash-policy` | one of l3, l4, l3-inner, custom | `l3` | live | What IPv4 multipath routes hash on to pick a next hop: l3 (the addresses), l4 (addresses and ports), l3-inner (the inner packet's addresses, for tunnels) or custom (multipath-hash-fields). |
| `multipath-use-neighbor` | yes or no | `true` | live | Skip the next hops of an IPv4 multipath route whose neighbour entry has failed. |
| `multipath-hash-fields` | int, 0 to 4294967295 | `7` | live | The kernel's bit mask of what a custom IPv4 multipath hash covers. Used only with the custom hash policy. The default 7 is source address, destination address and protocol. |

### ICMP {#group-icmp}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `icmp-rate-limit` | int, 0 to 2147483648 ms | `1000` | live | The least time in milliseconds between ICMP errors sent to one destination, for the types in icmp-rate-mask. 0 disables the limit. |
| `icmp-errors-use-inbound-address` | yes or no | `false` | live | Source ICMP errors from the address of the interface the packet came in on, so a traceroute through a VPN shows the inbound address. |
| `icmp-echo-ignore-broadcasts` | yes or no | `true` | live | Don't answer pings sent to a broadcast or multicast address. |
| `icmp-rate-mask` | int, 0 to 2147483647 | `6168` | live | Bit mask of the ICMP types icmp-rate-limit applies to. The default 6168 is destination unreachable, source quench, time exceeded and parameter problem. |
| `icmp-echo-ignore-all` | yes or no | `false` | live | Ignore every IPv4 ping. A firewall rule is usually the better place. |
| `icmp-ignore-bogus-errors` | yes or no | `true` | live | Don't log ICMP errors that break the rules, such as an error sent to a broadcast address. |

### Neighbours {#group-neighbours}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `neighbor-gc-thresh1` | int, 1 to 2147483648 | `1024` | live | Size of the neighbour (ARP) table below which the kernel never collects entries. |
| `neighbor-gc-thresh2` | int, 1 to 2147483648 | `2048` | live | Soft limit on neighbour entries: above it the kernel starts collecting, and lets the table stay over it for up to 5 seconds. |
| `neighbor-gc-thresh3` | int, 1 to 2147483648 | `4096` | live | Hard limit on neighbour entries: the table never grows past it, and a new neighbour is refused until old entries go. |
| `neighbor-gc-stale-time` | int, 1 to 2147483647 s |  | live | Seconds a stale neighbour entry stays before it can be collected. Unset is the kernel's 60. |

### Fragments {#group-fragments}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `frag-high-thresh` | int, 1 to 2147483647 bytes |  | live | Memory for IPv4 reassembly before the kernel drops fragments. Unset is the kernel's 4 MiB. Can't go below the low threshold, 3 MiB. |
| `frag-time` | int, 1 to 2147483647 s |  | live | Seconds a fragment waits for the rest of its packet. Unset is the kernel's 30. |

### Sockets {#group-sockets}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `local-port-range` | list of int, 1 to 65535, at least 2, at most 2 | `[32768,60999]` | live | The lowest and highest port the kernel picks for this box's own outgoing connections, as two numbers. Applies to IPv4 and IPv6. |
| `ip-nonlocal-bind` | yes or no | `false` | live | Let a service bind an IPv4 address that isn't on the box yet, such as one a PPP session will bring. Needed by services that start before the address exists. |
| `local-reserved-ports` | list of text, up to 11 characters, no repeats, at most 256 |  | live | Ports and ranges, such as 8080 or 9000-9010, that automatic port choice never picks, so a service can bind them later. The ports this box's own services and enabled tunnels listen on are kept out as well, without being listed here. Applies to IPv4 and IPv6. |
| `unprivileged-port-start` | int, 0 to 65535 | `1024` | live | The lowest port a process without root may bind. 1024 is the usual rule. Applies to IPv4 and IPv6. |
| `ip-dynaddr` | one of no, yes, verbose | `no` | live | When a dial-up interface's address changes, rewrite the source address of this box's own sockets: no, yes, or verbose (which also logs it). |

### TCP {#group-tcp}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `tcp-syncookies` | one of no, yes, force | `yes` | live | SYN cookies keep a listener answering under a SYN flood: no, yes (only when the queue is full) or force (always). Applies to IPv4 and IPv6. |
| `tcp-timestamps` | one of no, random-offset, yes | `random-offset` | live | TCP timestamps for this box's own connections. random-offset hides the uptime. Applies to IPv4 and IPv6. |
| `tcp-mtu-probing` | one of no, on-black-hole, always | `no` | live | Path MTU probing for this box's own TCP connections: no, on-black-hole (only after a suspected black hole) or always. Applies to IPv4 and IPv6. |

### MTU {#group-mtu}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `no-pmtu-disc` | one of no, mode-1, mode-2, mode-3 | `no` | live | Path MTU discovery mode for this box's own connections. no is normal discovery. mode-1 to mode-3 are the kernel's weaker modes, which ignore or limit ICMP fragmentation-needed messages. The kernel warns against mode-3 globally. |
| `min-pmtu` | int, 68 to 65535 bytes | `552` | live | The lowest path MTU, in bytes, that the kernel believes from an ICMP message. |
| `forward-use-pmtu` | yes or no | `false` | live | Use learnt path MTUs for forwarded traffic, which lets anyone who can send ICMP shrink them. |

### VRF {#group-vrf}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `tcp-l3mdev-accept` | yes or no | `false` | live | Let a TCP listener in the default VRF accept connections that arrive in other VRFs. Applies to IPv4 and IPv6. |
| `udp-l3mdev-accept` | yes or no | `false` | live | Let a UDP socket in the default VRF receive packets that arrive in other VRFs. Applies to IPv4 and IPv6. |
| `raw-l3mdev-accept` | yes or no | `true` | live | Let a raw socket in the default VRF receive packets that arrive in other VRFs. Applies to IPv4 and IPv6. |

### Marks {#group-marks}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `fwmark-reflect` | yes or no | `false` | live | IPv4 replies the kernel makes itself, such as TCP resets and ping replies, carry the mark of the packet they answer, so policy routing sends them back the way the request came. |
| `tcp-fwmark-accept` | yes or no | `false` | live | Connections this box accepts take the firewall mark of the SYN that opened them. Applies to IPv4 and IPv6. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/settings` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/ip/settings` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/settings` | Stage a whole-form save: fields left out go back to their defaults. |

### Changing a row

`PATCH /rest/ip/settings` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


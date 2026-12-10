---
title: "IPv6 settings"
description: "Sysctl-backed IPv6 settings for the whole box."
object: "/ipv6/settings"
generated: true
---

Path: `/ipv6/settings`

Sysctl-backed IPv6 settings for the whole box. The socket and TCP settings that apply to both families are in /ip/settings; per-interface rows are in /ipv6/settings/interface.

There is exactly one of these, and it always exists.

## Fields

### IP {#group-ip}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `forward` | yes or no | `true` | live | Forward IPv6 packets between interfaces. It sets every interface to the same value; per-interface forwarding rows are applied again after it. |
| `hop-limit` | int, 1 to 255 | `64` | live | Hop limit of this box's own IPv6 packets, on every interface. |
| `route-max-size` | int, 1 to 2147483647 count |  | live | Most IPv6 routes in the route cache. Unset is the kernel's, which on 6.18 is no limit. |
| `fwmark-reflect` | yes or no | `false` | live | IPv6 replies the kernel makes itself, such as TCP resets and ping replies, carry the mark of the packet they answer, so policy routing sends them back the way the request came. |
| `ip-nonlocal-bind` | yes or no | `false` | live | Let a service bind an IPv6 address that isn't on the box yet, such as one a PPP session will bring. |

### Filtering {#group-filtering}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `accept-redirects` | yes or no | `false` | live | Accept ICMPv6 redirects, which let another router change this box's routes. Leave off. |
| `accept-source-route` | yes or no | `false` | live | Accept packets that choose their own path (source routing). Leave off. Off writes -1, as 0 still accepts type 2. |

### Multipath {#group-multipath}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `multipath-hash-policy` | one of l3, l4, l3-inner, custom | `l3` | live | What IPv6 multipath routes hash on to pick a next hop: l3 (the addresses and flow label), l4 (addresses and ports), l3-inner (the inner packet's addresses, for tunnels) or custom (multipath-hash-fields). |
| `multipath-hash-fields` | int, 0 to 4294967295 | `7` | live | The kernel's bit mask of what a custom IPv6 multipath hash covers. Used only with the custom hash policy. The default 7 is source address, destination address and protocol. |

### ICMP {#group-icmp}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `icmp-rate-limit` | int, 0 to 2147483647 ms | `100` | live | The least time in milliseconds between ICMPv6 errors sent to one destination, for the types in icmp-rate-mask. 0 disables the limit. |
| `icmp-echo-ignore-all` | yes or no | `false` | live | Ignore every IPv6 ping. A firewall rule is usually the better place. |
| `icmp-echo-ignore-multicast` | yes or no | `false` | live | Don't answer pings sent to a multicast address. |
| `icmp-echo-ignore-anycast` | yes or no | `false` | live | Don't answer pings sent to an anycast address. |
| `icmp-rate-mask` | list of text, up to 7 characters, no repeats, at most 64 | `["0-1","3-127"]` | live | The ICMPv6 types icmp-rate-limit applies to, as types and ranges. The kernel's default is 0-1 and 3-127: the errors except packet too big, which path MTU discovery needs. |

### Neighbours {#group-neighbours}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `neighbor-gc-thresh1` | int, 1 to 2147483648 | `1024` | live | Size of the neighbour (NDP) table below which the kernel never collects entries. |
| `neighbor-gc-thresh2` | int, 1 to 2147483648 | `2048` | live | Soft limit on neighbour entries: above it the kernel starts collecting, and lets the table stay over it for up to 5 seconds. |
| `neighbor-gc-thresh3` | int, 1 to 2147483648 | `4096` | live | Hard limit on neighbour entries: the table never grows past it, and a new neighbour is refused until old entries go. |
| `neighbor-gc-stale-time` | int, 1 to 2147483647 s |  | live | Seconds a stale neighbour entry stays before it can be collected. Unset is the kernel's 60. |

### Fragments {#group-fragments}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `frag-high-thresh` | int, 1 to 2147483647 bytes |  | live | Memory for IPv6 reassembly before the kernel drops fragments. Unset is the kernel's 4 MiB. Can't go below the low threshold, 3 MiB. |
| `frag-time` | int, 1 to 2147483647 s |  | live | Seconds a fragment waits for the rest of its packet. Unset is the kernel's 60. |

### Flow label {#group-flow-label}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `auto-flowlabels` | one of no, yes, optional, forced | `yes` | live | Flow labels on this box's own packets: no, yes (on unless a socket turns them off), optional (off unless a socket turns them on) or forced (always). |
| `flowlabel-consistency` | yes or no | `true` | live | Refuse a socket's flow label that doesn't match its flow. |
| `flowlabel-state-ranges` | yes or no | `false` | live | Split the flow label space: the lower half for automatic labels, the upper half for labels sockets ask for. |
| `flowlabel-reflect` | int, 0 to 7 | `0` | live | The kernel's bit mask of replies that take the flow label of the packet they answer: 1 established TCP connections, 2 TCP resets and timewait replies, 4 ICMPv6 echo replies. 0 is none. |

### Extension headers {#group-extension-headers}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `max-dst-opts-number` | int, -2147483648 to 2147483647 | `8` | live | The most options a destination options header may carry; a negative number is the most unknown ones, with any number of known ones. |
| `max-hbh-opts-number` | int, -2147483648 to 2147483647 | `8` | live | The most options a hop-by-hop options header may carry; a negative number is the most unknown ones, with any number of known ones. |
| `max-dst-opts-length` | int, 0 to 2147483647 bytes |  | live | The longest destination options header taken, in bytes. Unset is the kernel's, no limit. |
| `max-hbh-opts-length` | int, 0 to 2147483647 bytes |  | live | The longest hop-by-hop options header taken, in bytes. Unset is the kernel's, no limit. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ipv6/settings` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/ipv6/settings` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ipv6/settings` | Stage a whole-form save: fields left out go back to their defaults. |

### Changing a row

`PATCH /rest/ipv6/settings` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


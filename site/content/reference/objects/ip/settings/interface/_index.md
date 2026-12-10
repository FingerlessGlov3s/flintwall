---
title: "IPv4 settings per interface"
description: "Per-interface IPv4 settings."
object: "/ip/settings/interface"
generated: true
---

Path: `/ip/settings/interface`

Per-interface IPv4 settings. A row always means what it says, as Flintwall keeps conf/all neutral. IPv6's are in /ipv6/settings/interface.

Any number of rows. A row is named by `interface`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `interface` | text, up to 15 characters |  | live | **required** The interface these settings are for. It may be missing: they are applied again when it appears. |
| `promote-secondaries` | yes or no | `true` | live | When a primary address is removed, make a secondary one primary. Off, removing a primary flushes every secondary in its subnet. |
| `domain` | text, up to 253 characters |  | live | The network's domain on this interface, for IPv4: DHCPv4's domain and search list and the names DHCPv4 leases get here take it unless they set their own. IPv6's is in /ipv6/settings/interface, and may differ. A VLAN or bridge has its own row, and takes nothing from the interfaces under it. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Routing {#group-routing}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `return-path` | one of auto, same-interface, routes | `auto` | live | Where IPv4 replies to connections that arrived on this interface go. same-interface sends them back out of it. routes follows the routing table. auto picks same-interface when this interface has an IPv4 default route and the box has more than one such interface, and routes otherwise. |
| `routed-prefix` | list of IPv4 prefix, no repeats, at most 256 |  | live | Addresses that belong to this interface's provider, such as a routed block of IPv4. While the return path is in effect, anything from them leaves here, and local networks stay local. |
| `forwarding` | one of inherit, yes, no | `inherit` | live | Forward IPv4 packets through this interface: inherit the global value, yes or no. |
| `ignore-routes-with-linkdown` | yes or no | `true` | live | Stop using routes through this interface while its link is down. Off, a route stays in use after the carrier is lost. |
| `shared-media` | yes or no |  | live | Redirects for another subnet on the same medium. Unset is the kernel's, which is on. |

### Filtering {#group-filtering}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `rp-filter` | one of inherit, no, strict, loose | `inherit` | live | Reverse-path filtering on this interface: inherit the global value, no, strict or loose. The larger of this and the global value applies. |
| `src-valid-mark` | yes or no | `false` | live | Include the packet's firewall mark in the reverse-path lookup, so routing by mark passes the check. |
| `accept-redirects` | one of inherit, yes, no | `inherit` | live | Accept ICMP redirects on this interface: inherit the global value, yes or no. |
| `send-redirects` | one of inherit, yes, no | `inherit` | live | Send ICMP redirects out of this interface: inherit the global value, yes or no. |
| `accept-source-route` | one of inherit, no | `inherit` | live | Source-routed packets are never accepted: only inherit and no are allowed, as yes would need the global setting on, which Flintwall keeps off. |
| `log-martians` | one of inherit, yes, no | `inherit` | live | Log packets with impossible source addresses on this interface: inherit the global value, yes or no. |
| `accept-local` | yes or no | `false` | live | Accept packets with a local source address. |
| `route-localnet` | yes or no | `false` | live | Route 127.0.0.0/8 on this interface, which DNAT to loopback needs. |
| `drop-unicast-in-l2-multicast` | yes or no | `false` | live | Drop IP unicast inside link-layer multicast or broadcast. |

### ARP {#group-arp}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `arp-ignore` | one of auto, 0, 1, 2, 3, 8 | `auto` | live | Which ARP requests are answered. 0 answers for any local address. 1 answers only for an address on the interface the request came in on. 2, 3 and 8 are stricter kernel modes. auto is 0 on an interface with no IPv4 address, and 1 on one with an address. |
| `arp-announce` | one of 0, 1, 2 | `2` | live | Which source address to use in ARP requests: 0 any local address, 1 one in the target's subnet if there is one, 2 the best local address for the target. |
| `arp-filter` | yes or no | `false` | live | Answer ARP only when the route back to the sender leaves by this interface. |
| `proxy-arp` | yes or no | `false` | live | Answer ARP requests for addresses this box routes elsewhere, so hosts on this link reach them through it. |
| `arp-accept` | one of 0, 1, 2 | `0` | live | Gratuitous ARP for addresses not in the table: 1 creates entries, 2 only on this interface's subnets. |
| `arp-notify` | yes or no | `false` | live | Send gratuitous ARP when the interface comes up or its address changes. |
| `arp-evict-nocarrier` | yes or no | `true` | live | Clear the ARP table when the carrier goes. |
| `drop-gratuitous-arp` | yes or no | `false` | live | Drop gratuitous ARP, which stops another host overwriting this box's ARP entries (poisoning). |
| `proxy-arp-pvlan` | yes or no | `false` | live | Proxy ARP back out of the same interface, for private VLANs. |
| `arp-timeout` | duration, 1s to 1h |  | live | How long an IPv4 neighbour stays reachable. Unset is the kernel's 30s. An interface row's own arp-timeout goes ahead of this. |
| `medium-id` | int, -1 to 2147483647 | `0` | live | Proxy ARP doesn't answer between interfaces with the same id. 0 is unknown, -1 none. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `effective-rp-filter` | text, up to 128 characters | What the kernel uses: the larger of the global value and this interface's. |
| `effective-return-path` | text, up to 128 characters | same-interface or routes: what return-path comes to, and why when it is auto. |
| `return-table` | text, up to 128 characters | The routing table IPv4 replies look in, and what it holds. |
| `return-dropped` | counter | Replies dropped because this interface's table has no way back for them. Counted for forwarded traffic only. |
| `wan-guard-dropped` | counter | Packets that would have left by another WAN with a source that belongs to this one, its addresses, routed or delegated prefixes, dropped after NAT. Should stay 0: a failover ends such flows, so a count is a flow it missed or a translation the other WAN lacks. With two WANs or more. |
| `effective-arp-ignore` | text, up to 128 characters | What the kernel uses: the larger of the global value and this interface's. |
| `effective-arp-announce` | text, up to 128 characters | What the kernel uses: the larger of the global value and this interface's. |
| `effective-forwarding` | text, up to 128 characters | Whether the kernel forwards through this interface, read back from it. |
| `drift` | list of text, up to 128 characters, at most 256 | Settings whose kernel value was changed outside Flintwall. |

## Actions

### `reapply` {#action-reapply}

Writes every value again, global ones first and then per interface, and reports any drift it found.

### `show-effective` {#action-show-effective}

The effective value of each setting for this interface, with its source.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/settings/interface` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/settings/interface` | Stage a new row. |
| `GET` | `/rest/ip/settings/interface/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/settings/interface/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/settings/interface/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/settings/interface/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ip/settings/interface/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ip/settings/interface/{selector}/action/reapply` | Run `reapply`. |
| `POST` | `/rest/ip/settings/interface/{selector}/action/show-effective` | Run `show-effective`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/settings/interface/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `interface`: `/rest/ip/settings/interface/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ip/settings/interface` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "interface": "eth0"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/settings/interface/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `reapply` {#rest-action-reapply}

Takes no arguments: send no body, or `{}`.

#### `show-effective` {#rest-action-show-effective}

Takes no arguments: send no body, or `{}`.


---
title: "IPv6 settings per interface"
description: "Per-interface IPv6 settings."
object: "/ipv6/settings/interface"
generated: true
---

Path: `/ipv6/settings/interface`

Per-interface IPv6 settings. A row always means what it says, as Flintwall keeps conf/all neutral. IPv4's are in /ip/settings/interface.

Any number of rows. A row is named by `interface`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `interface` | text, up to 15 characters |  | live | **required** The interface these settings are for. It may be missing: they are applied again when it appears. |
| `proxy-ndp` | yes or no | `false` | live | Answer IPv6 neighbour solicitations for the published entries in /ipv6/neighbor. |
| `disable-ipv6` | yes or no | `false` | flap | Removes all IPv6 addresses and routes on the interface, including link-local. |
| `accept-ra` | one of 0, 1, 2 | `0` | live | Accept router advertisements: 0 never, 1 only when not forwarding, 2 even when forwarding. With forwarding on, 1 isn't enough: a SLAAC uplink needs 2. |
| `accept-ra-defrtr` | yes or no |  | live | Learn a default route from advertisements. Follows accept-ra unless set. Off with ra-default-check, which keeps a copy of its own. |
| `ra-default-check` | reference to `/routing/check` |  | live | A /routing/check that keeps the default learned from advertisements only while it is up. The kernel's own default is then off, and Flintwall keeps its own route in main by the advertising router for as long as the advertised router lifetime, which the check withdraws like any checked default. Give the check gateway=current-router (or target=current-router), and it goes by the router that holds the default now and moves with it to another router, instead of staying down on a router that has gone. |
| `ra-default-distance` | int, 1 to 255 | `1` | live | With ra-default-check: the distance of that route, as a static route's. |
| `accept-ra-pinfo` | yes or no |  | live | Learn prefixes from advertisements. Follows accept-ra unless set. |
| `autoconf` | yes or no |  | live | SLAAC from advertised prefixes. Follows accept-ra-pinfo unless set. |
| `addr-gen-mode` | one of eui64, none, stable-privacy, random |  | flap | How link-local and SLAAC addresses get their host part. none gives no link-local address. Unset leaves the kernel's, which depends on the interface: eui64 on an Ethernet, none on WireGuard, and stable-privacy once a stable-secret is written. |
| `stable-secret` | secret |  | flap | The secret RFC 7217 addresses are made from, as an IPv6 address, or auto for a random one. Never shown. Writing it makes addr-gen-mode stable-privacy unless that's set, and the link-local address is made again from it. The kernel can't forget one: taken out, it stays until the interface is made again, unused, as addr-gen-mode goes back to what it was. A secret: shown as a reference, never as its value. |
| `accept-dad` | one of 0, 1, 2 |  | live | Duplicate address detection: 0 off, 1 on, 2 on and IPv6 off after a duplicate link-local. Unset leaves the kernel's, which is 1 on an Ethernet and -1, none, on a device with no ARP, such as a loopback or a tunnel. |
| `keep-addr-on-down` | yes or no | `true` | live | Keep IPv6 addresses when the link goes down, as IPv4 does. |
| `accept-ra-mtu` | yes or no |  | live | Take the MTU from advertisements. Follows accept-ra unless set, but stays off while mtu is set, so the pinned value holds. Written as yes beside an mtu it is refused. |
| `accept-ra-rt-info-max-plen` | int, 0 to 128 | `0` | live | Longest route information prefix to take from advertisements. 0 takes none. |
| `use-tempaddr` | one of no, yes, prefer | `no` | live | Privacy (temporary) addresses from SLAAC: no, yes (make them) or prefer (make them and prefer them as the source of new connections). |
| `dad-transmits` | int, 0 to 2147483647 | `1` | live | Duplicate address detection probes sent before an address is used. 0 turns detection off. |
| `optimistic-dad` | yes or no | `false` | live | Optimistic duplicate detection, RFC 4429: SLAAC addresses, and addresses set optimistic, can be used while detection runs. The kernel ignores an address's optimistic without it. |
| `use-optimistic` | yes or no | `false` | live | Don't treat optimistic addresses as deprecated when picking a source address. |
| `router-solicitations` | int, -1 to 2147483647 | `-1` | live | Router solicitations sent before giving up on finding a router. -1 is for ever. |
| `ndisc-notify` | yes or no | `false` | live | Send unsolicited advertisements when the link or address changes. |
| `drop-unsolicited-na` | yes or no | `false` | live | Drop unsolicited neighbour advertisements, against poisoning. |
| `accept-untracked-na` | one of 0, 1, 2 | `0` | live | Unsolicited advertisements for unknown neighbours: 1 creates entries, 2 only on this interface's subnets. |
| `mtu` | int, 1280 to 65535 bytes |  | live | The interface's IPv6 MTU, at or below the interface's. Unset follows the interface's, or the advertisements' while accept-ra-mtu is on. Setting it turns the advertisements' MTU off for this interface. |
| `domain` | text, up to 253 characters |  | live | The network's domain on this interface, for IPv6: DHCPv6's search list, router advertisements' DNS search list and the names DHCPv6 leases get here take it unless they set their own. IPv4's is in /ip/settings/interface, and may differ. A VLAN or bridge has its own row, and takes nothing from the interfaces under it. |
| `neighbor-timeout` | duration, 1s to 1h |  | live | How long an IPv6 neighbour stays reachable. Unset is the kernel's 30s. An interface row's own arp-timeout goes ahead of this. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Routing {#group-routing}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `return-path` | one of auto, same-interface, routes | `auto` | live | Where IPv6 replies to connections that arrived on this interface go. same-interface sends them back out of it. routes follows the routing table. auto picks same-interface when this interface has an IPv6 default route and the box has more than one such interface, and routes otherwise. |
| `routed-prefix` | list of IPv6 prefix, no repeats, at most 256 |  | live | Addresses that belong to this interface's provider, such as a routed or delegated block of IPv6. While the return path is in effect, anything from them leaves here, and local networks stay local. |
| `forwarding` | one of inherit, yes, no | `inherit` | live | Forward IPv6 packets through this interface: inherit the global value, yes or no. |
| `ignore-routes-with-linkdown` | yes or no | `true` | live | Stop using routes through this interface while its link is down. Off, a route stays in use after the carrier is lost. |
| `accept-redirects` | one of inherit, yes, no | `inherit` | live | Accept ICMPv6 redirects on this interface: inherit the global value, yes or no. |
| `accept-source-route` | one of inherit, no | `inherit` | live | Source-routed packets are never accepted: only inherit and no are allowed, as yes would need the global setting on, which Flintwall keeps off. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `effective-return-path` | text, up to 128 characters | same-interface or routes: what return-path comes to, and why when it is auto. |
| `return-table` | text, up to 128 characters | The routing table IPv6 replies look in, and what it holds. |
| `ra-default-router` | text, up to 128 characters | With ra-default-check: the router last heard advertising a default on this interface, its preference, its router lifetime and how long is left of it, or that none is heard. |
| `return-dropped` | counter | Replies dropped because this interface's table has no way back for them. Counted for forwarded traffic only. |
| `wan-guard-dropped` | counter | Packets that would have left by another WAN with a source that belongs to this one, its addresses, routed or delegated prefixes, dropped after NAT. Should stay 0: a failover ends such flows, so a count is a flow it missed or a translation the other WAN lacks. With two WANs or more. |
| `effective-forwarding` | text, up to 128 characters | Whether the kernel forwards through this interface, read back from it. |
| `drift` | list of text, up to 128 characters, at most 256 | Settings whose kernel value was changed outside Flintwall. |
| `stable-secret-state` | state | none, set (the kernel holds this row's secret), different (it holds another), missing (it holds none), or kept (no row sets one, and the kernel still holds one it can't forget). Never the secret. |

## Actions

### `reapply` {#action-reapply}

Writes every value again, global ones first and then per interface, and reports any drift it found.

### `show-effective` {#action-show-effective}

The effective value of each setting for this interface, with its source.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ipv6/settings/interface` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ipv6/settings/interface` | Stage a new row. |
| `GET` | `/rest/ipv6/settings/interface/{selector}` | Read one row. |
| `PATCH` | `/rest/ipv6/settings/interface/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ipv6/settings/interface/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ipv6/settings/interface/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ipv6/settings/interface/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ipv6/settings/interface/{selector}/action/reapply` | Run `reapply`. |
| `POST` | `/rest/ipv6/settings/interface/{selector}/action/show-effective` | Run `show-effective`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ipv6/settings/interface/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `interface`: `/rest/ipv6/settings/interface/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ipv6/settings/interface` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "interface": "eth0"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ipv6/settings/interface/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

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


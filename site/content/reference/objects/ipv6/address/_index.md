---
title: "IPv6 addresses"
description: "IPv6 addresses on the interfaces: print lists these rows, and print kernel lists every IPv6 address the kernel has, link-local ones and learnt ones too."
object: "/ipv6/address"
generated: true
---

Path: `/ipv6/address`

IPv6 addresses on the interfaces: print lists these rows, and print kernel lists every IPv6 address the kernel has, link-local ones and learnt ones too. IPv4 addresses are in /ip/address.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `address` | IPv6 prefix |  | flap | **required** A prefix, or a bare address meaning /128. Editing removes and re-adds it, which drops prefix routes and may close sockets. |
| `interface` | text, up to 15 characters |  | flap | **required** The interface the address goes on. It may not exist yet: the address is applied when it appears. |
| `noprefixroute` | yes or no | `false` | flap | Don't add the connected-network route the kernel normally makes for this address, so any route to that network has to come from /routing. |
| `advertise` | one of yes, no, auto | `auto` | live | Only takes effect if /ipv6/nd is on for the interface. auto means yes for a /64. |
| `from-pool` | text, up to 64 characters |  | flap | The prefix comes from this /ipv6/pool, cut at its prefix-length and picked by subnet-id, and address gives the host part, as ::1/64. It follows the pool when its prefix changes, and waits while it has none. |
| `no-dad` | yes or no | `false` | flap | Skip duplicate address detection, useful on tunnels. |
| `peer-prefix` | int, 0 to 128 |  | flap | The far end's prefix length, with network, as peer 2001:db8:ff::/64. Unset is a single host. |
| `route-metric` | int, 0 to 4294967295 |  | flap | Metric of the connected-network route the kernel makes for this address. Usually left alone. |
| `eui-64` | yes or no | `false` | flap | On a /64: the host part is made from the interface's MAC address. |
| `subnet-id` | text, up to 4 characters, or one of auto | `auto` | flap | Which piece of the pool, with from-pool, as hex: 10 of a /48 at /64 is \<prefix>:10::/64. auto picks one once and keeps it. |
| `optimistic` | yes or no | `false` | flap | Use the address while duplicate detection runs, as RFC 4429 has it. |
| `home` | yes or no | `false` | flap | A mobile IPv6 home address, RFC 6275. |
| `mngtmpaddr` | yes or no | `false` | flap | Make temporary addresses from this one's prefix. Needs use-tempaddr and a /64. |
| `autojoin` | yes or no | `false` | flap | For a multicast address: join its group on the link. |
| `proto` | int, 0 to 255 |  | flap | The routing protocol number the kernel records as this address's origin, 0 to 255. Unset leaves it 0. Status owner says who made the address either way. |
| `network` | IPv6 address |  | flap | Only for a point-to-point link: the far end's address, such as 2001:db8::1. Usually unset. When set, the address is installed in point-to-point form (the kernel calls the far end the peer). The network an address covers is worked out from the prefix and shown in status as effective-network. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Lifetime {#group-lifetime}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `preferred-lifetime` | int, 0 to 4294967294 s, or one of unlimited | `unlimited` | live | Seconds, or unlimited. When it runs out the address is deprecated: it still answers, but is no longer chosen as the source of new outgoing connections. |
| `valid-lifetime` | int, 0 to 4294967294 s, or one of unlimited | `unlimited` | live | Seconds, or unlimited. The kernel removes the address when it runs out. Must not be shorter than preferred-lifetime. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `present` | yes or no | The kernel has this address on this interface. |
| `missing-reason` | text, up to 128 characters | Why the address isn't on the interface: disabled, interface-missing, waiting-for-pool, mtu-below-1280, dad-failed, expired, apply-error or removed-externally. |
| `dynamic` | yes or no | True when the address wasn't configured by this row: its owner isn't static. |
| `owner` | text, up to 128 characters | Who made the address: static (this row), slaac, kernel, external (added outside Flintwall), or the name of what published it, such as /ipv6/dhcp-client eth1 for a lease. |
| `family` | text, up to 128 characters | The address family: ipv6. |
| `effective-network` | text, up to 128 characters | The network the address covers: the far end's address when point-to-point, otherwise worked out from the prefix. |
| `actual-interface` | text, up to 128 characters | The device that carries the address now. |
| `vrf` | text, up to 128 characters | The VRF the interface is in, or main when it is in none. |
| `tentative` | yes or no | True while duplicate address detection is running. The address isn't used yet, unless it is optimistic. |
| `dad-failed` | yes or no | True when duplicate address detection found another host using the address, so it isn't used. |
| `deprecated` | yes or no | True when the address is past its preferred lifetime: still valid, but not chosen as a source for new connections. |
| `temporary` | yes or no | True for a privacy (temporary) address. |
| `permanent` | yes or no | True when the address has no lifetime limit. |
| `global` | yes or no | True for an address of global scope. |
| `link-local` | yes or no | True for a link-local address. |
| `valid-remaining` | timespan | Time left of the valid lifetime: forever, or seconds. |
| `preferred-remaining` | timespan | Time left of the preferred lifetime: forever, or seconds. |

## Actions

### `reapply` {#action-reapply}

Reinstalls this row from config, and reports the kernel's answer.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ipv6/address` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ipv6/address` | Stage a new row. |
| `GET` | `/rest/ipv6/address/{selector}` | Read one row. |
| `PATCH` | `/rest/ipv6/address/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ipv6/address/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ipv6/address/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ipv6/address/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ipv6/address/{selector}/action/reapply` | Run `reapply`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ipv6/address/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/ipv6/address` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "address": "2001:db8::1/64",
  "interface": "eth0"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ipv6/address/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "from-pool": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `reapply` {#rest-action-reapply}

Takes no arguments: send no body, or `{}`.


---
title: "IPv4 addresses"
description: "IPv4 addresses on the interfaces: print lists these rows, and print kernel lists every IPv4 address the kernel has, whoever made it."
object: "/ip/address"
generated: true
---

Path: `/ip/address`

IPv4 addresses on the interfaces: print lists these rows, and print kernel lists every IPv4 address the kernel has, whoever made it. IPv6 addresses are in /ipv6/address.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `address` | IPv4 prefix |  | flap | **required** A prefix, or a bare address meaning /32. Editing removes and re-adds it, which drops prefix routes and may close sockets. |
| `interface` | text, up to 15 characters |  | flap | **required** The interface the address goes on. It may not exist yet: the address is applied when it appears. |
| `broadcast` | IPv4 address, or one of auto | `auto` | flap | auto gives none on /31, /32 and the point-to-point form. |
| `label` | text, up to 15 characters |  | flap | The label the address is shown with, up to 15 characters. It has to start with the interface's name. It has no effect on routing. |
| `scope` | int, 0 to 255, or one of global, site, link, host |  | flap | How far the address is valid: global, site, link or host, or a number from 0 to 255. Unset is global, or host for 127.0.0.0/8. |
| `noprefixroute` | yes or no | `false` | flap | Don't add the connected-network route the kernel normally makes for this address, so any route to that network has to come from /routing. |
| `peer-prefix` | int, 0 to 32 |  | flap | The far end's prefix length, with network, as peer 198.51.100.0/30. Unset is a single host. |
| `route-metric` | int, 0 to 4294967295 |  | flap | Metric of the connected-network route the kernel makes for this address. Usually left alone. |
| `autojoin` | yes or no | `false` | flap | For a multicast address: join its group on the link. |
| `proto` | int, 0 to 255 |  | flap | The routing protocol number the kernel records as this address's origin, 0 to 255. Unset leaves it 0. Status owner says who made the address either way. |
| `network` | IPv4 address |  | flap | Only for a point-to-point link: the far end's address, such as 192.0.2.1. Usually unset. When set, the address is installed in point-to-point form (the kernel calls the far end the peer) and no broadcast address is used. The network an address covers is worked out from the prefix and shown in status as effective-network. |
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
| `missing-reason` | text, up to 128 characters | Why the address isn't on the interface: disabled, interface-missing, expired, apply-error or removed-externally. |
| `dynamic` | yes or no | True when the address wasn't configured by this row: its owner isn't static. |
| `owner` | text, up to 128 characters | Who made the address: static (this row), kernel, external (added outside Flintwall), or the name of what published it, such as /ip/dhcp-client eth1 for a lease. |
| `family` | text, up to 128 characters | The address family: ipv4. |
| `effective-network` | text, up to 128 characters | The network the address covers: the far end's address when point-to-point, otherwise worked out from the prefix. |
| `actual-interface` | text, up to 128 characters | The device that carries the address now. |
| `vrf` | text, up to 128 characters | The VRF the interface is in, or main when it is in none. |
| `secondary` | yes or no | True for a secondary address. Removing the primary one flushes the secondaries too, unless promote-secondaries is on. |
| `deprecated` | yes or no | True when the address is past its preferred lifetime: still valid, but not chosen as a source for new connections. |
| `permanent` | yes or no | True when the address has no lifetime limit. |
| `valid-remaining` | timespan | Time left of the valid lifetime: forever, or seconds. |
| `preferred-remaining` | timespan | Time left of the preferred lifetime: forever, or seconds. |

## Actions

### `reapply` {#action-reapply}

Reinstalls this row from config, and reports the kernel's answer.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/address` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/address` | Stage a new row. |
| `GET` | `/rest/ip/address/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/address/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/address/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/address/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ip/address/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ip/address/{selector}/action/reapply` | Run `reapply`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/address/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/ip/address` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "address": "192.0.2.1/24",
  "interface": "eth0"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/address/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "label": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `reapply` {#rest-action-reapply}

Takes no arguments: send no body, or `{}`.


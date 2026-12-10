---
title: "DHCPv6 servers"
description: "Stateful DHCPv6 on one interface, served by kea-dhcp6: addresses from the interface's own /64s, prefixes delegated to routers behind it, and options for hosts on SLAAC."
object: "/ipv6/dhcp-server"
generated: true
---

Path: `/ipv6/dhcp-server`

Stateful DHCPv6 on one interface, served by kea-dhcp6: addresses from the interface's own /64s, prefixes delegated to routers behind it, and options for hosts on SLAAC. Off unless configured.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 63 characters |  | live | **required** The server's name, which other rows use to refer to it. |
| `interface` | text, up to 15 characters |  | live | **required** Where its clients are, or where their relays' messages arrive. |
| `addresses` | yes or no | `false` | live | Hand out addresses (IA_NA) from each /64 the interface has, so they follow a delegated prefix as the interface does. |
| `address-range` | text, up to 83 characters | `::1000-::ffff` | live | The host part of the addresses handed out, within each /64. |
| `address-prefixes` | one of all, global, ula | `all` | live | Which of the interface's /64s addresses come from. |
| `relay` | list of IPv6 address, no repeats, at most 16 |  | live | The relays' link addresses, for clients behind a relay. Empty is clients on the interface itself. |
| `rapid-commit` | yes or no | `false` | live | Answer a Solicit with a Reply at once when the client asks (RFC 8415). Only safe when this is the one server. |
| `preference` | int, 0 to 255 | `0` | live | Option 7, for clients choosing between servers. 255 makes clients take this one at once. |
| `aliases` | list of text, up to 32 characters, no repeats, at most 32 |  | live | Firewall aliases each leased address joins. |
| `address-registration` | yes or no | `true` | live | Take RFC 9686 registrations of addresses hosts made themselves, for their DNS names. |
| `dns-register` | one of none, static-only, all | `all` | live | Whose names go in /ip/dns from this server: no lease's or registration's, only hosts with a static lease's, or every one's. A static lease's own dns-register can only narrow it. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Delegation {#group-delegation}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `delegate-pool` | text, up to 64 characters, or one of none | `none` | live | Where delegated prefixes come from: a prefix, or a /ipv6/pool. The interface's own /64s, and every other /64 the box uses in it, are never delegated. |
| `delegate-length` | int, 48 to 64 | `60` | live | The size of each delegation. |
| `delegate-exclude` | list of text, up to 16 characters, no repeats, at most 64 |  | live | More /64s of the pool, by subnet-id, never delegated. |

### Options {#group-options}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `dns-server` | list of IPv6 address, or one of self, no repeats, at most 8 | `["self"]` | live | Option 23. self is the box's addresses on the interface. Empty sends none. Named as on the DHCPv4 network. |
| `domain-search` | list of text, up to 253 characters, at most 32 |  | live | Option 24. Unset is the interface's domain, from /ip/settings/interface. |
| `ntp-server` | list of IPv6 address, or one of self, no repeats, at most 8 |  | live | Option 56, and SNTP's option 31. Named as on the DHCPv4 network. |
| `information-refresh-time` | duration, 10m to 49710d6h28m14s, or one of auto, none | `auto` | live | Option 32: how often hosts with no lease ask again. auto is 4h on an interface whose prefixes come from a delegation, and none elsewhere. |
| `captive-portal-url` | text, up to 512 characters |  | live | Option 103 (RFC 8910), for an outside portal. |
| `dhcp-options` | list of text, up to 63 characters, no repeats, at most 64 |  | live | /ipv6/dhcp-server/option rows sent on this interface. |

### Clients {#group-clients}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `unknown-client-policy` | one of allow, parking, deny | `allow` | live | What a client with no static lease gets: addresses and prefixes, short parking ones, or nothing. |
| `parking-lease-time` | duration, 10s to 1d | `5m` | live | The valid lifetime an unknown client gets with unknown-client-policy=parking. |
| `allowed-classes` | list of text, up to 63 characters, no repeats, at most 32 |  | live | Only clients in one of these /ipv6/dhcp-server/class rows are served. Empty is everyone. |
| `allocator` | one of iterative, random, flq | `iterative` | live | How a free address is picked: in order (iterative), at random, or from a free lease queue, which is quickest on a nearly full pool. |
| `pd-allocator` | one of iterative, random, flq | `iterative` | live | How a free delegated prefix is picked: in order (iterative), at random, or from a free lease queue. |
| `cache-threshold` | int, 0 to 99 percent | `0` | live | Hand back the same lease, unchanged, to a client renewing within this share of its lifetime, saving a write. 0 is off. |
| `cache-max-age` | duration, 1s to 1d, or one of unlimited | `unlimited` | live | The most a reused lease can be aged, with cache-threshold. |

### Lifetimes {#group-lifetimes}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `preferred-lifetime` | duration, 10s to 49710d6h28m14s, or one of unlimited | `45m` | live | Capped by what's left of the prefix upstream, and by RFC 9096's 2700 s for a delegated one. |
| `valid-lifetime` | duration, 10s to 49710d6h28m14s, or one of unlimited | `1h30m` | live | Capped the same way, and by RFC 9096's 5400 s. |
| `min-preferred-lifetime` | duration, 10s to 49710d6h28m14s, or one of unlimited, or one of none | `none` | live | The shortest preferred lifetime a client may ask for. none is preferred-lifetime. |
| `max-preferred-lifetime` | duration, 10s to 49710d6h28m14s, or one of unlimited, or one of none | `none` | live | The longest preferred lifetime a client may ask for. none is preferred-lifetime. |
| `min-valid-lifetime` | duration, 10s to 49710d6h28m14s, or one of unlimited, or one of none | `none` | live | The shortest valid lifetime a client may ask for. none is valid-lifetime. |
| `max-valid-lifetime` | duration, 10s to 49710d6h28m14s, or one of unlimited, or one of none | `none` | live | The longest valid lifetime a client may ask for. none is valid-lifetime. |
| `renew-time` | duration, 1s to 49710d6h28m14s, or one of auto | `auto` | live | When the client renews (T1). auto is t1-percent of the preferred lifetime. |
| `rebind-time` | duration, 1s to 49710d6h28m14s, or one of auto | `auto` | live | When the client rebinds with any server (T2). auto is t2-percent of the preferred lifetime. |
| `t1-percent` | int, 1 to 10000 hundredths of a percent | `5000` | live | T1 as a share of the preferred lifetime when renew-time is auto, in hundredths of a percent: 5000 is 50%. |
| `t2-percent` | int, 1 to 10000 hundredths of a percent | `8000` | live | T2 as a share of the preferred lifetime when rebind-time is auto, in hundredths of a percent: 8000 is 80%. |

### Limits {#group-limits}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `lease-max` | int, 1 to 16777216, or one of unlimited | `unlimited` | live | The most addresses the server holds at once. A client past it gets none. |
| `delegation-max` | int, 1 to 16777216, or one of unlimited | `unlimited` | live | The most delegated prefixes the server holds at once. A client past it gets none. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | running, waiting-for-interface, waiting-for-prefix, failed or disabled. |
| `prefixes` | list of text, up to 256 characters | The /64s addresses come from, each with its Kea subnet id. |
| `delegate-prefix` | text, up to 256 characters | The prefix delegations come from now, and what's kept out of it. |
| `active-leases` | gauge | Addresses held, counted from the lease table. |
| `pool-total` | gauge | Addresses its ranges hold. |
| `pool-free` | gauge | Of those addresses, how many are free. |
| `delegations` | list of text, up to 256 characters | Prefixes delegated: each with its router's address and its route's state. |
| `delegations-total` | gauge | Prefixes its pool holds, from total-pds. Left out when it could not be read. |
| `delegations-free` | gauge | Of those prefixes, how many are free. Left out when it could not be read. |
| `declined-addresses` | gauge | Held for decline-probation. |
| `reclaimed-leases` | counter | Expired leases reclaimed. |
| `allocation-failures` | counter | Requests nothing could be found for. Raises an alarm when it rises. |
| `registered-addresses` | gauge | Addresses hosts registered (RFC 9686). |
| `packets-received` | counter | Packets Kea received (its pkt6-received), counted across every DHCPv6 server on the box. |
| `packets-sent` | counter | Packets Kea sent (its pkt6-sent), counted across every DHCPv6 server on the box. |
| `solicits` | counter | SOLICIT messages Kea received, counted across every DHCPv6 server on the box. |
| `advertises` | counter | ADVERTISE messages Kea sent, counted across every DHCPv6 server on the box. |
| `requests` | counter | REQUEST messages Kea received, counted across every DHCPv6 server on the box. |
| `replies` | counter | REPLY messages Kea sent, counted across every DHCPv6 server on the box. |
| `renews` | counter | RENEW messages Kea received, counted across every DHCPv6 server on the box. |
| `rebinds` | counter | REBIND messages Kea received, counted across every DHCPv6 server on the box. |
| `releases` | counter | RELEASE messages Kea received, counted across every DHCPv6 server on the box. |
| `declines` | counter | DECLINE messages Kea received, counted across every DHCPv6 server on the box. |
| `info-requests` | counter | INFORMATION-REQUEST messages Kea received, counted across every DHCPv6 server on the box. |
| `dropped` | counter | Packets Kea dropped, counted across every DHCPv6 server on the box. |
| `last-event` | text, up to 256 characters | The last lease event for it, and when. |

## Actions

### `reclaim` {#action-reclaim}

Reclaim expired leases now. Kea does this for every DHCPv6 server on the box, not just this one.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ipv6/dhcp-server` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ipv6/dhcp-server` | Stage a new row. |
| `GET` | `/rest/ipv6/dhcp-server/{selector}` | Read one row. |
| `PATCH` | `/rest/ipv6/dhcp-server/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ipv6/dhcp-server/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ipv6/dhcp-server/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ipv6/dhcp-server/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ipv6/dhcp-server/{selector}/action/reclaim` | Run `reclaim`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ipv6/dhcp-server/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/ipv6/dhcp-server/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ipv6/dhcp-server` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "interface": "eth0"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ipv6/dhcp-server/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `reclaim` {#rest-action-reclaim}

Takes no arguments: send no body, or `{}`.


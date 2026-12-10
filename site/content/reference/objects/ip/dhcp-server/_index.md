---
title: "DHCP servers"
description: "A DHCPv4 service on one interface, served by kea-dhcp4."
object: "/ip/dhcp-server"
generated: true
---

Path: `/ip/dhcp-server`

A DHCPv4 service on one interface, served by kea-dhcp4. Its networks are the /ip/dhcp-server/network rows its pool or the interface's addresses fall in.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 63 characters |  | live | **required** The server's name, which other rows use to refer to it. |
| `interface` | text, up to 15 characters |  | live | **required** Where its clients are, or where their relays' packets arrive. |
| `address-pool` | text, up to 63 characters, or one of static-only | `static-only` | live | The /ip/pool addresses are handed out from. static-only serves static leases alone. |
| `relay` | list of IPv4 address, no repeats, at most 16 |  | live | The relays' addresses (giaddr), for clients behind a relay. Empty is clients on the interface itself. |
| `authoritative` | yes or no | `true` | live | NAK a request for an address that isn't the client's, so a client from another network moves at once. |
| `aliases` | list of text, up to 32 characters, no repeats, at most 32 |  | live | Firewall aliases each bound lease's address joins, for the lease's life. |
| `rogue-detection` | yes or no | `true` | live | Look for other DHCP servers on its interface, by the probe and by their offers, and raise an alarm for one. no keeps a lab network that runs its own server quiet: no probe, no alarm, while status still lists what was seen. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Lifetimes {#group-lifetimes}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `lease-time` | duration, 10s to 49710d6h28m14s, or one of unlimited | `30m` | live | How long a lease lasts, unless a class or static lease says otherwise. Kea's valid-lifetime. |
| `min-lease-time` | duration, 10s to 49710d6h28m14s, or one of unlimited, or one of none | `none` | live | The shortest a client may ask for. none is lease-time. |
| `max-lease-time` | duration, 10s to 49710d6h28m14s, or one of unlimited, or one of none | `none` | live | The longest a client may ask for. none is lease-time. |
| `renew-time` | duration, 1s to 49710d6h28m14s, or one of auto | `auto` | live | When the client renews (T1). auto is t1-percent of the lifetime. |
| `rebind-time` | duration, 1s to 49710d6h28m14s, or one of auto | `auto` | live | When the client rebinds with any server (T2). auto is t2-percent of the lifetime. |
| `t1-percent` | int, 1 to 10000 hundredths of a percent | `5000` | live | T1 as a share of the lifetime when renew-time is auto, in hundredths of a percent: 5000 is 50%. |
| `t2-percent` | int, 1 to 10000 hundredths of a percent | `8750` | live | T2 as a share of the lifetime when rebind-time is auto, in hundredths of a percent: 8750 is 87.5%. |
| `offer-lifetime` | duration, 1s to 1h, or one of none | `none` | live | Hold an offered address this long, so two clients can't be offered one. none holds nothing until the request. |

### Clients {#group-clients}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `unknown-client-policy` | one of allow, parking, deny | `allow` | live | What a client with no static lease gets: an address, a short parking lease, or nothing. |
| `parking-lease-time` | duration, 10s to 1d | `5m` | live | The lease an unknown client gets with unknown-client-policy=parking. |
| `allowed-classes` | list of text, up to 63 characters, no repeats, at most 32 |  | live | Only clients in one of these /ip/dhcp-server/class rows are served. Empty is everyone. |
| `match-client-id` | yes or no | `true` | live | Tell clients apart by their client identifier when they send one, rather than by MAC alone. |
| `bootp-support` | one of none, static, dynamic | `static` | live | BOOTP clients: none, static leases only, or pool addresses too, which last for ever. |
| `allocator` | one of iterative, random, flq | `iterative` | live | How a free address is picked: in order, at random, or from a free lease queue, which is quickest on a nearly full pool. |
| `cache-threshold` | int, 0 to 99 percent | `0` | live | Hand back the same lease, unchanged, to a client renewing within this share of its lifetime, saving a write. 0 is off. |
| `cache-max-age` | duration, 1s to 1d, or one of unlimited | `unlimited` | live | The most a reused lease can be aged, with cache-threshold. |
| `lease-max` | int, 1 to 16777216, or one of unlimited | `unlimited` | live | The most leases each of its networks holds at once. A client past it gets nothing. A network's own lease-max is ahead of it. |

### Conflict detection {#group-conflict-detection}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `conflict-detection` | yes or no | `true` | live | Ping an address before offering it, and skip it if something answers. |
| `ping-count` | int, 1 to 10 | `1` | live | Pings sent to an address before it is taken as free. |
| `ping-timeout` | int, 1 to 10000 ms | `100` | live | Milliseconds to wait for each reply to a conflict-detection ping. |
| `ping-skip-recent` | duration, 0s to 1d | `1m` | live | Don't ping an address its client renewed this recently. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | running, waiting-for-interface, waiting-for-network, failed or disabled. |
| `networks` | list of text, up to 256 characters | The networks the server serves, each with its Kea subnet id. |
| `active-leases` | gauge | Leases now held, counted from the lease table. |
| `pool-total` | gauge | Addresses its pools hold. |
| `pool-used` | gauge | Of those addresses, how many are assigned. |
| `pool-free` | gauge | Of those addresses, how many are free. |
| `declined-addresses` | gauge | Addresses a client said were in use, held for decline-probation. |
| `reclaimed-leases` | counter | Expired leases reclaimed. |
| `allocation-failures` | counter | Requests no address could be found for: a full pool. Raises an alarm when it rises. |
| `lease-max-reached` | yes or no | True when a network of this server holds as many leases as lease-max allows. |
| `packets-received` | counter | Packets Kea received (its pkt4-received), counted across every DHCP server on the box. |
| `packets-sent` | counter | Packets Kea sent (its pkt4-sent), counted across every DHCP server on the box. |
| `discovers` | counter | DHCPDISCOVER messages Kea received, counted across every DHCP server on the box. Left out when it could not be read. |
| `offers` | counter | DHCPOFFER messages Kea sent, counted across every DHCP server on the box. Left out when it could not be read. |
| `requests` | counter | DHCPREQUEST messages Kea received, counted across every DHCP server on the box. |
| `acks` | counter | DHCPACK messages Kea sent, counted across every DHCP server on the box. Left out when it could not be read. |
| `naks` | counter | DHCPNAK messages Kea sent, counted across every DHCP server on the box. Left out when it could not be read. |
| `releases` | counter | DHCPRELEASE messages Kea received, counted across every DHCP server on the box. |
| `declines` | counter | DHCPDECLINE messages Kea received, counted across every DHCP server on the box. |
| `informs` | counter | DHCPINFORM messages Kea received, counted across every DHCP server on the box. Left out when it could not be read. |
| `dropped` | counter | Packets Kea dropped, counted across every DHCP server on the box. |
| `last-event` | text, up to 256 characters | The last lease event for it, and when. |
| `other-servers` | list of text, up to 256 characters | Other DHCP servers seen answering on the interface: their addresses, MACs, and when, from the probe. |

## Actions

### `probe` {#action-probe}

Look for other DHCP servers on the interface now: sends a DISCOVER with the broadcast flag, and lists whoever answers.

### `reclaim` {#action-reclaim}

Reclaim expired leases now. Kea does this for every DHCP server on the box, not just this one.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dhcp-server` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/dhcp-server` | Stage a new row. |
| `GET` | `/rest/ip/dhcp-server/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/dhcp-server/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/dhcp-server/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/dhcp-server/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ip/dhcp-server/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ip/dhcp-server/{selector}/action/probe` | Run `probe`. |
| `POST` | `/rest/ip/dhcp-server/{selector}/action/reclaim` | Run `reclaim`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/dhcp-server/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/ip/dhcp-server/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ip/dhcp-server` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "interface": "eth0"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/dhcp-server/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `probe` {#rest-action-probe}

Takes no arguments: send no body, or `{}`.

#### `reclaim` {#rest-action-reclaim}

Takes no arguments: send no body, or `{}`.


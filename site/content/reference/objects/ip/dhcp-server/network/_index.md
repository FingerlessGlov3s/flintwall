---
title: "DHCP networks"
description: "Options handed out for one IPv4 prefix: a Kea subnet, with a permanent subnet id."
object: "/ip/dhcp-server/network"
generated: true
---

Path: `/ip/dhcp-server/network`

Options handed out for one IPv4 prefix: a Kea subnet, with a permanent subnet id.

Any number of rows. A row is named by `address`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `address` | IPv4 prefix |  | live | **required** The prefix. The server whose pool, interface address or relay falls in it serves it. |
| `lease-max` | int, 1 to 16777216, or one of unlimited |  | live | The most leases this network holds at once, so a guest or DMZ network can't run its pool dry. Unset is the server's lease-max; unlimited is no limit here whatever the server says. A client past it gets nothing. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Options {#group-options}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `gateway` | list of IPv4 address, or one of self, no repeats, at most 8 | `["self"]` | live | Routers, option 3. self is the server's address on the network. Empty sends none. |
| `netmask` | int, 0 to 32, or one of auto | `auto` | live | Option 1, the subnet mask. auto is the prefix's own length. |
| `dns-server` | list of IPv4 address, or one of self, no repeats, at most 8 | `["self"]` | live | Option 6. self is the server's address on the network. |
| `dns-none` | yes or no | `false` | live | Send no DNS servers at all. |
| `ntp-server` | list of IPv4 address, or one of self, no repeats, at most 8 |  | live | Option 42: the NTP servers clients should use. |
| `domain` | text, up to 253 characters |  | live | Option 15, and the zone this network's lease names go in. Unset is the interface's domain, from /ip/settings/interface. |
| `domain-search` | list of text, up to 253 characters, at most 32 |  | live | Option 119. Unset is the interface's domain, from /ip/settings/interface. |
| `routes` | list of text, up to 64 characters, at most 64 |  | live | Classless routes, option 121 (RFC 3442), as prefix,router. |
| `routes-legacy` | yes or no | `false` | live | Send the same routes as option 249 too, for clients that only know that. |
| `mtu` | int, 68 to 65535 bytes, or one of none | `none` | live | Option 26: the interface MTU clients should use. none sends none. |
| `wins-server` | list of IPv4 address, no repeats, at most 8 |  | live | NetBIOS name servers, option 44. |
| `server-identifier` | IPv4 address, or one of auto | `auto` | live | Option 54, the server identifier. auto is the address the reply leaves from, or, on a network with a high-availability virtual address, that address, so renewals reach whichever box is active. |
| `ipv6-only-preferred` | duration, 5m to 49710d6h28m14s, or one of none | `none` | live | Option 108 (RFC 8925): a host that can live on IPv6 alone leaves IPv4 for this long. |
| `captive-portal-url` | text, up to 255 characters |  | live | Option 114 (RFC 8910), for an outside portal. At most 255 bytes, the most an option holds. |
| `dhcp-options` | list of text, up to 63 characters, no repeats, at most 64 |  | live | /ip/dhcp-server/option rows sent on this network. |

### Boot {#group-boot}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `next-server` | IPv4 address, or one of none | `none` | live | The boot server's address, siaddr. |
| `boot-file-name` | text, up to 128 characters |  | live | The boot file, in the file field. |
| `boot-file-option` | yes or no | `false` | live | Send boot-file-name as option 67 as well, for clients that read only that. |
| `boot-server-name` | text, up to 64 characters |  | live | The boot server's name, sname. |
| `tftp-server-name` | text, up to 255 characters |  | live | Option 66: the TFTP server's name. |

### DNS names {#group-dns-names}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `dns-register` | one of none, static-only, all | `all` | live | Whose names go in /ip/dns: no lease's, static leases' only, or every lease's. static-only suits a guest network. |
| `dns-zone-type` | one of static, transparent | `static` | live | The type of the domain's local zone. static answers every name under it from leases and records alone, so unknown internal names never leave the box; transparent asks upstream for what isn't held. |
| `dns-ptr` | yes or no | `true` | live | Register a PTR record for each lease's address, in the address's reverse zone. |
| `dns-ttl-max` | duration, 1s to 7d, or one of unlimited | `unlimited` | live | The longest TTL a lease's records get. Without it the TTL is the lease time. |
| `ignore-client-names` | yes or no | `false` | live | Never take a name from what the client sent: only a static lease's host-name, or a generated one. |
| `generate-names` | yes or no | `false` | live | Give a lease with no name one made from its MAC, host-\<mac>. |
| `register-self` | yes or no | `true` | live | Register the box's own name, its identity name in the domain, at its address on this network. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `registered-names` | gauge | Names in /ip/dns from this network's leases now, and the box's own. |
| `name-conflicts` | gauge | Leases whose name was refused or lost to another: a static record, a static lease, or an earlier lease. |
| `server` | text, up to 256 characters | Which server serves it, or none. |
| `subnet-id` | id | Its Kea subnet id, kept for the row's life. |
| `pool-total` | gauge | Addresses in this network's share of the pool. |
| `pool-used` | gauge | Of those addresses, how many are assigned. |
| `pool-free` | gauge | Of those addresses, how many are free. |
| `active-leases` | gauge | Leases now held in it. |
| `declined-addresses` | gauge | Addresses a client said were in use, held for decline-probation. |

## Actions

### `reregister` {#action-reregister}

Rebuild this network's lease records in the resolver from the lease table now.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dhcp-server/network` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/dhcp-server/network` | Stage a new row. |
| `GET` | `/rest/ip/dhcp-server/network/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/dhcp-server/network/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/dhcp-server/network/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/dhcp-server/network/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ip/dhcp-server/network/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ip/dhcp-server/network/{selector}/action/reregister` | Run `reregister`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/dhcp-server/network/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `address`: `/rest/ip/dhcp-server/network/192.0.2.0%2F24`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ip/dhcp-server/network` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "address": "192.0.2.0/24"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/dhcp-server/network/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `reregister` {#rest-action-reregister}

Takes no arguments: send no body, or `{}`.


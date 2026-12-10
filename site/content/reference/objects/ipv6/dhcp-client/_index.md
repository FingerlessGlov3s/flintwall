---
title: "DHCPv6 client"
description: "A DHCPv6 client on one interface: an address, and a delegated prefix fed to an /ipv6/pool."
object: "/ipv6/dhcp-client"
generated: true
---

Path: `/ipv6/dhcp-client`

A DHCPv6 client on one interface: an address, and a delegated prefix fed to an /ipv6/pool. Router advertisements are the kernel's.

Any number of rows. A row is named by `interface`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `interface` | text, up to 15 characters |  | restart | **required** Any interface, including a PPP session's. |
| `request` | list of one of address, prefix, no repeats, at most 2 | `["address","prefix"]` | restart | What to ask for: an address (IA_NA), a delegated prefix (IA_PD), or both. |
| `prefix-length` | int, 1 to 64 | `56` | restart | The length of prefix to ask for, as a hint: the server decides. |
| `pool-name` | text, up to 63 characters |  | live | The /ipv6/pool the delegated prefix feeds. |
| `delegation-min-length` | int, 1 to 64 | `48` | live | The shortest delegated prefix taken. A shorter one is refused and shown in refused. The default, 48, is the widest block an access network gives one customer; a delegation is also refused when it overlaps an address the box has, the destination of a static route, a longer delegation to another client, or any prefix the kernel holds on a link or in a routing table from any source (router advertisements, PPP, a routing protocol, another WAN), and the refusal says which. A route that reaches nothing and is wider than the delegation is an aggregate guard and does not count, nor do the routes the box made for this client's own delegation. |
| `delegation-max-length` | int, 1 to 64 | `64` | live | The longest delegated prefix taken. A longer one is refused and shown in refused. |
| `prefix-hint` | IPv6 prefix |  | restart | The prefix asked for, as a hint, such as the one held before. |
| `prefix-aliases` | list of text, up to 32 characters, no repeats, at most 32 |  | live | /firewall/alias-list rows the delegated prefix joins, while it's held. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Identity {#group-identity}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `iaid` | int, 0 to 4294967295, or one of auto | `auto` | restart | The identity association id sent. auto is made from this row's permanent id, and kept. |
| `duid-type` | one of ll, lt, uuid | `lt` | restart | Which DUID type to make: ll, lt or uuid. Used only for the first DUID made. After that the stored one is used. |
| `custom-duid` | text, up to 400 characters |  | restart | A DUID of your own, as hex bytes separated by colons, kept with the config in place of the one made. |
| `anonymous` | yes or no | `false` | restart | RFC 7844's anonymity profile. |
| `custom-iana-id` | int, 0 to 4294967295 |  | restart | The IA_NA's IAID, in place of iaid's. |
| `custom-iapd-id` | int, 0 to 4294967295 |  | restart | The IA_PD's IAID, in place of iaid's. |

### Options {#group-options}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `rapid-commit` | yes or no | `false` | restart | Option 14: ask the server for a two-message exchange. Harmless if the server doesn't support it. |
| `use-peer-dns` | yes or no | `false` | live | Use the reply's option 23 servers as /ip/dns forwarders, in /ip/dns/dynamic-server, while the lease lasts. Option 23 is always asked for and shown in status. |
| `use-peer-domain` | yes or no | `true` | restart | Ask for option 24, the domain search list, and show what comes back as the client's domain-search status. The resolver is not given it. |
| `use-peer-ntp` | yes or no | `false` | live | Use the reply's option 56 and 31 servers as NTP sources, dynamic rows of /system/ntp/client/server, while the lease lasts. Both are always asked for and shown in status. |
| `allow-reconfigure` | yes or no | `false` | restart | Accept RECONFIGURE from the server with no authentication, which lets anything on the link make the client renew. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `status` | one of bound, renewing, rebinding, searching, stopped, disabled, waiting-for-interface | What the client is doing: bound, renewing, rebinding, searching, stopped, disabled or waiting-for-interface. Can be used as a trigger condition. |
| `expires-after` | timespan | Time left on the lease. |
| `renew-at` | time | When the client will ask the server to renew the lease. |
| `rebind-at` | time | When the client will ask any server for the lease, if the renewal goes unanswered. |
| `last-failure-reason` | text, up to 256 characters | Why the last attempt failed, from dhcpcd's log or the timers. |
| `options` | list of text, up to 256 characters, at most 1024 | Every option received: code, name, raw hex and decoded value. |
| `refused` | list of text, up to 256 characters, at most 1024 | What the lease offered that wasn't used, and why: a route that would take over the box's own addresses, a next hop or server that can't be one, anything past the limits. |
| `duid` | text, up to 256 characters | The client DUID sent. |
| `iaid` | text, up to 256 characters | The IAID sent. |
| `address` | address | The IA_NA address. |
| `prefix` | prefix | The delegated prefix. |
| `prefix-length` | text, up to 256 characters | Its length. |
| `valid-lifetime` | timespan | What's left of its valid lifetime. |
| `preferred-lifetime` | timespan | What's left of its preferred lifetime. |
| `t1` | text, up to 256 characters | When the server said to renew, as it gave it. |
| `t2` | text, up to 256 characters | When the server said to rebind, as it gave it. |
| `dns-servers` | list of text, up to 256 characters, at most 1024 | From option 23. |
| `domain-search` | list of text, up to 256 characters, at most 1024 | From option 24. |
| `ntp-servers` | list of text, up to 256 characters, at most 1024 | From options 56 and 31. |
| `server-duid` | text, up to 256 characters | The server's DUID. |
| `server-address` | address | Where the last reply came from. |
| `last-status-code` | text, up to 256 characters | The server's last status code, such as NoPrefixAvail. |
| `last-renew` | time | When it last renewed or rebound, the address, the prefix or both. |
| `renew-failures` | counter | Renewals that had no answer, since the last one that worked. Can be used as a trigger condition. |

## Actions

### `renew` {#action-renew}

Asks the server the lease came from to renew it now, with the address and prefix held, as at the renewal time. They are kept while the server agrees, so it is safe to run. It waits up to 10 seconds for the answer and says it: renewed, the lease dropped, or no answer; no answer counts in renew-failures and is logged. With no lease, asks for one at once. Refused when the client is not running.

### `release` {#action-release}

Releases, then asks again. The only way a release is sent.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ipv6/dhcp-client` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ipv6/dhcp-client` | Stage a new row. |
| `GET` | `/rest/ipv6/dhcp-client/{selector}` | Read one row. |
| `PATCH` | `/rest/ipv6/dhcp-client/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ipv6/dhcp-client/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ipv6/dhcp-client/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ipv6/dhcp-client/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ipv6/dhcp-client/{selector}/action/renew` | Run `renew`. |
| `POST` | `/rest/ipv6/dhcp-client/{selector}/action/release` | Run `release`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ipv6/dhcp-client/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `interface`: `/rest/ipv6/dhcp-client/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ipv6/dhcp-client` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "interface": "eth0"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ipv6/dhcp-client/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "pool-name": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `renew` {#rest-action-renew}

Takes no arguments: send no body, or `{}`.

#### `release` {#rest-action-release}

Takes no arguments: send no body, or `{}`.


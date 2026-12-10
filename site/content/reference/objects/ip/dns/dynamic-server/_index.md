---
title: "Dynamic DNS servers"
description: "DNS servers a WAN's DHCP lease or PPP session offered, used as forwarders after /ip/dns servers while /ip/dns has use-dynamic-servers=yes."
object: "/ip/dns/dynamic-server"
generated: true
---

Path: `/ip/dns/dynamic-server`

DNS servers a WAN's DHCP lease or PPP session offered, used as forwarders after /ip/dns servers while /ip/dns has use-dynamic-servers=yes. Each row names its client, and goes when the lease or session ends.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `address` | text, up to 300 characters |  | live | **required** The server's address, as the client learned it. |
| `interface` | text, up to 15 characters |  | live | **required** The WAN interface it was learned on. |
| `exclusive` | yes or no | `false` | live | From a PPP client with use-peer-dns=exclusively: while it's up, /ip/dns servers aren't used. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `owner` | text, up to 256 characters | The client that learned it, such as /ip/dhcp-client wan0 or pppoe-client:ppp0. |
| `in-use` | yes or no | unbound forwards to it now. |
| `reason` | text, up to 256 characters | Why it isn't used, when it isn't. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `W-DNS-9` | `use-tls=yes` and `use-dynamic-servers=yes` while a WAN client has `use-peer-dns` on: learned servers have no TLS name, so they aren't used. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dns/dynamic-server` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/ip/dns/dynamic-server/{selector}` | Read one row, selected by its `name`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/dns/dynamic-server/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.


---
title: "Delegated prefix history"
description: "One row per delegated prefix of every DHCPv6 client, kept across restarts and reboots."
object: "/ipv6/dhcp-client/prefix-history"
generated: true
---

Path: `/ipv6/dhcp-client/prefix-history`

One row per delegated prefix of every DHCPv6 client, kept across restarts and reboots.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `interface` | text, up to 15 characters | Which DHCPv6 client it was. |
| `prefix` | prefix | The prefix. |
| `pool` | text, up to 256 characters | The /ipv6/pool it fed. |
| `acquired` | text, up to 256 characters | When it was delegated. |
| `ended` | text, up to 256 characters | When it ended. Empty for the current one. |
| `duration` | timespan | How long it lasted. |
| `end-reason` | text, up to 256 characters | Why the delegation ended. |
| `t1` | text, up to 256 characters | The last T1 the server gave. |
| `t2` | text, up to 256 characters | The last T2 the server gave. |
| `valid-lifetime` | timespan | The last valid lifetime given. |
| `preferred-lifetime` | timespan | The last preferred lifetime given. |
| `renewals` | counter | How many times it was renewed. |
| `server-duid` | text, up to 256 characters | The server's DUID. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ipv6/dhcp-client/prefix-history` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/ipv6/dhcp-client/prefix-history/{selector}` | Read one row, selected by its `name`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ipv6/dhcp-client/prefix-history/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.


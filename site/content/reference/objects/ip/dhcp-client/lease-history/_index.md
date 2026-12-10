---
title: "DHCP client lease history"
description: "One row per lease of every DHCPv4 client, kept across restarts and reboots."
object: "/ip/dhcp-client/lease-history"
generated: true
---

Path: `/ip/dhcp-client/lease-history`

One row per lease of every DHCPv4 client, kept across restarts and reboots.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `interface` | text, up to 15 characters | Which DHCPv4 client the lease belonged to. |
| `acquired` | text, up to 256 characters | When the lease began. |
| `ended` | text, up to 256 characters | When the lease ended. Empty for the current lease. |
| `duration` | timespan | How long it lasted, renewals included. |
| `down-before` | text, up to 256 characters | How long there was no lease before it. |
| `end-reason` | text, up to 256 characters | Why the lease ended. |
| `address` | prefix | The leased address and its network length. |
| `gateway` | text, up to 256 characters | The routers the lease gave. |
| `server` | text, up to 256 characters | The server that gave the lease. |
| `lease-time` | text, up to 256 characters | The lease's length in seconds, as the server gave it. |
| `renewals` | counter | How many times the lease was renewed. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dhcp-client/lease-history` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/ip/dhcp-client/lease-history/{selector}` | Read one row, selected by its `name`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/dhcp-client/lease-history/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.


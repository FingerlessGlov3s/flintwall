---
title: "DHCPv6 lease history"
description: "One row per binding of an address or prefix: who had it, from when to when."
object: "/ipv6/dhcp-server/lease-history"
generated: true
---

Path: `/ipv6/dhcp-server/lease-history`

One row per binding of an address or prefix: who had it, from when to when.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `address` | text, up to 256 characters | The address or prefix. |
| `type` | text, up to 256 characters | address, prefix or registered. |
| `duid` | text, up to 256 characters | The client's DUID. |
| `iaid` | gauge | The identity association (IA) the lease was in. |
| `host-name` | text, up to 256 characters | The host name the client sent. |
| `server` | text, up to 256 characters | Which DHCPv6 server gave it. |
| `router` | text, up to 256 characters | For a delegated prefix: the router it was delegated to. |
| `start` | text, up to 256 characters | When it was first bound. |
| `end` | text, up to 256 characters | When it ended, or empty while it lasts. |
| `end-reason` | text, up to 256 characters | released, expired, declined, removed or reassigned. |
| `renewals` | counter | How many times it was renewed. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ipv6/dhcp-server/lease-history` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/ipv6/dhcp-server/lease-history/{selector}` | Read one row, selected by its `name`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ipv6/dhcp-server/lease-history/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.


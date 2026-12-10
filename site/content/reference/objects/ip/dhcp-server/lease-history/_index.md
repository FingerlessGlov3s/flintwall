---
title: "DHCP server lease history"
description: "One row per binding: who had which address, from when to when."
object: "/ip/dhcp-server/lease-history"
generated: true
---

Path: `/ip/dhcp-server/lease-history`

One row per binding: who had which address, from when to when. Kept on the state dataset, under the session-history limit. Filter with ?address=, ?mac-address=, ?at= for who had it then.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `address` | address | The address. |
| `mac-address` | MAC address | The client's MAC. |
| `client-id` | text, up to 256 characters | Option 61. |
| `host-name` | text, up to 256 characters | What the client sent. |
| `server` | text, up to 256 characters | Which server. |
| `start` | text, up to 256 characters | When it was first bound. |
| `end` | text, up to 256 characters | When it ended, or empty while it lasts. |
| `end-reason` | text, up to 256 characters | released, expired, declined, removed, or reassigned. |
| `renewals` | counter | How many times it was renewed. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dhcp-server/lease-history` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/ip/dhcp-server/lease-history/{selector}` | Read one row, selected by its `name`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/dhcp-server/lease-history/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.


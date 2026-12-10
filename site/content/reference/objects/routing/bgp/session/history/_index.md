---
title: "BGP session history"
description: "One row per period in which a session was established, kept on the state dataset so it survives a reboot."
object: "/routing/bgp/session/history"
generated: true
---

Path: `/routing/bgp/session/history`

One row per period in which a session was established, kept on the state dataset so it survives a reboot.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `peer` | text, up to 256 characters | The peer's name. |
| `start` | text, up to 256 characters | When the session became established. |
| `end` | text, up to 256 characters | When the session ended. Empty while it is still up. |
| `duration` | timespan | How long the session lasted. |
| `end-reason` | text, up to 256 characters | What ended the session. |
| `notification-code` | text, up to 256 characters | The code of the notification that ended it, by name. |
| `notification-subcode` | text, up to 256 characters | The subcode of the notification that ended it, by name. |
| `shutdown-message` | text, up to 256 characters | The text sent with a shutdown notification (RFC 9003), if any. |
| `down-before` | text, up to 256 characters | How long the session was down before this period began. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/bgp/session/history` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/routing/bgp/session/history/{selector}` | Read one row, selected by its `name`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/bgp/session/history/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.


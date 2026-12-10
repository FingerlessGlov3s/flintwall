---
title: "Alarm history"
description: "Alarms raised, cleared, changed in severity and acknowledged, newest first."
object: "/system/health/history"
generated: true
---

Path: `/system/health/history`

Alarms raised, cleared, changed in severity and acknowledged, newest first. Read from the audit log. Filter with since (a time) and kind.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `time` | text, up to 64 characters | When it happened, UTC. |
| `kind` | text, up to 256 characters | The alarm's id: its kind, and what it is about after a colon where there is one. |
| `event` | one of raised, cleared, severity, acknowledged, unacknowledged | What happened. |
| `severity` | text, up to 32 characters | Its severity then. For a change, the new one. |
| `detail` | text, up to 4096 characters | The cause at the time, or the comment of an acknowledgement. |
| `user` | text, up to 64 characters | Who, for an acknowledgement. The box itself otherwise. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/health/history` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/system/health/history/{selector}` | Read one row, selected by its `name`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/health/history/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.


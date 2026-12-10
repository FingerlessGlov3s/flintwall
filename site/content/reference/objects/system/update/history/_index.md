---
title: "Update history"
description: "Every update attempt, the last 50, from the trial records kept on the state dataset."
object: "/system/update/history"
generated: true
---

Path: `/system/update/history`

Every update attempt, the last 50, from the trial records kept on the state dataset. Filter with ?result=.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `id` | text, up to 4096 characters | The trial's id, which the logs also carry. |
| `time` | text, up to 4096 characters | When the update was armed, UTC. |
| `from` | text, up to 4096 characters | The version the box was on before. |
| `to` | text, up to 4096 characters | The version the update installed or tried to install. |
| `by` | text, up to 4096 characters | Who started the update. |
| `how` | text, up to 4096 characters | index, file, upload, sftp, usb, activate or retry. |
| `source` | text, up to 4096 characters | Where the release came from: the staged file's name, or the mirror. |
| `preflight` | list of text, up to 1024 characters | What preflight said when it was prepared, a line a check, with a warning that was acknowledged marked. |
| `result` | text, up to 4096 characters | committed, failed, reverted or cancelled, or empty while it runs. |
| `reason` | text, up to 4096 characters | Why it failed or reverted. |
| `stage-reached` | text, up to 4096 characters | The last stage reached: preparing or backup for an attempt that never armed, then armed, rebooting, os-reached, watchdog-open, modules-sealed, checking, core-checks-passed, all-checks-passed, awaiting-keep or committing. |
| `checks` | list of text, up to 1024 characters | The last result of each health check made during the trial. |
| `downtime` | text, up to 4096 characters | How long forwarding was down: from the reboot until the box forwarded again. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/update/history` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/system/update/history/{selector}` | Read one row, selected by its `name`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/update/history/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.


---
title: "System log"
description: "What happened, and when: every memory and disk action's lines, newest last, searchable by time, topic, severity, object, event and text."
object: "/log"
generated: true
---

Path: `/log`

What happened, and when: every memory and disk action's lines, newest last, searchable by time, topic, severity, object, event and text. Read from flintwall-logd, so it's there with the core restarted, and a disk action's lines survive a reboot. A container's output (topic container) can hold the secrets the box passes in, so it is read with backup-secrets only: without it those lines are left out, and the answer says how many.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `time` | text, up to 64 characters | When it was logged, UTC. |
| `topic` | text, up to 32 characters | The topic the line belongs to, such as firewall or system, which the /system/logging/rule rows use to choose where it goes. |
| `severity` | one of emerg, alert, crit, err, warning, notice, info, debug | How serious it is, as a syslog level, from emergency down to debug. |
| `object` | text, up to 256 characters | The interface, peer, rule or other object the line is about. Empty when it isn't about one. |
| `event` | text, up to 64 characters | A stable name for what happened, such as session-down, which stays the same when the wording of the message changes. |
| `message` | text, up to 8192 characters | The line's text, as written. |
| `fields` | text, up to 8192 characters | Extra details the event carries, as key=value pairs, such as the interface or address involved. |
| `program` | text, up to 64 characters | What sent it: a daemon's syslog tag, kernel, or flintwalld (the Flintwall core). |
| `pid` | id | The process id the sender gave. Left out when it gave none. |
| `uid` | id | The sender's real user number, read from the socket's credentials, so a program's own tag can't forge it. Left out when unknown. |
| `source` | one of syslog, kernel, nflog, core, logd | How the line reached the log: syslog (a daemon), kernel (the kernel log), nflog (a firewall rule's packet log), core (the Flintwall core) or logd (the log service itself). |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/log` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/log/{selector}` | Read one row, selected by its `name`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/log/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.


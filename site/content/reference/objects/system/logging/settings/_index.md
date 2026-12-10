---
title: "Logging settings"
description: "Box-wide logging: what the built-in rules do, how long logs are kept, and what goes in each remote message."
object: "/system/logging/settings"
generated: true
---

Path: `/system/logging/settings`

Box-wide logging: what the built-in rules do, how long logs are kept, and what goes in each remote message. flintwall-logd keeps the last of these it was given, and works by them with the core stopped.

There is exactly one of these, and it always exists.

## Fields

### Logging {#group-logging}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `default-rules` | yes or no | `true` | live | The built-in actions memory, firewall and disk, with rules sending everything but the firewall and connections to memory and disk, and the firewall to its own memory. An action of your own with one of those names replaces the built-in one. |
| `retention` | duration, 1h to 3650d | `30d` | live | Rotated disk files older than this are removed. The file being written never is. |
| `session-history` | int, 10 to 100000 | `1000` | live | Sessions kept per PPPoE or L2TP client. |
| `hostname` | text, up to 253 characters |  | live | The host name in each remote message. Empty is /system/identity's name. |
| `timestamp-precision` | one of seconds, milliseconds, microseconds | `milliseconds` | live | How finely RFC 5424 and GELF give the time. RFC 3164 and CEF's header have whole seconds. |
| `kernel-messages` | yes or no | `true` | live | Read the kernel's log, under topic system. The firewall's lines with log-target=kernel come in either way. |
| `src-address` | text, up to 64 characters |  | live | The source address for remote actions that don't set their own: an address of this box, or an interface's name, whose address of the collector's family it follows. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `logd` | one of running, not-answering | Whether flintwall-logd answers. Can be used as a trigger condition. |
| `config-revision` | gauge | The commit whose logging config logd is running. 0 is logd's own defaults. |
| `config-in-sync` | yes or no | Whether logd runs the config the running revision makes. |
| `nflog-group` | gauge | The firewall's NFLOG group logd reads, -1 for none. |
| `received-syslog` | counter | Datagrams read from /dev/log. |
| `received-kernel` | counter | Records read from /dev/kmsg. |
| `received-nflog` | counter | Firewall lines read from NFLOG. |
| `received-core` | counter | Messages the core sent. |
| `dropped-syslog-socket` | counter | Datagrams from /dev/log dropped because logd was behind. A writer is never held up instead. Can be used as a trigger condition. |
| `dropped-kernel` | counter | Kernel records lost: the kernel's ring moved past them before they were read, or logd was behind. Can be used as a trigger condition. |
| `dropped-nflog` | counter | Firewall lines lost, counted from the gap in NFLOG's sequence numbers. Can be used as a trigger condition. |
| `dropped-core` | counter | The core's own messages dropped while logd wasn't taking them. Can be used as a trigger condition. |
| `unmatched` | counter | Messages no enabled rule sent anywhere. |
| `dropped-no-action` | counter | Deliveries lost because the action they were owed to was being replaced by a configuration change and the lines held for it while it was reopened had passed their limit. A message counts once for each action it was owed to, so the total can be more than the messages. Lines held for a replaced action are delivered to the new one, in order, and are not counted. Can be used as a trigger condition. |
| `requests-refused` | counter | Requests to logd's sockets refused unserved: over a limit (16 MiB a line, 10,000 entries, nesting 64 deep), unreadable, or from a sender who may not make them. A refused submit's messages are lost. Can be used as a trigger condition. |
| `syslog-truncated` | counter | Datagrams from /dev/log longer than logd reads (256 KiB), cut by the kernel. They are kept, cut and marked, not dropped. Can be used as a trigger condition. |
| `sequence-write-errors` | counter | Reservations of logd's sequence numbers (entry ids, and what remote actions number their records with) that could not be written to the state dataset, because it is full or read-only. Numbers given out since could be given again after a crash, and a collector would see them twice. Can be used as a trigger condition. |
| `read-replies-cut` | counter | Log reads whose reply was cut off because the reader hadn't taken it 10 s after it began: a disk search's turn is held while its reply is written, so a stalled reader can't keep it. |
| `searches-refused` | counter | Log searches of disk actions refused because another had run for 5 s while they waited: one runs at a time. |
| `search-lines-skipped` | counter | Lines in disk actions' files over 16 MiB, skipped by searches, which read a line at a time. Each search counts what it skipped. |
| `worker-restarts` | counter | Times logd's worker, which reads and routes every message, stopped and was started again since the service started. What it held in memory and had not written was lost each time. An alarm for ten minutes after each. Can be used as a trigger condition. |
| `worker-memory-limit` | gauge | The most memory, in bytes of address space, logd's worker may map: half the box's memory, at least 1 GiB, set when the service starts and not a setting. A worker that passes it stops (aborted) and loses what its queues held, so a configuration whose remote queues and memory actions could hold more than this is too large for the box. Can be used as a trigger condition. |
| `worker-last-exit` | text, up to 256 characters | How the worker last stopped, as exit status or signal. A bad system call is its system call filter stopping a call it never makes; aborted is most often an allocation past its memory limit, half the box's memory. Empty when it never stopped. |
| `search-priority` | text, up to 1024 characters | What the last log search ran at: idle (SCHED_IDLE, and idle I/O priority), or what was refused and why. Empty before the first search. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/logging/settings` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/logging/settings` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/logging/settings` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/logging/settings/status` | Read the live status. |

### Changing a row

`PATCH /rest/system/logging/settings` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "hostname": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


---
title: "Audit log"
description: "Who changed what."
object: "/system/logging/audit"
generated: true
---

Path: `/system/logging/audit`

Who changed what. The log has its own store and no logging rule can turn it off. Each record carries the hash of the one before, so a removed or changed record is detectable; that shows tampering and does not prevent it, so a copy sent off the box by forward-action is the protection against root on the box rewriting the whole file. Old records are removed a segment at a time, on the record.

There is exactly one of these, and it always exists.

## Fields

### Keeping {#group-keeping}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `retention` | duration, 1d to 3650d | `365d` | live | Segments whose newest record is older than this are removed. The removal is itself recorded. |
| `max-size` | size, 1048576 to 1099511627776 bytes | `104857600` | live | When the log is larger than this, the oldest segments are removed even if retention would keep them, on the record, and the audit-pruned-early alarm is raised. The record being written is never removed. |
| `forward-action` | text, up to 64 characters, or one of none | `none` | live | The name of a remote logging action that each record is sent to as it is written, as one message holding the record as JSON with its seq and hash, so a collector can check the chain. none sends nothing. After an outage the box resends from the last record the collector was sent. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `entries` | gauge | Records kept. |
| `first-seq` | gauge | The number of the oldest record kept. |
| `last-seq` | gauge | The number of the newest record. |
| `size` | gauge | Bytes on disk. |
| `oldest` | text, up to 64 characters | When the oldest record kept was written. |
| `chain` | text, up to 256 characters | ok, or where the chain first breaks. Checked every few hours and on a verify. |
| `last-verified` | time | When the chain was last checked. |
| `forwarded-seq` | gauge | The number of the newest record sent to the forward-action. |
| `forward-state` | one of off, current, behind, unreachable | Whether forwarding is keeping up. |

## Actions

### `verify` {#action-verify}

Checks the hash chain from the start of the kept log and says where it first breaks.

### `print` {#action-print}

Lists records, newest last. Narrow it with the arguments; they combine.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `user` | text, up to 64 characters |  | live | Only this user's. |
| `event` | text, up to 64 characters |  | live | Only this event, or a family of them: commit matches commit.applied. |
| `path` | text, up to 256 characters |  | live | Only records about this path or under it. |
| `result` | one of success, denied, failed, started |  | live | Only this result. |
| `via` | one of console, ssh, web, api, cli, addon, system |  | live | Only this channel. |
| `from` | text, up to 40 characters |  | live | Only records from this time on (RFC 3339 or a date). |
| `to` | text, up to 40 characters |  | live | Only records before this time. |
| `after` | int, 0 to 4611686018427387904 |  | live | Only records numbered above this. |
| `limit` | int, 1 to 10000 | `200` | live | At most this many. |

### `export` {#action-export}

Returns the records in a time range as JSON lines, for an auditor. Needs read on this path.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `user` | text, up to 64 characters |  | live | Only this user's. |
| `event` | text, up to 64 characters |  | live | Only this event, or a family of them: commit matches commit.applied. |
| `path` | text, up to 256 characters |  | live | Only records about this path or under it. |
| `result` | one of success, denied, failed, started |  | live | Only this result. |
| `via` | one of console, ssh, web, api, cli, addon, system |  | live | Only this channel. |
| `from` | text, up to 40 characters |  | live | From this time (RFC 3339 or a date). |
| `to` | text, up to 40 characters |  | live | Before this time. |
| `after` | int, 0 to 4611686018427387904 |  | live | Only records numbered above this, which is where a cut export continues. |
| `limit` | int, 1 to 10000 |  | live | At most this many records. Unset is every record in range, up to the size one export holds. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-AUDIT-1` | must be a remote action: a copy kept on this box protects nothing |
| `W-AUDIT-1` | nothing is sent off the box, so a chain kept only here can't survive someone with root on it |
| `W-AUDIT-2` | this action sends over UDP, which has no delivery: a record can be lost in transit without either side knowing. Use tcp or tls |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/logging/audit` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/logging/audit` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/logging/audit` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/logging/audit/status` | Read the live status. |
| `POST` | `/rest/system/logging/audit/action/verify` | Run `verify`. |
| `POST` | `/rest/system/logging/audit/action/print` | Run `print`. |
| `POST` | `/rest/system/logging/audit/action/export` | Run `export`. |

### Changing a row

`PATCH /rest/system/logging/audit` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "max-size": 1048576
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `verify` {#rest-action-verify}

Takes no arguments: send no body, or `{}`.

#### `print` {#rest-action-print}

Every argument is optional; one is shown.

```json
{
  "user": "example"
}
```

#### `export` {#rest-action-export}

Every argument is optional; one is shown.

```json
{
  "user": "example"
}
```


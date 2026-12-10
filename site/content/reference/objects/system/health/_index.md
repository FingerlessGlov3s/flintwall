---
title: "Health"
description: "The alarms the box has now, worst first."
object: "/system/health"
generated: true
---

Path: `/system/health`

The alarms the box has now, worst first. An acknowledged alarm stays listed but is left out of the counts, the login summary and the top bar.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `id` | text, up to 256 characters | The alarm's kind, with the name of the thing it is about after a colon where there is one. |
| `severity` | one of info, warning, error, critical | How serious it is. An alarm that did not say reads as its kind's declared severity, else warning. |
| `cause` | text, up to 4096 characters | What is wrong, as the part of the box that raised it put it. It moves as the reading moves. |
| `since` | time | When it was raised. It stays while the alarm does. |
| `changed` | text, up to 64 characters | When its cause or severity last moved. |
| `object` | text, up to 256 characters | The path of what it is about, where there is one. |
| `link` | text, up to 512 characters | The object and row the alarm is about, so a screen can link to it. |
| `source` | text, up to 32 characters | The part of the box that raises it, such as disk, clock or certificate. |
| `help` | text, up to 1024 characters | What the alarm means and what to do. |
| `acknowledged` | yes or no | Whether an operator has acknowledged it. |
| `acknowledged-by` | text, up to 64 characters | The user who acknowledged it. |
| `acknowledged-at` | time | When it was acknowledged, UTC. |
| `comment` | text, up to 512 characters | The reason given when it was acknowledged. |
| `not-read-since` | text, up to 64 characters | Set when the part of the box that raises this alarm could not be read: the alarm is kept as it was, and this is when it was last read. |

## Actions

### `acknowledge` {#action-acknowledge}

Mutes one alarm until it clears or becomes more serious than it was. It stays listed, with who and why, and is left out of the counts. Audited.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `id` | text, up to 256 characters |  | live | **required** The alarm's id, as listed. |
| `comment` | text, up to 512 characters |  | live | Why it is being acknowledged. |

### `unacknowledge` {#action-unacknowledge}

Undoes an acknowledgement: the alarm counts again. Audited.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `id` | text, up to 256 characters |  | live | **required** The alarm's id, as listed. |

### `support-bundle` {#action-support-bundle}

Collects the config (secrets as references only), every object's status, the alarms and their history, the audit log, the logs except the connection log, and the kernel's account of disks, network and clock, into one compressed file for a bug report. Needs read on every path. Never holds a secret, a password hash, a second-factor seed, a key, the connection log or the IP database.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `deliver` | one of file, inline | `file` | live | file leaves the bundle on the box and returns it as a file to fetch, with its path. inline is accepted and means the same; from the command line, with output that is not a terminal, the bundle itself is written to it. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-HEALTH-1` | no alarm {id} is raised |
| `E-HEALTH-2` | A sensor override whose `warn` is not below its `crit`. |
| `E-HEALTH-3` | `support-bundle` by a user without read on every path. |
| `E-HEALTH-4` | (retired, and not shown: the bundle is always a file to fetch, and `deliver=inline` is accepted and means the same, so there is no size to refuse at.) `support-bundle deliver=inline` over 32 MiB. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/health` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/system/health/{selector}` | Read one row, selected by its `name`. |
| `POST` | `/rest/system/health/{selector}/action/acknowledge` | Run `acknowledge`. |
| `POST` | `/rest/system/health/{selector}/action/unacknowledge` | Run `unacknowledge`. |
| `POST` | `/rest/system/health/{selector}/action/support-bundle` | Run `support-bundle`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/health/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `acknowledge` {#rest-action-acknowledge}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "id": "example"
}
```

#### `unacknowledge` {#rest-action-unacknowledge}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "id": "example"
}
```

#### `support-bundle` {#rest-action-support-bundle}

Every argument is optional; one is shown.

```json
{
  "deliver": "file"
}
```


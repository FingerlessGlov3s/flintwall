---
title: "Triggers"
description: "Watches status values and acts when they change: holds objects enabled or disabled while active, and sends a webhook, a log line, an alarm, an addon event or a connection kill on each change."
object: "/system/trigger"
generated: true
---

Path: `/system/trigger`

Watches status values and acts when they change: holds objects enabled or disabled while active, and sends a webhook, a log line, an alarm, an addon event or a connection kill on each change. Firing makes no commit. Whoever changes when a trigger with a hold or kill acts (its disabled, match or timing, its conditions, or which trigger an action belongs to), or fires a kill, needs what the hold or kill needs directly: write on the held object, or commit and write on /firewall/connection.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | A disabled trigger holds nothing, so the objects it held return to their config value. |
| `name` | text, up to 32 characters |  | live | **required** The trigger's name, which its conditions and actions refer to. |
| `match` | one of any, all | `any` | live | any: the trigger is active when at least one of its conditions is true. all: only when every condition is true. |
| `comment` | text, up to 255 characters |  | live | A note for operators. Has no effect. |

### Timing {#group-timing}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `activate-after` | duration, 0s to 1h | `0s` | live | The conditions must stay true this long before the trigger activates, to ignore brief blips. 0s activates at once. |
| `clear-after` | duration, 0s to 1h | `30s` | live | The conditions must stay false this long before the trigger clears, so a flapping value does not toggle it. |
| `boot-grace` | duration, 0s to 30m | `1m` | live | For this long after the control plane starts the conditions count as unknown, and objects the trigger held stay as they were, so a reboot does not cause a false change. |
| `fire-at-boot` | yes or no | `false` | live | Run the on-activate actions if the conditions are already true when boot-grace ends. Off treats that as no change. |
| `max-changes-per-hour` | int, 1 to 3600 | `20` | live | The most state changes allowed in an hour. Above this the trigger stops changing state (held-by-limit) and raises an alarm. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | The trigger's state: clear, active, pending-activate (waiting out activate-after), pending-clear (waiting out clear-after), unknown (within boot-grace) or held-by-limit (over max-changes-per-hour). |
| `since` | time | When the trigger entered its current state. |
| `matched-conditions` | text, up to 4096 characters | Which conditions are true now. |
| `unread-conditions` | text, up to 4096 characters | Conditions whose value could not be read, did not fit its type or is not known now, with why. Such a condition keeps the answer it had, so the trigger holds its state; it is not read as absent. Empty when every value was read. |
| `last-activated` | time | When the trigger last became active. Kept across restarts. |
| `last-cleared` | time | When the trigger last cleared. Kept across restarts. |
| `changes-last-hour` | text, up to 4096 characters | State changes in the last hour. |
| `objects-held` | text, up to 4096 characters | The objects the trigger holds now and how (enabled or disabled), which override their configured value while it is active. |
| `queued-deliveries` | text, up to 4096 characters | Webhooks waiting to be sent. |

## Actions

### `test` {#action-test}

Evaluate the conditions now and show what the trigger would do, without doing it. A condition's reading is shown only where you may read the object it watches, and is withheld otherwise.

### `fire` {#action-fire}

Run one of its one-shot actions now, for real, such as to check a webhook. It does not change the trigger's state.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `action` | text, up to 64 characters |  | live | **required** The id of the /system/trigger/action row to run. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/trigger` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/trigger` | Stage a new row. |
| `GET` | `/rest/system/trigger/{selector}` | Read one row. |
| `PATCH` | `/rest/system/trigger/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/trigger/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/trigger/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/trigger/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/system/trigger/{selector}/action/test` | Run `test`. |
| `POST` | `/rest/system/trigger/{selector}/action/fire` | Run `fire`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/trigger/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/system/trigger/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/trigger` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/trigger/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `test` {#rest-action-test}

Takes no arguments: send no body, or `{}`.

#### `fire` {#rest-action-fire}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "action": "example"
}
```


---
title: "Reboot"
description: "Reboots or shuts the box down."
object: "/system/reboot"
generated: true
---

Path: `/system/reboot`

Reboots or shuts the box down. Needs the reboot permission. While a commit waits for /confirm it's refused unless force, as either reverts that commit.

There is exactly one of these, and it always exists.

## Actions

### `reboot` {#action-reboot}

Reboots. The CLI asks first on a terminal.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `force` | yes or no | `false` | live | Even with a commit waiting for /confirm, which the reboot then reverts. |

### `shutdown` {#action-shutdown}

Powers off, with the same checks.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `force` | yes or no | `false` | live | Even with a commit waiting for /confirm, which the next boot then reverts. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/reboot` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/reboot` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/reboot` | Stage a whole-form save: fields left out go back to their defaults. |
| `POST` | `/rest/system/reboot/action/reboot` | Run `reboot`. |
| `POST` | `/rest/system/reboot/action/shutdown` | Run `shutdown`. |

### Changing a row

`PATCH /rest/system/reboot` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `reboot` {#rest-action-reboot}

Every argument is optional; one is shown.

```json
{
  "force": true
}
```

#### `shutdown` {#rest-action-shutdown}

Every argument is optional; one is shown.

```json
{
  "force": true
}
```


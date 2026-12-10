---
title: "Shell"
description: "A root bash on the box, for debugging."
object: "/system/shell"
generated: true
---

Path: `/system/shell`

A root bash on the box, for debugging. Needs the shell permission, which is root. Each session is audited, listed, and ends with the CLI session that started it.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `idle-timeout` | duration, 1m to 1d, or one of unlimited | `15m` | live | The shell's TMOUT: how long it waits at a prompt before it exits. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `active-sessions` | list of text, up to 256 characters | Who, from where, since when, and the CLI session it belongs to. |

## Actions

### `command` {#action-command}

Runs one command as the shell would, with no terminal, and returns its output and exit status.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `command` | text, up to 4096 characters |  | live | **required** The command line, for bash -c. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/shell` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/shell` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/shell` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/shell/status` | Read the live status. |
| `POST` | `/rest/system/shell/action/command` | Run `command`. |

### Changing a row

`PATCH /rest/system/shell` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `command` {#rest-action-command}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "command": "example"
}
```


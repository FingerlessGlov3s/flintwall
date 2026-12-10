---
title: "Container environment"
description: "Environment variables for one container."
object: "/container/env"
generated: true
---

Path: `/container/env`

Environment variables for one container. A secret is write-only and never a value in config.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `container` | reference to `/container` |  | restart | **required** The container this variable is set for. |
| `name` | text, up to 128 characters |  | restart | **required** The variable's name, as the program sees it. |
| `value` | text, up to 32768 characters |  | restart | A value that isn't secret. Shown in reads, exports and the commit log. |
| `secret` | secret |  | restart | Write-only. Config and the commit log hold only its reference. A secret: shown as a reference, never as its value. |
| `delivery` | one of file, env | `file` | restart | For secret: file is /run/secrets/\<name> on a private tmpfs with \<name>_FILE in the environment. env puts it in the environment, where /proc and child processes can read it. |
| `not-secret` | yes or no | `false` | live | This value isn't a secret, whatever its name says. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `secret-is-set` | text, up to 65536 characters | Whether a secret value is stored. The value itself is never shown. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/container/env` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/container/env` | Stage a new row. |
| `GET` | `/rest/container/env/{selector}` | Read one row. |
| `PATCH` | `/rest/container/env/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/container/env/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/container/env/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/container/env/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/container/env/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/container/env` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "container": "example",
  "name": "APP_MODE"
}
```

`container` names a row of `/container`, by its key, or its id.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/container/env/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "value": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


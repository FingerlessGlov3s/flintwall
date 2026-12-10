---
title: "Secrets"
description: "Named secrets that settings refer to, such as a container's environment value or a registry password."
object: "/system/secret"
generated: true
---

Path: `/system/secret`

Named secrets that settings refer to, such as a container's environment value or a registry password. A secret field takes secret-name:\<name> instead of a value. The value is write-only: reads say only that it is set, and a configuration, its history and an export without secrets hold the name, never the value. A secret may be used only by fields under one of its usable-by prefixes.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 64 characters |  | live | **required** What fields refer to. It can't be changed while any field refers to it. |
| `value` | secret |  | live | **required** Write-only, stored encrypted. auto makes 32 random bytes as base64url and shows them once, on the reply to the write. A secret: shown as a reference, never as its value. |
| `usable-by` | list of text, up to 256 characters, no repeats, at most 32 |  | live | **required** The path prefixes whose fields may use this secret, such as /container. A field outside them is refused. There is no default: a secret that any field could use could be sent anywhere. |
| `comment` | text, up to 256 characters |  | live | What it is for. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `is-set` | yes or no | Whether a value is stored. |
| `last-changed` | time | When the value was last written. |
| `referenced-by` | text, up to 2048 characters | The fields in the running configuration that use it: path, row and field. |
| `readable` | yes or no | Whether the master key opens the value now. When not, fields using it cannot be applied. |
| `held-by-history` | gauge | Retained revisions that name an older value of this secret, which keeps that value from being collected. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-SECRET-1` | A stored secret's reference is taken only by the field it was written for: the value of that field on that path in the running configuration, a retained revision, or the writer's own candidates. Row copy, re-import of this box's export and undoing an edit stay inside that set. |
| `E-SECRET-2` | secret {name} is still used by {fields}: change those fields first |
| `E-SECRET-3` | secret {name} may not be used by fields of {path}: its usable-by does not cover it |
| `E-SECRET-4` | secret {name} can't be read now, so it can't be used or checked |
| `E-SECRET-5` | secret {name} is not a valid value for {field}: {why} |
| `E-SECRET-6` | a password is stored hashed, and never takes a named secret: give the password itself |
| `E-SECRET-7` | secret {name} is used by {field}, and its new value can't go there: holds {what}, which the routing daemon's configuration can't carry: choose another value |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/secret` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/secret` | Stage a new row. |
| `GET` | `/rest/system/secret/{selector}` | Read one row. |
| `PATCH` | `/rest/system/secret/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/secret/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/secret/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/secret/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/secret/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/system/secret/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/secret` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "value": "secret:00000000000000000000000000",
  "usable-by": ["/container"]
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/secret/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


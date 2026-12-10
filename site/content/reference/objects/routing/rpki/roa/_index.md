---
title: "Static ROAs"
description: "A local exception to what the caches say: this prefix, up to this length, may be originated by this AS."
object: "/routing/rpki/roa"
generated: true
---

Path: `/routing/rpki/roa`

A local exception to what the caches say: this prefix, up to this length, may be originated by this AS.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `prefix` | prefix |  | live | **required** The prefix the ROA covers. |
| `max-length` | int, 0 to 128 |  | live | The longest prefix length allowed. The prefix's own length when unset. |
| `as` | int, 1 to 4294967295 |  | live | **required** The AS number allowed to originate it. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/rpki/roa` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/routing/rpki/roa` | Stage a new row. |
| `GET` | `/rest/routing/rpki/roa/{selector}` | Read one row. |
| `PATCH` | `/rest/routing/rpki/roa/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/rpki/roa/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/routing/rpki/roa/{selector}` | Stage removing the row. It is refused while another row refers to it. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/rpki/roa/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/routing/rpki/roa` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "prefix": "2001:db8::/32",
  "as": 1
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/routing/rpki/roa/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


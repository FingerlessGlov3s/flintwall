---
title: "Community lists"
description: "A named set of standard, large and extended communities, used by match-community-list and remove-community-list."
object: "/routing/community-list"
generated: true
---

Path: `/routing/community-list`

A named set of standard, large and extended communities, used by match-community-list and remove-community-list.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 64 characters |  | live | **required** The name filter rows use to refer to this list. |
| `communities` | list of text, up to 32 characters, at most 4096 |  | live | Standard communities as a:b, with * in either half for any. Well-known names are also accepted: no-export, no-advertise, no-export-subconfed, no-peer, blackhole and graceful-shutdown. |
| `large-communities` | list of text, up to 40 characters, at most 4096 |  | live | Large communities as a:b:c, with * for any part. |
| `ext-communities` | list of text, up to 64 characters, at most 4096 |  | live | Extended communities as kind:a:b, where kind is rt, ro or generic, a is an AS or IPv4 address, and b is a number or *. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `used-by` | list of text, up to 256 characters, at most 4096 | The filter chains that use this list. |
| `bird-name` | text, up to 256 characters | The names of the defined sets in the generated BIRD config. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/community-list` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/routing/community-list` | Stage a new row. |
| `GET` | `/rest/routing/community-list/{selector}` | Read one row. |
| `PATCH` | `/rest/routing/community-list/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/community-list/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/routing/community-list/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/routing/community-list/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/community-list/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/routing/community-list/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/routing/community-list` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/routing/community-list/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


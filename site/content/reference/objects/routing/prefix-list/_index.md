---
title: "Prefix lists"
description: "A named set of prefixes, each with optional lengths, for filter rows to match with match-prefix-list."
object: "/routing/prefix-list"
generated: true
---

Path: `/routing/prefix-list`

A named set of prefixes, each with optional lengths, for filter rows to match with match-prefix-list. Compiled to a BIRD define per family.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 64 characters |  | live | **required** The name filter rows use to refer to this list. |
| `prefixes` | list of text, up to 64 characters, at most 200000 |  | live | Each a prefix, with {low,high} for lengths in range, + for it and everything longer, - for it and everything shorter. |
| `alias` | text, up to 64 characters |  | live | A firewall alias of type network, url-import or url-refresh whose prefixes are part of this list too. A URL alias refreshes with a soft reconfigure and needs no commit. |
| `alias-lengths` | text, up to 9 characters |  | live | The lengths allowed for the alias's IPv4 prefixes, written as for prefixes (+, - or {low,high}). Exact lengths when unset. The alias's entries are used as written, not merged: two adjacent /25s stay two prefixes. A fetched entry that does not fit the lengths is left out of the list and an alarm says how many. |
| `alias-lengths-ipv6` | text, up to 9 characters |  | live | The lengths allowed for the alias's IPv6 prefixes, written as for prefixes (+, - or {low,high}). Exact lengths when unset. Entries are used as written and a fetched entry that does not fit is left out, as for alias-lengths. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `count-ipv4` | gauge | IPv4 entries, including the alias's. |
| `count-ipv6` | gauge | IPv6 entries, including the alias's. |
| `entries-left-out` | gauge | Fetched alias entries that don't fit the alias lengths and are left out of the list. The alarm says so too. |
| `used-by` | list of text, up to 256 characters, at most 4096 | The filter chains that use this list. |
| `bird-name` | text, up to 256 characters | The name of the defined set in the generated BIRD config, with _4 or _6 for the family. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/prefix-list` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/routing/prefix-list` | Stage a new row. |
| `GET` | `/rest/routing/prefix-list/{selector}` | Read one row. |
| `PATCH` | `/rest/routing/prefix-list/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/prefix-list/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/routing/prefix-list/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/routing/prefix-list/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/prefix-list/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/routing/prefix-list/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/routing/prefix-list` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/routing/prefix-list/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "alias": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


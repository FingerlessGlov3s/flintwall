---
title: "Address pools"
description: "A named set of IPv4 ranges a DHCP server hands out."
object: "/ip/pool"
generated: true
---

Path: `/ip/pool`

A named set of IPv4 ranges a DHCP server hands out.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 63 characters |  | live | **required** What a DHCP server's address-pool calls it. |
| `ranges` | list of text, up to 64 characters, at most 64 |  | live | **required** Ranges or prefixes, such as 192.0.2.100-192.0.2.199. |
| `classes` | list of text, up to 63 characters, no repeats, at most 16 |  | live | Only clients in one of these classes get its addresses. Empty is everyone the server serves. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `total` | gauge | Addresses in the pool. |
| `used` | gauge | Of those, how many are assigned, from Kea's pool statistics. |
| `available` | gauge | Of those, how many are free. |
| `declined` | gauge | Addresses held for decline-probation after a client said they were in use. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/pool` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/pool` | Stage a new row. |
| `GET` | `/rest/ip/pool/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/pool/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/pool/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/pool/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ip/pool/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/pool/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/ip/pool/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ip/pool` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "ranges": ["192.0.2.100-192.0.2.199"]
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/pool/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


---
title: "OSPF keys"
description: "Extra OSPF keys beyond an interface's own auth-key, each with its own times, so keys can be changed without dropping adjacencies."
object: "/routing/ospf/auth-key"
generated: true
---

Path: `/routing/ospf/auth-key`

Extra OSPF keys beyond an interface's own auth-key, each with its own times, so keys can be changed without dropping adjacencies.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `interface` | reference to `/routing/ospf/interface` |  | flap | **required** The OSPF interface row the key is for. |
| `key-id` | int, 0 to 255 |  | flap | **required** The key's id, sent with each packet. |
| `key` | secret |  | flap | **required** The key itself. Stored as a secret. A secret: shown as a reference, never as its value. |
| `algorithm` | one of none, simple, keyed-md5, keyed-sha1, hmac-sha1, hmac-sha256, hmac-sha384, hmac-sha512 |  | flap | The authentication algorithm for this key. The interface's auth when unset. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Times {#group-times}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `generate-from` | text, up to 32 characters |  | flap | Send packets with this key from this time, in BIRD's date format. |
| `generate-to` | text, up to 32 characters |  | flap | Stop sending packets with this key at this time. |
| `accept-from` | text, up to 32 characters |  | flap | Accept packets signed with this key from this time. |
| `accept-to` | text, up to 32 characters |  | flap | Stop accepting packets signed with this key at this time. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/ospf/auth-key` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/routing/ospf/auth-key` | Stage a new row. |
| `GET` | `/rest/routing/ospf/auth-key/{selector}` | Read one row. |
| `PATCH` | `/rest/routing/ospf/auth-key/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/ospf/auth-key/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/routing/ospf/auth-key/{selector}` | Stage removing the row. It is refused while another row refers to it. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/ospf/auth-key/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/routing/ospf/auth-key` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "interface": "01JD3GA2K4M6P8R0T2V4X6Z8BC",
  "key-id": 0,
  "key": "secret:00000000000000000000000000"
}
```

`interface` names a row of `/routing/ospf/interface`, by its id.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/routing/ospf/auth-key/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


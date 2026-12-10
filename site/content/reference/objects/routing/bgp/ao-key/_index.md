---
title: "BGP TCP-AO keys"
description: "TCP-AO keys for a peer with authentication=ao."
object: "/routing/bgp/ao-key"
generated: true
---

Path: `/routing/bgp/ao-key`

TCP-AO keys for a peer with authentication=ao. Adding or deprecating a key reconfigures without a flap. To roll over, add the new key, then deprecate the old one on both sides.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `peer` | reference to `/routing/bgp/peer` |  | flap | **required** The BGP peer these keys protect, which must have authentication=ao. |
| `key-id` | int, 0 to 255 |  | live | The key's id, used for both sending and receiving. Instead of this, set send-id and recv-id when they differ. |
| `send-id` | int, 0 to 255 |  | live | The id this side puts on packets it sends. Use with recv-id instead of key-id. |
| `recv-id` | int, 0 to 255 |  | live | The id this side expects on packets it receives. Use with send-id instead of key-id. |
| `secret` | secret |  | live | **required** The shared key. Stored as a secret. A secret: shown as a reference, never as its value. |
| `algorithm` | one of hmac-md5, hmac-sha1, hmac-sha224, hmac-sha256, hmac-sha384, hmac-sha512, cmac-aes128 | `hmac-sha1` | live | The MAC algorithm, which the peer must also use for this key. |
| `preferred` | yes or no | `false` | live | Send with this key. Only one key of a peer should be preferred. |
| `deprecated` | yes or no | `false` | live | Keep accepting packets signed with this key but never send with it, as a step before removing it. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `current` | yes or no | The routing daemon is sending with this key now. |
| `rnext` | yes or no | The peer has asked this side to send with this key next. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/bgp/ao-key` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/routing/bgp/ao-key` | Stage a new row. |
| `GET` | `/rest/routing/bgp/ao-key/{selector}` | Read one row. |
| `PATCH` | `/rest/routing/bgp/ao-key/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/bgp/ao-key/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/routing/bgp/ao-key/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/routing/bgp/ao-key/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/bgp/ao-key/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/routing/bgp/ao-key` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "peer": "example",
  "secret": "secret:00000000000000000000000000"
}
```

`peer` names a row of `/routing/bgp/peer`, by its key, or its id.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/routing/bgp/ao-key/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


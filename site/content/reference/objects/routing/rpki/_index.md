---
title: "RPKI caches"
description: "An RTR cache that supplies validated route origins."
object: "/routing/rpki"
generated: true
---

Path: `/routing/rpki`

An RTR cache that supplies validated route origins. The validator itself runs elsewhere. Once one is configured, eBGP import rejects invalid routes unless rov is turned off.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 64 characters |  | live | **required** A name for the cache. |
| `remote` | address or name |  | flap | **required** The cache's address or host name. |
| `port` | int, 1 to 65535 | `323` | flap | The cache's TCP port. |
| `local-address` | address |  | flap | The source address used to reach the cache. Each box of an HA pair keeps its own. Stays on this box and isn't sent to an HA peer. |
| `min-version` | int, 0 to 2 |  | flap | The lowest RTR protocol version to use. |
| `max-version` | int, 0 to 2 |  | flap | The highest RTR protocol version to try. Version 2 carries ASPA. |
| `ignore-max-length` | yes or no | `false` | flap | Ignore each ROA's maximum length, as if it were 32 or 128, so any more specific route from the right AS is valid. |
| `vrf` | text, up to 32 characters | `main` | flap | The VRF this belongs to. Only main is accepted until VRFs exist; the generated config always says vrf default, so adding VRFs later changes only values. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Timers {#group-timers}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `refresh` | int, 1 to 86400 s | `3600` | flap | Seconds between queries for new data. |
| `refresh-keep` | yes or no | `false` | flap | Keep this refresh interval, whatever the cache asks for. |
| `retry` | int, 1 to 7200 s | `600` | flap | Seconds to wait before trying again after a failure. |
| `retry-keep` | yes or no | `false` | flap | Keep this retry interval, whatever the cache asks for. |
| `expire` | int, 600 to 172800 s | `7200` | flap | Seconds the data stays valid with no contact from the cache. After that every route is NotFound, which is accepted, so validation silently stops protecting. |
| `expire-keep` | yes or no | `false` | flap | Keep this expire time, whatever the cache asks for. |

### Transport {#group-transport}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `authentication` | one of none, md5 | `none` | flap | none, or md5 for a TCP-MD5 signature on the connection to the cache. SSH transport is not available. |
| `password` | secret |  | flap | The MD5 key. Stored as a secret. A secret: shown as a reference, never as its value. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | The protocol state: up, down, start, stop or flush, or not-running when the routing daemon has no such protocol. Can be used as a trigger condition. |
| `state-info` | text, up to 256 characters | The routing daemon's own note beside the state, such as Established. |
| `cache-state` | text, up to 256 characters | The state of the connection to the cache, such as Established, Sync-Start, Fast-Sync or Error. |
| `serial` | gauge | The serial number of the cache's data. |
| `last-update` | time | When data last arrived from the cache. |
| `roa-count-ipv4` | gauge | ROAs held for IPv4. |
| `roa-count-ipv6` | gauge | ROAs held for IPv6. |
| `expires-in` | timespan | How long until the data is dropped if the cache stays silent. |
| `last-error` | text, up to 256 characters | The last error the routing daemon reported for this cache. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/rpki` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/routing/rpki` | Stage a new row. |
| `GET` | `/rest/routing/rpki/{selector}` | Read one row. |
| `PATCH` | `/rest/routing/rpki/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/rpki/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/routing/rpki/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/routing/rpki/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/rpki/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/routing/rpki/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/routing/rpki` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "remote": "2001:db8::1"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/routing/rpki/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "vrf": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


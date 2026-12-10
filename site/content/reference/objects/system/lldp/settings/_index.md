---
title: "LLDP defaults"
description: "The defaults for ports with no row."
object: "/system/lldp/settings"
generated: true
---

Path: `/system/lldp/settings`

The defaults for ports with no row.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `default-mode` | one of no, rx-only, tx-only, tx-and-rx | `tx-and-rx` | live | For ports with no row and no zone on or above them. A port whose zones are all wan or vpn is off, and one with an internal or management zone follows this. |
| `system-name` | text, up to 255 characters |  | live | The System Name TLV. /system/identity's name when unset, so it follows a rename. Each box of a pair keeps its own. Stays on this box and isn't sent to an HA peer. |
| `tx-interval` | int, 5 to 3600 s | `30` | live | Seconds between frames, for ports with no row or no value in theirs. |
| `tx-hold` | int, 2 to 10 | `4` | live | TTL is tx-interval times this plus one second. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/lldp/settings` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/lldp/settings` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/lldp/settings` | Stage a whole-form save: fields left out go back to their defaults. |

### Changing a row

`PATCH /rest/system/lldp/settings` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "system-name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


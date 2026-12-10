---
title: "SNMP trap targets"
description: "Where notifications go."
object: "/system/snmp/trap-target"
generated: true
---

Path: `/system/snmp/trap-target`

Where notifications go. Each gets every kind /system/snmp traps names.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | restart | Keep the target, but send it nothing. |
| `address` | address |  | restart | **required** The address of the trap receiver, IPv4 or IPv6. |
| `port` | int, 1 to 65535 | `162` | restart | The receiver's port. |
| `user` | text, up to 64 characters |  | restart | **required** The /system/snmp/user whose version and keys, or community, the notifications are sent with. |
| `inform` | yes or no | `false` | restart | Send an inform, which the receiver acknowledges and the box resends until it does, rather than a trap sent once. |
| `src-address` | address |  | restart | The source address to send from: one of the box's own, of the target's family. Empty is the route's own. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `version` | text, up to 65536 characters | The named user's version. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/snmp/trap-target` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/snmp/trap-target` | Stage a new row. |
| `GET` | `/rest/system/snmp/trap-target/{selector}` | Read one row. |
| `PATCH` | `/rest/system/snmp/trap-target/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/snmp/trap-target/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/snmp/trap-target/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/snmp/trap-target/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/snmp/trap-target/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/system/snmp/trap-target` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "address": "2001:db8::1",
  "user": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/snmp/trap-target/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


---
title: "Trigger conditions"
description: "One status value of one object."
object: "/system/trigger/condition"
generated: true
---

Path: `/system/trigger/condition`

One status value of one object. Only fields the schema marks watchable can be watched.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `trigger` | reference to `/system/trigger` |  | live | **required** The trigger this condition belongs to. |
| `object` | text, up to 256 characters |  | live | **required** The object watched, as path and name, such as /interface/pppoe-client/wan0, or /ip/route or /ipv6/route (then dst-address and via-interface say which route). |
| `field` | text, up to 64 characters |  | live | The status field watched, which the schema must mark watchable. Empty is state, or status where the object has no state. |
| `comment` | text, up to 255 characters |  | live | A note for operators. Has no effect. |

### Match {#group-match}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `state` | text, up to 128 characters |  | live | The value to match, ! to negate, not case sensitive. absent matches an object that isn't there now, such as a PPP interface between sessions. |
| `above` | text, up to 32 characters |  | live | True when the field is above this number or duration. An absent object is false. Use instead of state. |
| `below` | text, up to 32 characters |  | live | True when the field is below this number or duration. Use instead of state. |
| `clear-above` | text, up to 32 characters |  | live | Once true through above, false only at or below this, so a value near the line doesn't flap it. Empty is above. |
| `clear-below` | text, up to 32 characters |  | live | Once true through below, false only at or above this. Empty is below. |

### Route {#group-route}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `dst-address` | prefix |  | live | For object /ip/route or /ipv6/route: the destination prefix whose active route is watched, of that table's family. |
| `routing-table` | text, up to 64 characters | `main` | live | For object /ip/route or /ipv6/route: the routing table of that route. |
| `via-interface` | text, up to 16 characters |  | live | For object /ip/route or /ipv6/route: an interface that must be one of the active route's next hops (any of them, for a route with several), or ! before it to need that it is none. With no active route only a negated one is true. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/trigger/condition` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/trigger/condition` | Stage a new row. |
| `GET` | `/rest/system/trigger/condition/{selector}` | Read one row. |
| `PATCH` | `/rest/system/trigger/condition/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/trigger/condition/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/trigger/condition/{selector}` | Stage removing the row. It is refused while another row refers to it. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/trigger/condition/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/system/trigger/condition` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "trigger": "example",
  "object": "/interface/pppoe-client/wan0"
}
```

`trigger` names a row of `/system/trigger`, by its key, or its id.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/trigger/condition/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "field": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


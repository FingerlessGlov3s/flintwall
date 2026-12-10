---
title: "DNS view servers"
description: "Upstreams for a resolver view, after its own servers, while its use-published is on."
object: "/ip/dns/view-server"
generated: true
---

Path: `/ip/dns/view-server`

Upstreams for a resolver view, after its own servers, while its use-published is on. Usually published by an addon granted the view, such as vpn-manager with a tunnel's resolver-view; an operator can write one too.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `view` | reference to `/ip/dns/view` |  | live | **required** The /ip/dns/view it's for. |
| `address` | text, up to 300 characters |  | live | **required** The server, as address[@port][#tls-name]. |
| `description` | text, up to 256 characters |  | live | Where it came from, such as the tunnel it's the resolver of. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dns/view-server` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/dns/view-server` | Stage a new row. |
| `GET` | `/rest/ip/dns/view-server/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/dns/view-server/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/dns/view-server/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/dns/view-server/{selector}` | Stage removing the row. It is refused while another row refers to it. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/dns/view-server/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/ip/dns/view-server` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "view": "example",
  "address": "192.0.2.53"
}
```

`view` names a row of `/ip/dns/view`, by its key, or its id.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/dns/view-server/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "description": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


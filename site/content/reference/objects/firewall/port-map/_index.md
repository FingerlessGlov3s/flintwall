---
title: "Port maps"
description: "A named map of protocol and external port to an internal address and port, filled by its entries, such as an addon's mappings."
object: "/firewall/port-map"
generated: true
---

Path: `/firewall/port-map`

A named map of protocol and external port to an internal address and port, filled by its entries, such as an addon's mappings. A dest-nat row and a filter row use it by port-map=\<name>, so the rules stay the operator's. An empty map matches nothing.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the row, but don't compile it. |
| `name` | text, up to 32 characters |  | live | **required** The map's name, which dest-nat and filter rows use in port-map. It also names the map's nft sets: pmap_\<name>, pmapt_\<name> and pmaph_\<name>. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `mappings` | gauge | How many IPv4 entries the map holds: each translates an external port to an inside address. |
| `pinholes` | gauge | How many IPv6 entries the map holds: each opens an inside address and port to the outside, without translation. |
| `referenced-by` | list of text, up to 256 characters, at most 4096 | The firewall rules and NAT rows that use this map. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/port-map` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/firewall/port-map` | Stage a new row. |
| `GET` | `/rest/firewall/port-map/{selector}` | Read one row. |
| `PATCH` | `/rest/firewall/port-map/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/firewall/port-map/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/firewall/port-map/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/firewall/port-map/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/firewall/port-map/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/firewall/port-map/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/firewall/port-map` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/firewall/port-map/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


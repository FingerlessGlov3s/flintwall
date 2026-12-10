---
title: "DHCP options"
description: "One DHCPv4 option with its value, sent wherever a network, static lease or class names it."
object: "/ip/dhcp-server/option"
generated: true
---

Path: `/ip/dhcp-server/option`

One DHCPv4 option with its value, sent wherever a network, static lease or class names it. A code Kea doesn't know gets a definition from type.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 63 characters |  | live | **required** What networks, static leases, classes and servers call it. |
| `code` | int, 1 to 254 |  | live | **required** The option's code number. |
| `type` | one of auto, string, binary, empty, boolean, fqdn, ipv4-address, ipv6-address, ipv6-prefix, uint8, uint16, uint32, int8, int16, int32, tuple | `auto` | live | Its data type. auto is Kea's own definition, for a code it knows. |
| `array` | yes or no | `false` | live | A list of values of type, comma-separated. |
| `value` | text, up to 4096 characters |  | live | The value, as type has it: hex for binary. |
| `space` | one of dhcp4, vendor-encapsulated, vivso | `dhcp4` | live | Which option space: the top level, or vendor sub-options, which need vendor-id. |
| `vendor-id` | int, 1 to 4294967295, or one of none | `none` | live | The vendor's enterprise number, for vendor sub-options. none for the top level. |
| `vendor-class` | text, up to 255 characters |  | live | Send only to clients whose vendor class starts with this. |
| `force` | yes or no | `false` | live | Send it even when the client didn't ask for it. |
| `never-send` | yes or no | `false` | live | Never send it, even where something else would. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `raw-value` | text, up to 256 characters | The option's bytes, in hex, as sent, from Kea's own encoding. |
| `kea-name` | text, up to 256 characters | Kea's name for a code it knows. |
| `used-by` | list of text, up to 256 characters | Networks, static leases and classes that send it. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dhcp-server/option` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/dhcp-server/option` | Stage a new row. |
| `GET` | `/rest/ip/dhcp-server/option/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/dhcp-server/option/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/dhcp-server/option/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/dhcp-server/option/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ip/dhcp-server/option/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/dhcp-server/option/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/ip/dhcp-server/option/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ip/dhcp-server/option` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "code": 1
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/dhcp-server/option/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "value": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


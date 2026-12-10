---
title: "Port map entries"
description: "One mapping: an IPv4 inside address is translated to from external-port, and an IPv6 one is a pinhole on its own port."
object: "/firewall/port-map/entry"
generated: true
---

Path: `/firewall/port-map/entry`

One mapping: an IPv4 inside address is translated to from external-port, and an IPv6 one is a pinhole on its own port. Usually published by an addon granted the map.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the row, but don't compile it. |
| `map` | reference to `/firewall/port-map` |  | live | **required** The /firewall/port-map this entry belongs to. |
| `protocol` | one of tcp, udp |  | live | **required** The protocol, tcp or udp. |
| `external-port` | int, 1 to 65535 |  | live | **required** The port that arriving traffic is for, 1 to 65535. On IPv6 nothing is translated, so it is the inside host's own port. |
| `to-address` | address |  | live | **required** The inside host's address. An IPv4 one is translated to. An IPv6 one is a pinhole, as nothing translates IPv6 here, and has to be a global address. |
| `to-port` | int, 1 to 65535 |  | live | For IPv4: the inside port to translate to, external-port if unset. For IPv6 leave it unset or give the same port. |
| `description` | text, up to 256 characters |  | live | What asked for the entry, such as a UPnP client's own description of it. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-FW-55` | An IPv6 entry with a `to-port` other than `external-port`, an IPv6 address that isn't global unicast, or an IPv4 address that isn't a host's, such as multicast. |
| `E-FW-56` | Two enabled entries in one map with the same protocol and external port on IPv4, or the same protocol, address and port on IPv6 (nft would refuse the second element), or an enabled entry on a protocol and port the box itself uses: the web and API services (and the web redirect), an enabled WireGuard tunnel's listen port, a local port an enabled addon's manifest declares in `network.listen`, or a port an enabled dest-nat row publishes for an enabled container (a row whose `to-addresses` is the container's own address). A destination NAT runs before the box's own input, so a mapping of such a port would send the service's traffic to a device. Both families. A service that is off, a disabled tunnel, addon, container or row listens on nothing here. A listener no row or manifest names is still the port-mapping instance's `reserved-ports`. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/port-map/entry` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/firewall/port-map/entry` | Stage a new row. |
| `GET` | `/rest/firewall/port-map/entry/{selector}` | Read one row. |
| `PATCH` | `/rest/firewall/port-map/entry/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/firewall/port-map/entry/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/firewall/port-map/entry/{selector}` | Stage removing the row. It is refused while another row refers to it. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/firewall/port-map/entry/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/firewall/port-map/entry` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "map": "example",
  "protocol": "tcp",
  "external-port": 1,
  "to-address": "2001:db8::1"
}
```

`map` names a row of `/firewall/port-map`, by its key, or its id.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/firewall/port-map/entry/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "description": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


---
title: "LLDP"
description: "LLDP on an Ethernet port or a bond, to override the default."
object: "/system/lldp"
generated: true
---

Path: `/system/lldp`

LLDP on an Ethernet port or a bond, to override the default. Without a row, a port follows the roles of the zones on it and above it, then default-mode. A bond's row applies to its members, as LLDP is per physical link.

Any number of rows. A row is named by `interface`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `interface` | text, up to 15 characters |  | live | **required** An Ethernet port or a bond. A VLAN, bridge, tunnel or PPP interface has no LLDP of its own: the frames are untagged and go link by link. |
| `mode` | one of no, rx-only, tx-only, tx-and-rx |  | live | disabled, rx-only, tx-only or tx-and-rx. From the default when unset. |
| `tx-interval` | int, 5 to 3600 s |  | live | Seconds between frames. From /system/lldp/settings when unset. |
| `tx-hold` | int, 2 to 10 |  | live | The frame's TTL is tx-interval times this, plus one second. From /system/lldp/settings when unset. |
| `advertise-mgmt-address` | list of text, up to 64 characters, no repeats, at most 16 |  | live | Addresses of this box to announce in the Management Address TLV, or an interface (\<interface>, or \<interface>@\<pool>) for its address. Off when unset, since this discloses an address. Each must be the box's own, and not link-local. |
| `system-description` | text, up to 255 characters |  | live | The System Description TLV. The image's name and version when unset. |
| `port-description` | text, up to 255 characters |  | live | The Port Description TLV. The interface's comment, else its name, when unset. |
| `port-id-subtype` | one of interface-name, mac | `interface-name` | live | What the Port ID TLV holds: the interface's name (subtype 5) or its MAC (subtype 3). Some switch tools match on one. |
| `comment` | text, up to 255 characters |  | live | A note. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-LLDP-1` | E-LLDP-1: two rows for {interface} |
| `E-LLDP-2` | E-LLDP-2: {interface} is a vlan, which has no LLDP of its own |
| `E-LLDP-3` | E-LLDP-3: rows for the bond {bond} and its member {interface} |
| `E-LLDP-4` | {address} is not an address of this box |
| `W-LLDP-1` | `tx-only` or `tx-and-rx` on a port whose zones, as above, are all `wan` or `vpn`, since it discloses the system's name there. |
| `W-LLDP-2` | The port or its bridge forwards LLDP (`group-fwd-mask` bit 14), so a switch also hears the far side's frames as if they were this box's neighbours. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/lldp` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/lldp` | Stage a new row. |
| `GET` | `/rest/system/lldp/{selector}` | Read one row. |
| `PATCH` | `/rest/system/lldp/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/lldp/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/lldp/{selector}` | Stage removing the row. It is refused while another row refers to it. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/lldp/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `interface`: `/rest/system/lldp/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/lldp` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "interface": "eth0"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/lldp/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "system-description": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


---
title: "LLDP neighbours"
description: "Every neighbour heard now, one row each, with the fields of its last frame."
object: "/system/lldp/neighbor"
generated: true
---

Path: `/system/lldp/neighbor`

Every neighbour heard now, one row each, with the fields of its last frame. What a neighbour sends is text from the network, and is shown with control characters escaped. Filter with ?interface=.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `interface` | text, up to 65536 characters | The port it was heard on. |
| `chassis-id` | text, up to 65536 characters | Its chassis ID, with the subtype. |
| `port-id` | text, up to 65536 characters | Its port ID, with the subtype. |
| `system-name` | text, up to 65536 characters | Its System Name. |
| `system-description` | text, up to 65536 characters | Its System Description. |
| `port-description` | text, up to 65536 characters | Its Port Description. |
| `capabilities` | list of text, up to 65536 characters | What it can be. |
| `enabled-capabilities` | list of text, up to 65536 characters | What it is. |
| `mgmt-address` | list of text, up to 65536 characters | Its Management Addresses. |
| `ttl` | timespan | Seconds its frame lives. |
| `last-seen` | time | When its last frame came. |
| `expires` | time | When it is forgotten if no more come. |
| `port-vlan-id` | id | Its untagged VLAN (802.1 organisationally specific TLV), 0 when not sent. |
| `mac-phy` | text, up to 65536 characters | Its autonegotiation, speed and duplex (802.3 TLV). |
| `max-frame-size` | gauge | Its largest frame (802.3 TLV). |
| `unknown-tlvs` | counter | TLVs in its frame that were not decoded, counted so nothing is dropped quietly. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/lldp/neighbor` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/system/lldp/neighbor/{selector}` | Read one row, selected by its `name`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/lldp/neighbor/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.


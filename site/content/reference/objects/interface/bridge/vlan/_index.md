---
title: "Bridge VLANs"
description: "Which ports of a VLAN-filtering bridge carry which VLANs, tagged or untagged."
object: "/interface/bridge/vlan"
generated: true
---

Path: `/interface/bridge/vlan`

Which ports of a VLAN-filtering bridge carry which VLANs, tagged or untagged.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Removes the entries, which ends that VLAN's traffic on its ports. |
| `bridge` | text, up to 15 characters |  | live | **required** The bridge. |
| `vlan-ids` | list of text, up to 9 characters, no repeats, at least 1, at most 4094 |  | live | **required** VLANs or ranges, such as 10 or 20-29. Removing one ends that VLAN's traffic on its ports. |
| `tagged` | list of text, up to 15 characters, no repeats, at most 256 |  | live | Ports carrying these VLANs tagged, which may include the bridge. |
| `untagged` | list of text, up to 15 characters, no repeats, at most 256 |  | live | Ports carrying these VLANs untagged, which may include the bridge. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Multicast {#group-multicast}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `mcast-snooping` | yes or no | `false` | live | IGMP and MLD snooping in these VLANs. Needs the bridge's mcast-vlan-snooping. Off, as on the bridge, as snooping with no querier stops multicast. |
| `mcast-querier` | yes or no | `false` | live | Send queries in these VLANs when no other querier is heard. |
| `mcast-igmp-version` | one of 2, 3 | `2` | live | The IGMP version of the queries. |
| `mcast-mld-version` | one of 1, 2 | `1` | live | The MLD version of the queries. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `current-tagged` | list of text, up to 15 characters, at most 256 | Tagged membership as the kernel holds it. |
| `current-untagged` | list of text, up to 15 characters, at most 256 | Untagged membership as the kernel holds it. |
| `pvid-ports` | list of text, up to 15 characters, at most 256 | Ports with one of these VLANs as their PVID. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/interface/bridge/vlan` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/interface/bridge/vlan` | Stage a new row. |
| `GET` | `/rest/interface/bridge/vlan/{selector}` | Read one row. |
| `PATCH` | `/rest/interface/bridge/vlan/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/interface/bridge/vlan/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/interface/bridge/vlan/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/interface/bridge/vlan/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/interface/bridge/vlan/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/interface/bridge/vlan` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "bridge": "example",
  "vlan-ids": ["10", "20-29"]
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/interface/bridge/vlan/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


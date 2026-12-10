---
title: "Container networks"
description: "Where containers attach: an existing /interface/bridge in a firewall zone."
object: "/container/network"
generated: true
---

Path: `/container/network`

Where containers attach: an existing /interface/bridge in a firewall zone. The runtime never makes or changes a zone or a rule.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 64 characters |  | live | **required** The network's name, which a container's network field names. |
| `interface` | text, up to 15 characters |  | restart | **required** The bridge in /interface/bridge to attach containers to. The bridge's own addresses are the containers' gateways, and its zone decides what they may reach. |
| `isolate` | yes or no | `true` | live | Isolate the containers' bridge ports, so containers on this network reach the gateway but not each other at L2. Turning it off lets them talk with no firewall rule, and warns. |
| `vlan` | int, 1 to 4094 |  | restart | The VLAN (1 to 4094) the containers' host ends belong to, untagged, on a bridge with VLAN filtering. Unset leaves them on the bridge's default. |
| `force-physical-port` | yes or no | `false` | live | Allow a bridge that has physical ports of its own, which lets container traffic leave at L2 past the firewall. Warns. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `zone` | text, up to 65536 characters | The firewall zone of the bridge. |
| `gateway` | list of prefix, at most 64 | The bridge's IPv4 addresses, which containers use as their gateway. |
| `gateway6` | list of prefix, at most 64 | The bridge's IPv6 addresses, link-local included, which containers use as their gateway. |
| `mtu-effective` | text, up to 65536 characters | The bridge's MTU, which the containers' host ends follow. |
| `attached` | json | The containers attached now: each one's name, host end and addresses. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/container/network` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/container/network` | Stage a new row. |
| `GET` | `/rest/container/network/{selector}` | Read one row. |
| `PATCH` | `/rest/container/network/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/container/network/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/container/network/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/container/network/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/container/network/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/container/network/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/container/network` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "interface": "eth0"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/container/network/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


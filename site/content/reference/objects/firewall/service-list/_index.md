---
title: "Port services"
description: "Named protocols and ports, for rules and NAT."
object: "/firewall/service-list"
generated: true
---

Path: `/firewall/service-list`

Named protocols and ports, for rules and NAT. Built-ins can't change: copy one to change it.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 32 characters |  | live | **required** The service's name, used in rules and NAT rows. A built-in service's name can't be used for another. |
| `protocol` | list of text, up to 9 characters, at most 8 |  | live | tcp, udp, sctp, udplite, dccp, icmp, ipv6-icmp, or a number. |
| `dst-port` | list of text, up to 11 characters, at most 256 |  | live | Destination ports and ranges, such as 443 or 8000-8100. |
| `src-port` | list of text, up to 11 characters, at most 256 |  | live | The service's own source ports and ranges, matched beside its ports: on dst-service, the source's, and on src-service, the destination's. |
| `icmp-type` | list of text, up to 32 characters, at most 16 |  | live | ICMP type names, such as echo-request. They apply to both ICMP and ICMPv6 as each has them. |
| `members` | list of text, up to 32 characters, no repeats, at most 64 |  | live | Names of other services this one includes. They are merged into one list when the rules are compiled. |
| `owner` | text, up to 128 characters |  | live | Set it to make the service dynamic: its ports are set by this owner, such as an addon, with set-ports, and can't be changed any other way. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `builtin` | yes or no | Always false here: a built-in service has no row. The builtins action lists them. |
| `referenced-by` | list of text, up to 256 characters, at most 4096 | The firewall rules and NAT rows that use this service. |
| `current-ports` | list of text, up to 256 characters, at most 4096 | The ports and protocols the kernel's set holds now, which for a dynamic service may be newer than the configuration. |
| `last-changed` | time | When a dynamic service's ports last changed. Empty for others. |
| `changed-by` | text, up to 256 characters | The owner that last changed a dynamic service's ports. Empty for others. |

## Actions

### `builtins` {#action-builtins}

List every built-in service with its protocols and ports.

### `copy` {#action-copy}

Make an editable copy of a built-in service, as a new row in a candidate.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `from` | text, up to 32 characters |  | live | **required** The name of the built-in service to copy. |
| `name` | text, up to 32 characters |  | live | **required** The copy's name. |
| `candidate` | text, up to 64 characters |  | live | **required** The id of the candidate the copy goes in. |

### `set-ports` {#action-set-ports}

Replace a dynamic service's ports at once, with no commit. Only its owner may.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `owner` | text, up to 128 characters |  | live | **required** The service's owner label. A label, not an identity: anyone who may run this action can name any label, so the permission to run it is what decides who may set the ports. |
| `dst-port` | list of text, up to 11 characters, at most 256 |  | live | **required** The new destination ports and ranges, replacing the old. |

### `compile` {#action-compile}

Show the nft set and elements this service compiles to, without applying them.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | A candidate's id. Without one, this compiles what's running. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-FW-31` | `dst-port` with a protocol that has no ports is an error. |
| `E-FW-32` | A cycle in `members` is an error. |
| `E-FW-33` | Deleting or changing a built-in, or calling `set-ports` from a non-owner, is an error. |
| `W-FW-20` | A dynamic service whose `dst-port` overlaps a static NAT or `to=self` rule is a warning, and `set-ports` reports it in its response. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/service-list` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/firewall/service-list` | Stage a new row. |
| `GET` | `/rest/firewall/service-list/{selector}` | Read one row. |
| `PATCH` | `/rest/firewall/service-list/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/firewall/service-list/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/firewall/service-list/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/firewall/service-list/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/firewall/service-list/{selector}/action/builtins` | Run `builtins`. |
| `POST` | `/rest/firewall/service-list/{selector}/action/copy` | Run `copy`. |
| `POST` | `/rest/firewall/service-list/{selector}/action/set-ports` | Run `set-ports`. |
| `POST` | `/rest/firewall/service-list/{selector}/action/compile` | Run `compile`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/firewall/service-list/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/firewall/service-list/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/firewall/service-list` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/firewall/service-list/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "owner": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `builtins` {#rest-action-builtins}

Takes no arguments: send no body, or `{}`.

#### `copy` {#rest-action-copy}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "from": "example",
  "name": "example",
  "candidate": "example"
}
```

#### `set-ports` {#rest-action-set-ports}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "owner": "example",
  "dst-port": ["443"]
}
```

#### `compile` {#rest-action-compile}

Every argument is optional; one is shown.

```json
{
  "candidate": "example"
}
```


---
title: "DNS access"
description: "Who may query the resolver."
object: "/ip/dns/access"
generated: true
---

Path: `/ip/dns/access`

Who may query the resolver. Nothing is allowed but the box itself until an entry names a zone or a prefix. The most specific prefix wins.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the row, but leave it out of unbound's config. |
| `src-type` | one of zone, network, prefix |  | live | **required** What the entry names: a firewall zone, a DHCP network or a prefix. |
| `zone` | text, up to 16 characters |  | live | A firewall zone: the prefixes of its interfaces' addresses. |
| `network` | reference to `/ip/dhcp-server/network` |  | live | A /ip/dhcp-server/network: its prefix. |
| `prefix` | prefix |  | live | An IPv4 or IPv6 prefix. |
| `action` | one of allow, refuse, deny, allow-snoop |  | live | **required** refuse answers REFUSED, deny drops silently, allow-snoop also answers queries with recursion off, which shows the cache. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `expanded-prefixes` | list of prefix, at most 4096 | Exactly what's written to unbound. |
| `firewall-state` | state | consistent, firewall-blocks or access-refuses, against the firewall's rules to self on port 53. |

## Actions

### `check` {#action-check}

Which entry an address meets, and what the firewall does with its queries.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `address` | address |  | live | **required** A client's address. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `W-DNS-7` | A firewall rule accepts DNS to the router from a zone, and an access entry refuses it. Queries would get REFUSED. |
| `W-DNS-6` | An access entry allows a zone, and no firewall rule accepts DNS to the router from it. Queries would time out. |
| `W-DNS-5` | `action=allow` on `0.0.0.0/0` or `::/0`, which is an open resolver if the firewall permits it. |
| `E-DNS-12` | Two entries expand to the same prefix with different actions. |
| `E-DNS-13` | `zone` names no firewall zone. |
| `E-DNS-9` | The field `src-type` names is missing, or another is set. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dns/access` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/dns/access` | Stage a new row. |
| `GET` | `/rest/ip/dns/access/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/dns/access/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/dns/access/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/dns/access/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ip/dns/access/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ip/dns/access/{selector}/action/check` | Run `check`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/dns/access/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/ip/dns/access` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "src-type": "zone",
  "action": "allow"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/dns/access/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "zone": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `check` {#rest-action-check}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "address": "2001:db8::1"
}
```


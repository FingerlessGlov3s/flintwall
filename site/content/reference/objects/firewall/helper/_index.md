---
title: "Connection tracking helpers"
description: "Helpers for protocols that carry addresses or ports in their traffic, such as FTP's data connection, so they work through NAT and a stateful pair."
object: "/firewall/helper"
generated: true
---

Path: `/firewall/helper`

Helpers for protocols that carry addresses or ports in their traffic, such as FTP's data connection, so they work through NAT and a stateful pair. None is on by default, and one applies only to what a rule attaches it to with helper=.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the row, but make no nft object: a rule naming it then attaches nothing, and a warning says so. |
| `name` | text, up to 32 characters |  | live | **required** The helper's name, which rules give in helper=. |
| `type` | one of ftp, tftp, sip, h323, irc, pptp, sane, snmp, snmp-trap, amanda, netbios-ns |  | live | **required** Which protocol's helper this is, such as ftp or sip. h323 makes two objects, RAS and Q.931, and snmp-trap is NAT's own helper for traps. |
| `protocol` | one of tcp, udp |  | live | Which transport the helper handles. Unset, every protocol the type has: sip has both tcp and udp. Giving one makes an object for that protocol only. |
| `l3proto` | one of both, ipv4, ipv6 | `both` | live | Which families' connections it takes: both, ipv4 or ipv6. irc, pptp, snmp, snmp-trap and netbios-ns are IPv4 only in the kernel, so they need ipv4. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. It is also written into the nft object's listing. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `objects` | list of text, up to 256 characters, at most 4096 | The nft helper objects this row makes, each with the kernel's helper name, protocol and family. |
| `loaded` | yes or no | True when the kernel has every one of those objects now, as nft lists them. |
| `modules` | list of text, up to 256 characters, at most 4096 | Each kernel module the helper needs, and whether it is loaded. |
| `ports` | text, up to 256 characters | The ports the protocol normally uses. Nothing assigns a helper by port: only a rule with helper= does. |
| `expectations` | list of text, up to 256 characters, at most 4096 | The connections this type's helpers are expecting now, such as an FTP data connection about to open, each with the connection it belongs to. |
| `expect-count` | gauge | How many expected connections there are now. |
| `connections` | gauge | How many connections this type's helpers are tracking now. |
| `referenced-by` | list of text, up to 256 characters, at most 4096 | The firewall rules that attach this helper. |

## Actions

### `compile` {#action-compile}

Show the nft objects, and the lines that attach them, without applying.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | A candidate's id. Without one, this compiles what's running. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-FW-51` | `protocol` the type doesn't have, such as `ftp` with `udp`. |
| `E-FW-52` | `l3proto` with IPv6 on a type the kernel has for IPv4 only. |
| `E-FW-53` | A rule's `helper` names no helper. |
| `E-FW-54` | `helper` on a rule that isn't an accept, with `track=no`, or with `stage=raw`, as a helper needs the connection the rule accepts. |
| `E-FW-07` | `helper` on a rule in a stateless pair. |
| `W-FW-23` | A helper that's new in this commit, as it opens expected connections from what the traffic says. |
| `W-FW-56` | A rule names a disabled helper. |
| `W-FW-57` | `sip`, `h323`, `snmp` or `snmp-trap`, which parse and through NAT rewrite payloads in the kernel, which is fragile. Most SIP clients do better with their own NAT traversal. |
| `W-FW-58` | A helper no rule uses. |
| `W-FW-59` | A helper whose family or protocol the rule can't match, so it attaches nothing. |
| `W-FW-60` | `connection-type` names a type no rule attaches, so it matches nothing. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/helper` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/firewall/helper` | Stage a new row. |
| `GET` | `/rest/firewall/helper/{selector}` | Read one row. |
| `PATCH` | `/rest/firewall/helper/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/firewall/helper/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/firewall/helper/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/firewall/helper/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/firewall/helper/{selector}/action/compile` | Run `compile`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/firewall/helper/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/firewall/helper/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/firewall/helper` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "type": "ftp"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/firewall/helper/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `compile` {#rest-action-compile}

Every argument is optional; one is shown.

```json
{
  "candidate": "example"
}
```


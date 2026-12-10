---
title: "Zones"
description: "A named set of interfaces."
object: "/firewall/zone"
generated: true
---

Path: `/firewall/zone`

A named set of interfaces. An interface is in at most one. self and any are built in.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 16 characters |  | live | **required** The zone's name, used in rules, policy rows and log prefixes, so keep it short: up to 16 letters, digits, dashes and underscores. self and any are reserved. |
| `interfaces` | list of text, up to 15 characters, no repeats, at most 256 |  | live | The interfaces in this zone, by name. An interface can be in only one zone, and one with no zone can't pass traffic. A name need not exist yet: a PPP interface comes and goes, and its name stays valid. |
| `color` | one of none, red, orange, yellow, green, teal, blue, purple, pink, grey | `none` | live | The colour this zone is shown in, in the web interface and the zone matrix. No effect on the firewall. |
| `management` | list of one of ssh, web, api, snmp, no repeats, at most 4 |  | live | Management services this zone can reach. Unset, a zone with role=management reaches ssh, web and api, and any other zone nothing; an empty list is nothing on any zone. |
| `management-src-alias` | text, up to 32 characters |  | live | An address alias: only sources in it get this zone's built-in management access. Unset, any source that arrives on the zone's interfaces does, one routed from beyond the zone's subnet too. Either way, each service's own allowed-from, and for snmp its users' sources, narrow it further. A rule of your own that accepts traffic to the box isn't limited by it. |
| `rpf` | one of no, strict, loose | `no` | live | Reverse path filtering at the zone's edge, ahead of everything: strict drops a source the route back to doesn't leave by the interface it came in on, and loose one with no route back at all. Strict breaks asymmetric paths. |
| `role` | one of internal, wan, vpn, management | `internal` | live | What the zone is, which checks and defaults rely on. internal (the default) is the inside. wan is an internet-facing zone: no addon may listen on it, and its pairs get a per-source connection limit and rate by default. Any number of zones may be wan. vpn is for tunnels' zones. management is an out-of-band management port, which ssh, web and api reach unless management says otherwise, and which a wan zone should reach nothing in. A zone left at internal that looks like a WAN gets a warning. LLDP's default follows the role. No other effect on the rules. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `interfaces-present` | list of text, up to 256 characters, at most 4096 | Interfaces in this zone that exist in the kernel now. |
| `interfaces-absent` | list of text, up to 256 characters, at most 4096 | Members with no live interface, such as a PPP link that's down. |
| `pair-count` | gauge | How many /firewall/policy rows have this zone as their from or to. |
| `builtin` | yes or no | Always false here: the built-in zones self and any have no row, so a row is never one of them. |

## Actions

### `compile` {#action-compile}

Show the nft set and dispatch entries this zone compiles to, without applying them.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | A candidate's id. Without one, this compiles what's running. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-FW-01` | Interface "{if}" is in both zone "{a}" and zone "{b}". An interface can be in only one zone. |
| `E-FW-02` | A zone named `self` or `any`, or an interface assigned to either, is an error. |
| `W-FW-01` | An existing interface in no zone is a warning. `Interface "{if}" is in no zone. All traffic through it is denied. A zone alone won't let traffic through: each pair needs a rule or an accepting policy, and that includes between a zone's own interfaces.` A port of a bridge or a member of a bond is never warned about, as the firewall never sees it: it sees the bridge or the bond. A disabled client's parent is warned about, as it carries IP then. |
| `W-FW-02` | A zone with no interfaces is a warning. Its rules match nothing. |
| `W-FW-62` | Set `role=wan`, or set `role=internal`, `management` or `vpn` to say what it is; any role set silences it. |
| `W-FW-68` | zone {wan} has role=wan and zone {mgmt} role=management, and {how}, so the management port can be reached from the internet |
| `W-FW-69` | A PPPoE or L2TP client is delegation-only when IPv6CP is on and it has no SLAAC address, `ipv6-autoconf=no` or `accept-ra=no`, and no enabled `/ipv6/dhcp-client` on it requests `address`: the session then has a link-local address and the delegated prefix, and nothing for the translation to use, so the LAN's IPv6 fails with nothing said. The row leaves by the client when `out-interface` names it or `out-zone` includes a zone holding it. `masquerade {name} includes IPv6 and leaves by {interface}, a PPP client whose IPv6 is delegation-only . turn ipv6-autoconf on, or have a /ipv6/dhcp-client on {interface} request address; or give the row family=ipv4`. The live half is the `no-address` status and the `masquerade-no-address:\<row>` alarm. |
| `W-FW-70` | {to} is on {interfaces}, and this rule can translate traffic leaving by another interface: ... Set out-interface to {interface}, or an out-zone of it alone |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/zone` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/firewall/zone` | Stage a new row. |
| `GET` | `/rest/firewall/zone/{selector}` | Read one row. |
| `PATCH` | `/rest/firewall/zone/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/firewall/zone/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/firewall/zone/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/firewall/zone/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/firewall/zone/{selector}/action/compile` | Run `compile`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/firewall/zone/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/firewall/zone/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/firewall/zone` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/firewall/zone/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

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


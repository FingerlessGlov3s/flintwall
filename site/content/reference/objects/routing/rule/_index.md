---
title: "Routing rules"
description: "Ordered policy rules, first match first."
object: "/routing/rule"
generated: true
---

Path: `/routing/rule`

Ordered policy rules, first match first. The return path's generated rules sit ahead of these, and show read-only in the kernel view.

Any number of rows, in an order that matters.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Removes the rule from the kernel. It keeps its preference, so it returns in the same place. |
| `action` | one of lookup, lookup-only-in-table, blackhole, unreachable, prohibit | `lookup` | live | What a matching rule does: lookup uses a table and falls through if nothing matches there, lookup-only-in-table never falls through (the table's terminal route ends it), blackhole drops silently, unreachable and prohibit drop with an ICMP error. |
| `table` | reference to `/routing/table`, or one of main, local, default |  | live | The table to look up. Required for the lookup actions. |
| `before-vrf` | yes or no | `false` | live | Run the rule ahead of the other rules. Always the case when vrf is set. |
| `family` | one of auto, ipv4, ipv6, both | `auto` | live | Which family the rule is for. auto follows the addresses, otherwise both. The kernel gets one rule per family. |
| `goto` | reference to `/routing/rule` |  | live | Jump to this rule, which must come after this one, instead of looking up a table. Not with a table. |
| `vrf` | text, up to 32 characters |  | live | The VRF the rule belongs to. Anything other than main is refused until VRFs exist. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Match {#group-match}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `src-address` | prefix |  | live | Match packets from this source prefix. |
| `dst-address` | prefix |  | live | Match packets to this destination prefix. |
| `interface` | text, up to 15 characters |  | live | Match packets arriving on this interface. lo matches only what this box originates. A missing interface leaves the rule detached, not deleted. |
| `oif` | text, up to 15 characters |  | live | Match only packets from local sockets bound to this output interface. |
| `routing-mark` | text, up to 64 characters |  | live | Match this named mark. Its number comes from the identity store, so the firewall and this rule always agree. |
| `fwmark` | int, 0 to 4294967295 |  | live | Match this numeric firewall mark. Not with routing-mark. |
| `fwmask` | int, 0 to 4294967295 | `4294967295` | live | The mask applied to the mark before comparing. Defaults to all bits. |
| `dst-port` | text, up to 11 characters |  | live | Match this destination port, or range. Needs ip-protocol. |
| `src-port` | text, up to 11 characters |  | live | Match this source port, or range. |
| `ip-protocol` | int, 0 to 255, or one of tcp, udp, icmp, ipv6-icmp, gre, esp, sctp |  | live | Match this IP protocol, by name or number from 0 to 255. |
| `dst-service` | list of text, up to 32 characters, at most 64 |  | live | Match services from /firewall/service-list by protocol and destination port: one kernel rule for each, at one preference, kept in step with the service. Not with dst-port, src-port or ip-protocol. |
| `src-service` | list of text, up to 32 characters, at most 64 |  | live | The same as dst-service, matching the source port. |
| `uid-range` | text, up to 21 characters |  | live | Match local sockets of these users, such as 1000-1999. |
| `tos` | int, 0 to 255 |  | live | Match this DS field. IPv4 takes only the TOS bits. |
| `suppress-prefixlength` | int, 0 to 128 |  | live | Ignore routes found in the table whose prefix length is this or shorter and carry on to the next rule. 0 on main means main without its default route. |
| `dscp` | text, up to 12 characters |  | live | Match this DSCP, with an optional mask. Not with tos. |
| `flow-label` | text, up to 24 characters |  | live | Match this IPv6 flow label, with an optional mask. IPv6 only. |
| `suppress-ifgroup` | int, 0 to 4294967294 |  | live | Ignore routes found in the table that go out through an interface of this group and carry on to the next rule. |
| `invert` | yes or no | `false` | live | Match what does not match the rest of the row. |
| `realm` | text, up to 11 characters |  | live | Match the realm, or source/destination realms, that the route gave the packet. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `kernel-preference` | text, up to 256 characters | The preference number the kernel gave the rule, per family. |
| `table-id` | id | The number of the table the rule uses, from the identity store. |
| `fwmark-value` | gauge | The numeric mark, worked out from a named mark. |
| `fwmask-value` | gauge | The numeric mask, worked out from a named mark. |
| `installed` | text, up to 256 characters | Whether the kernel has the rule, per family. |
| `detached` | yes or no | The kernel is holding the rule while its interface is missing. Traffic on a missing interface cannot exist, so it matches nothing. |
| `terminal-state` | text, up to 256 characters | Whether the terminal route a lookup-only-in-table rule needs is in the table. |
| `kernel-rule-list` | list of text, up to 256 characters, at most 4096 | The kernel's whole rule list, including its own and anything added from outside. A listing of more than ten rows leaves it out of each row, which would repeat the whole list in every one: ask one row, or read the kernel's own view of the path. |
| `invalid-reason` | text, up to 256 characters | Why the rule cannot be in the kernel. |

## Actions

### `lookup` {#action-lookup}

Does what /ip/route and /ipv6/route lookup do, and also says which rule matched.

Arguments:

### General {#group-general-lookup}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `destination` | address |  | live | **required** The destination address to look up. |

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `source` | address |  | live | Look up as if the packet came from this source address. |
| `mark` | int, 0 to 4294967295 |  | live | Look up as if the packet carried this firewall mark. |
| `interface` | text, up to 15 characters |  | live | Look up as if the packet arrived on this interface. Needs a source. |
| `uid` | int, 0 to 4294967295 |  | live | Look up as if the packet came from a local socket of this user. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/routing/rule` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/routing/rule` | Stage a new row. `before` or `after`, a row's selector, in the query puts it in that place; without either it goes last. |
| `GET` | `/rest/routing/rule/{selector}` | Read one row. |
| `PATCH` | `/rest/routing/rule/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/routing/rule/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/routing/rule/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/routing/rule/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/routing/rule/{selector}/move` | Stage a new position: `before` or `after` in the body, a row's selector. |
| `POST` | `/rest/routing/rule/{selector}/action/lookup` | Run `lookup`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/routing/rule/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/routing/rule` with the `X-Flintwall-Candidate` header and a JSON body of fields. No field is required; this example shows one.

```json
{
  "table": "main"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/routing/rule/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "vrf": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `lookup` {#rest-action-lookup}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "destination": "2001:db8::1"
}
```


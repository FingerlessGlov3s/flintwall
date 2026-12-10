---
title: "Alias entries"
description: "Rows of host, network and dynamic-ipv6-host aliases."
object: "/firewall/alias-list/entry"
generated: true
---

Path: `/firewall/alias-list/entry`

Rows of host, network and dynamic-ipv6-host aliases.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the row, but don't compile it. |
| `alias` | text, up to 32 characters |  | live | **required** The alias's name. |
| `address` | text, up to 256 characters |  | live | **required** By type. host: an address, a range or a hostname. network: a prefix. dynamic-ipv6-host: a host part such as ::10. |
| `timeout` | duration, 0s to 365d |  | live | How long the entry lasts after it is added, then it is removed. Unset or 0 is no limit. The control plane keeps the time for interval sets, as the kernel can't. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Hostname {#group-hostname}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `fqdn-min-ttl` | duration, 1s to 1d | `30s` | live | For a hostname: the shortest time before it is looked up again, however short the DNS answer's TTL. |
| `fqdn-max-ttl` | duration, 1s to 7d | `1h` | live | For a hostname: the longest time before it is looked up again, even when the DNS answer's TTL is longer. |
| `fqdn-family` | one of both, ipv4, ipv6 | `both` | live | For a hostname: which records to look up, A for IPv4, AAAA for IPv6, or both. |
| `fqdn-keep-on-failure` | duration, 0s to 7d | `1h` | live | For a hostname: how long the addresses from the last good lookup stay in use when a lookup fails. 0 drops them at once. Until a name has answered, and again once nothing is kept, its alias has no data: rules that drop or reject on the alias match everything, and the last answer is kept across a restart. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `dynamic` | yes or no | True when an addon or service added this entry without a commit, so it isn't in the configuration. |
| `owner` | text, up to 256 characters | Who added it, such as addon:\<name>. Empty for an entry in the configuration. |
| `family` | text, up to 256 characters | ipv4 or ipv6, worked out from the address. Empty for a hostname. |
| `creation-time` | text, up to 256 characters | When a dynamic entry was added. |
| `expires-after` | timespan | Time left before the entry is removed, counting down. Empty with no timeout. |
| `resolved-addresses` | list of address, at most 256 | The addresses a hostname entry resolved to at the last lookup. |
| `last-resolved` | time | When a hostname entry was last looked up successfully. |
| `resolve-error` | text, up to 256 characters | Why the last lookup of a hostname entry failed. Empty when it succeeded. |

## Actions

### `add-dynamic` {#action-add-dynamic}

Add an entry with an owner and optional timeout, without a commit. host and network only.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `alias` | text, up to 32 characters |  | live | **required** The alias's name. |
| `address` | address match |  | live | **required** An address, prefix or range. |
| `owner` | text, up to 128 characters |  | live | **required** A label that says whose the entry is, such as dhcp-lease:\<server> or addon:\<name>. It is whatever the caller gives: it keeps one source's entries apart from another's, and is not a check on who asks. |
| `timeout` | duration, 0s to 365d |  | live | 0 or unset means none. |

### `remove-dynamic` {#action-remove-dynamic}

Remove an entry that was added without a commit. Only entries added under the same owner label are removed.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `alias` | text, up to 32 characters |  | live | **required** The alias's name. |
| `address` | address match |  | live | **required** As added. |
| `owner` | text, up to 128 characters |  | live | **required** The label the entry was added under. A label, not an identity: anyone who may run this action can name any label. |

### `flush-owner` {#action-flush-owner}

Remove all entries of one owner.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `owner` | text, up to 128 characters |  | live | **required** The label whose entries to remove, such as addon:\<name>. A label, not an identity: anyone who may run this action can name any label. |

### `resolve-now` {#action-resolve-now}

Look a hostname entry up again now, rather than when its TTL runs out.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-FW-28` | An entry duplicated in an alias is an error. |
| `E-FW-36` | A cycle in `members` is an error, naming the cycle. Nesting is limited to 8 levels. |
| `E-FW-37` | An entry that doesn't suit the alias type is an error, such as a host address with bits beyond its mask in a `network` alias. |
| `E-FW-38` | Removing an alias something references is an error, listing what references it. |
| `W-FW-28` | An alias referenced by a rule, NAT or mangle row, with no entries and no owner ever registered, is a warning and not an error, because it may be filled at runtime. |
| `W-FW-18` | An FQDN entry (a host alias's `entries` or an entry row) with no resolver path is a warning: `/ip/dns` is off and lists no `servers`, so the name resolves only if a WAN supplies servers. Until it resolves, rules that drop or reject on the alias match nothing for it, or everything with `unresolved-hostname=match-everything`. |
| `W-FW-47` | A rule with a `connection-*` or `orig-*` match above a `track=no` rule in the same stateful pair is a warning. It can't match what has no connection, so it doesn't apply to that rule's traffic, though the list reads as if it does. |
| `W-FW-19` | A rule that adds to an alias with `alias-timeout=0` is a warning. Packet-path sets without a timeout grow until the set size limit, which is 65,536 addresses on each family. A full set adds nothing more, and the rule's verdict doesn't depend on it. |
| `W-FW-31` | Alias {alias} has outside data that isn't available yet. Until it is, drop and reject rules using it match everything, and accept rules match nothing. |
| `W-FW-32` | Rule {rule} accepts from {alias}, whose contents come from {url}. Whoever controls that source can open this firewall. |
| `W-FW-33` | `Private addresses have no country or AS number, so {rule} may not match what you expect.` Raised on a `geoip` or `bgp-asn` alias on a pair whose source is an internal zone. |
| `W-FW-34` | A `dynamic-ipv6-host` entry whose host part is longer than a /64 leaves room for, or is zero. Where a shorter prefix has room it's used, and where it doesn't, it's left out. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/alias-list/entry` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/firewall/alias-list/entry` | Stage a new row. |
| `GET` | `/rest/firewall/alias-list/entry/{selector}` | Read one row. |
| `PATCH` | `/rest/firewall/alias-list/entry/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/firewall/alias-list/entry/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/firewall/alias-list/entry/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/firewall/alias-list/entry/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/firewall/alias-list/entry/{selector}/action/add-dynamic` | Run `add-dynamic`. |
| `POST` | `/rest/firewall/alias-list/entry/{selector}/action/remove-dynamic` | Run `remove-dynamic`. |
| `POST` | `/rest/firewall/alias-list/entry/{selector}/action/flush-owner` | Run `flush-owner`. |
| `POST` | `/rest/firewall/alias-list/entry/{selector}/action/resolve-now` | Run `resolve-now`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/firewall/alias-list/entry/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/firewall/alias-list/entry` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "alias": "example",
  "address": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/firewall/alias-list/entry/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `add-dynamic` {#rest-action-add-dynamic}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "alias": "example",
  "address": "192.0.2.0/24",
  "owner": "example"
}
```

#### `remove-dynamic` {#rest-action-remove-dynamic}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "alias": "example",
  "address": "192.0.2.0/24",
  "owner": "example"
}
```

#### `flush-owner` {#rest-action-flush-owner}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "owner": "example"
}
```

#### `resolve-now` {#rest-action-resolve-now}

Takes no arguments: send no body, or `{}`.


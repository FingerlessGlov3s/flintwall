---
title: "Aliases"
description: "A named set of addresses of both families, with a type saying where they come from."
object: "/firewall/alias-list"
generated: true
---

Path: `/firewall/alias-list`

A named set of addresses of both families, with a type saying where they come from. Sets exist only for what something references.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the row, but don't compile it. |
| `name` | text, up to 32 characters |  | live | **required** Also the name of its nft sets. |
| `type` | one of host, network, url-import, url-refresh, geoip, dynamic-ipv6-host, bgp-asn, nested |  | live | **required** **fixed after creation** Where its addresses come from. Can't change once created. |
| `family` | one of both, ipv4, ipv6 | `both` | live | Which address families the alias holds: both, ipv4 or ipv6. Entries and feed lines of the other family are left out. |
| `entries` | list of text, up to 256 characters, at most 4096 |  | live | Shorthand for /entry rows, for host, network and dynamic-ipv6-host. Applies when `type` is `host` or `network` or `dynamic-ipv6-host`. |
| `members` | list of text, up to 32 characters, no repeats, at most 256 |  | live | Names of the aliases this one is the union of. Required for nested. A member may be of any type, including another nested alias. Applies when `type` is `nested`. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Feed {#group-feed}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `url` | text, up to 1024 characters |  | live | Where to fetch the feed from. Required for url-import and url-refresh. It has to be HTTPS, unless allow-http is set. Applies when `type` is `url-import` or `url-refresh`. |
| `allow-http` | yes or no | `false` | live | Allow a feed over plain HTTP. Anyone on the path can then read or change the list, so use it only on a path you trust. Applies when `type` is `url-import` or `url-refresh`. |
| `url-auth` | secret |  | live | Write-only. Sent as the feed's Authorization header, as written, such as Bearer and a token. Not sent on to another host a redirect names. A secret: shown as a reference, never as its value. Applies when `type` is `url-import` or `url-refresh`. |
| `format` | one of lines | `lines` | live | One address or prefix per line, with # and ; comments, and anything after the address ignored. Applies when `type` is `url-import` or `url-refresh`. |
| `refresh-interval` | duration, 5m to 30d | `1d` | live | How often a url-refresh alias fetches its feed again. It has no effect on url-import, which fetches only when you run refresh. Applies when `type` is `url-refresh`. |
| `max-entries` | int, 1 to 1000000 | `200000` | live | The most entries a feed may hold. A feed with more is refused, and the previous entries stay in use. Applies when `type` is `url-import` or `url-refresh`. |
| `max-shrink` | int, 0 to 100 percent | `50` | live | Percent. A fetch with this many fewer entries than the last good one is refused, as the feed is probably damaged, and the previous entries stay in use. Applies when `type` is `url-import` or `url-refresh`. |
| `min-prefix-v4` | int, 0 to 32 | `8` | live | The shortest IPv4 prefix length a feed entry may have. A broader entry makes the fetch fail, so a bad feed can't cover half the internet. Applies when `type` is `url-import` or `url-refresh`. |
| `min-prefix-v6` | int, 0 to 128 | `19` | live | The shortest IPv6 prefix length a feed entry may have, as min-prefix-v4 does for IPv4. Applies when `type` is `url-import` or `url-refresh`. |

### Database {#group-database}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `geoip-country` | list of text, up to 7 characters, no repeats, at most 256 |  | live | Two-letter country codes, or unknown for addresses the database can't place. A geoip alias needs this or geoip-continent. A commit's history keeps the codes, not the prefixes they expanded to. Applies when `type` is `geoip`. |
| `geoip-continent` | list of one of AF, AN, AS, EU, NA, OC, SA, no repeats, at most 7 |  | live | Continents, by the database's continent code: every network located in one, beside any countries. Where the network is, whatever match-on says, as that's all the database gives. Applies when `type` is `geoip`. |
| `asn` | list of int, 1 to 4294967295, no repeats, at most 256 |  | live | AS numbers whose announced prefixes the alias holds. Required for bgp-asn. Applies when `type` is `bgp-asn`. |
| `asn-source` | one of database | `database` | live | Where AS data comes from. Only database, /firewall/ip-database's AS file, is built so far. Applies when `type` is `bgp-asn`. |

### Dynamic {#group-dynamic}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `interface` | text, up to 15 characters |  | live | The interface whose current IPv6 prefixes the alias is built from. Required for dynamic-ipv6-host. Applies when `type` is `dynamic-ipv6-host`. |
| `include-ula` | yes or no | `false` | live | Include the interface's unique local (fc00::/7) prefixes too. Off, only global ones are used. Applies when `type` is `dynamic-ipv6-host`. |
| `include-deprecated` | yes or no | `true` | live | Hosts still use an old prefix until it expires, so it stays in the set. Applies when `type` is `dynamic-ipv6-host`. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `data-state` | state | ok when the data is current, stale when a feed or database is older than allowed but still in use, unavailable when there is none. |
| `unresolved-hostnames` | list of text, up to 256 characters, at most 4096 | Hostnames among its entries, and its members' entries, with no answer and none kept from before. What a rule does with them is the rule's unresolved-hostname. |
| `count-v4` | gauge | How many IPv4 ranges the alias holds, after adjacent and overlapping ones are merged. |
| `count-v6` | gauge | How many IPv6 ranges the alias holds, after adjacent and overlapping ones are merged. |
| `count-dynamic` | gauge | How many entries were added without a commit, by an addon or service, and so aren't in the configuration. |
| `referenced-by` | list of text, up to 256 characters, at most 4096 | The rules, NAT rows, mangle rows and parent aliases that use this alias. |
| `member-of` | list of text, up to 256 characters, at most 4096 | The nested aliases that list this one as a member. |
| `last-fetch` | time | When the feed was last fetched, successful or not. Empty on other types. |
| `last-success` | time | When a fetch last succeeded. Empty on other types. |
| `last-error` | text, up to 256 characters | Why the last fetch failed. Empty when it succeeded, and on other types. |
| `next-fetch` | text, up to 256 characters | When a url-refresh alias fetches next. Empty on other types. |
| `current-prefixes` | list of prefix, at most 4096 | The interface's IPv6 prefixes in use now, which the entries' host parts are joined to. Empty on other types. |
| `countries` | list of text, up to 256 characters, at most 4096 | The country codes a geoip alias selects, from geoip-country. Empty on other types. |
| `as-names` | list of text, up to 256 characters, at most 4096 | The AS numbers a bgp-asn alias selects, written AS\<number>. Empty on other types. |

## Actions

### `lookup` {#action-lookup}

Which aliases is this address in, why, and which rules use them.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `address` | address |  | live | **required** An IPv4 or IPv6 address. |
| `source` | one of running, candidate |  | live | Which configuration to look in: running, what the box uses now (the default), or candidate, a set of changes not yet committed, to see what they would do. |
| `candidate` | text, up to 64 characters |  | live | With source=candidate: which candidate, by its id. Left empty, a window uses its own. |

### `refresh` {#action-refresh}

url-refresh: fetch now. url-import: fetch again, and put the result in the candidate.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | Where url-import's result goes. |

### `show-entries` {#action-show-entries}

The addresses the alias holds now, after nesting, feeds and lookups, one range or address each, a page at a time.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `offset` | int, 0 to 1099511627776 |  | live | How many entries to skip: where the page starts. |
| `limit` | int, 1 to 100000 |  | live | How many entries the page has. 1000 if unset. |
| `filter` | text, up to 64 characters |  | live | Only the entries that hold this address, or whose text holds this text. total counts these. |

### `expand` {#action-expand}

The tree of a nested alias, with counts.

### `compile` {#action-compile}

The nft sets, without applying.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | A candidate's id. Without one, this compiles what's running. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/alias-list` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/firewall/alias-list` | Stage a new row. |
| `GET` | `/rest/firewall/alias-list/{selector}` | Read one row. |
| `PATCH` | `/rest/firewall/alias-list/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/firewall/alias-list/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/firewall/alias-list/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/firewall/alias-list/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/firewall/alias-list/{selector}/action/lookup` | Run `lookup`. |
| `POST` | `/rest/firewall/alias-list/{selector}/action/refresh` | Run `refresh`. |
| `POST` | `/rest/firewall/alias-list/{selector}/action/show-entries` | Run `show-entries`. |
| `POST` | `/rest/firewall/alias-list/{selector}/action/expand` | Run `expand`. |
| `POST` | `/rest/firewall/alias-list/{selector}/action/compile` | Run `compile`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/firewall/alias-list/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/firewall/alias-list/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/firewall/alias-list` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "type": "host"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. These can be set when the row is created and not changed after: `type`.

### Changing a row

`PATCH /rest/firewall/alias-list/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `lookup` {#rest-action-lookup}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "address": "2001:db8::1"
}
```

#### `refresh` {#rest-action-refresh}

Every argument is optional; one is shown.

```json
{
  "candidate": "example"
}
```

#### `show-entries` {#rest-action-show-entries}

Every argument is optional; one is shown.

```json
{
  "offset": 0
}
```

#### `expand` {#rest-action-expand}

Takes no arguments: send no body, or `{}`.

#### `compile` {#rest-action-compile}

Every argument is optional; one is shown.

```json
{
  "candidate": "example"
}
```


---
title: "Zone policy"
description: "One row per ordered pair of zones: default action, tracking, logging and offload."
object: "/firewall/policy"
generated: true
---

Path: `/firewall/policy`

One row per ordered pair of zones: default action, tracking, logging and offload. A pair with no row denies, apart from self to a zone, which accepts.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `from` | reference to `/firewall/zone`, or one of self, any |  | live | **required** A zone, or self. |
| `to` | reference to `/firewall/zone`, or one of self, any |  | live | **required** A zone, or self. from=to is the same-zone pair. |
| `default-action` | one of accept, drop, reject | `drop` | live | What happens to a packet in this pair that no rule accepted, dropped or rejected: drop, reject (as reject-with says) or accept. It is the pair's last row. A pair with no policy row at all drops. |
| `reject-with` | one of icmp-admin-prohibited, icmp-no-route, icmp-address-unreachable, icmp-port-unreachable | `icmp-admin-prohibited` | live | The answer a rejected packet gets, with default-action=reject: an ICMP error. A TCP reset is a rule's choice, with protocol=tcp. |
| `tracking` | one of stateful, stateless | `stateful` | flap | stateful follows connections, so replies are let back in without a rule. stateless doesn't: every direction needs its own rules. Changing it makes existing connections stop matching until they reopen, and the reply pair should be set the same. |
| `offload` | yes or no | `false` | live | yes lets established TCP and UDP connections in this pair skip the rules through the kernel's flowtable, for speed. Needs flow-offload on in /firewall/settings. Rules no longer see their later packets. |
| `established-pin` | yes or no | `true` | live | Established packets only pass in the pair the connection started in, so a connection allowed from one zone can't be used from another. Turn it off only if you know why. |
| `ct-timeout-policy` | list of text, up to 32 characters, at most 4 |  | live | Names of /firewall/ct-timeout-policy rows to apply to every connection this pair accepts, at most one per protocol and family. A rule's own policy comes after, and wins. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Logging {#group-logging}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `log-default` | yes or no | `false` | live | Log packets the default action catches, with a stable prefix, fw:\<from>>\<to>:default. |
| `log-default-rate` | text, up to 32 characters |  | live | The most default-action log lines a second, minute, hour or day, such as 10/second:20 with a burst. Limits only the log, not the action. Unset uses /firewall/settings log-rate. |
| `log-default-per-source` | text, up to 32 characters | `none` | live | A budget for each source network, its /24 or /64, spent ahead of the shared limit on log-default and the pair's rules' log=yes lines, so one source, or a flood spoofed inside one network, can't take every line. Burst 2 unless given. 65,536 networks per family, kept 60 s. |
| `log-invalid` | yes or no | `false` | live | Log the packets implicit-invalid-drop drops, with the prefix fw:\<from>>\<to>:invalid-drop. |

### Implicit rows {#group-implicit-rows}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `implicit-established` | yes or no | `true` | live | Accept packets of established and related connections ahead of the rules, so replies get back. Turning this off breaks most traffic. |
| `implicit-invalid-drop` | yes or no | `true` | live | Drop packets that connection tracking calls invalid, ahead of the rules: out of window, bad checksum, or part of no connection. |
| `implicit-icmp-errors` | yes or no | `true` | live | Accept ICMP errors about an established connection, such as destination unreachable and packet too big, ahead of the rules. Turning this off breaks path MTU discovery. |

### Connection limit {#group-connection-limit}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `source-connection-limit` | text, up to 9 characters | `auto` | live | The most connections a source holds in this pair: its next new ones are refused, while those it has, and every other source, carry on. auto is 1,024 on a pair from a zone with role=wan and none elsewhere. Only connections opened since the limit last changed are counted. Stateful only. |
| `source-connection-limit-ipv4-prefix` | int, 1 to 32 | `32` | live | IPv4 sources are grouped by this prefix: 32 is each address, 24 a /24 sharing one limit. |
| `source-connection-limit-ipv6-prefix` | int, 1 to 128 | `64` | live | IPv6 sources are grouped by this prefix: 64 by default, as a host's privacy addresses are many in one /64; 56 or 48 for a site. |
| `source-connection-limit-family` | one of both, ipv4, ipv6 | `both` | live | The families the limit is on: both, ipv4 or ipv6. The other family has no limit. |
| `source-connection-limit-action` | one of drop, reject | `drop` | live | What a new connection over the limit gets: reject sends a TCP reset, or ICMP administratively prohibited, which a flood then gets back too. |
| `source-connection-limit-log` | yes or no | `false` | live | Log a refusal, under log-default-rate and the pair's per-source budget, with the prefix fw:\<from>>\<to>:source-connection-limit. |
| `source-connection-limit-size` | int, 1024 to 1048576 count | `65536` | live | How many sources, or prefixes, each family's set tracks at once. A source past that is counted in source-connection-limit-untracked and gets source-connection-limit-when-full. |
| `source-connection-limit-when-full` | one of accept, drop | `accept` | live | What a new source gets while its family's set is full: accept leaves it to the rules, unlimited, and drop refuses it. |

### Connection rate {#group-connection-rate}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `source-connection-rate` | text, up to 32 characters | `auto` | live | The most new connections a source opens in this pair a second or a minute, with a burst (one second's or minute's worth unless given): past it, its next new ones are refused, while those it has, and every other source, carry on. Counts what the connection count can't, connections opened and closed quickly, each of which holds a table entry for tcp-time-wait-timeout. auto is 25/second:1000 on a pair from a zone with role=wan and none elsewhere. Stateful only. |
| `source-connection-rate-ipv4-prefix` | int, 1 to 32 | `32` | live | IPv4 sources are grouped by this prefix: 32 is each address, 24 a /24 sharing one rate. |
| `source-connection-rate-ipv6-prefix` | int, 1 to 128 | `64` | live | IPv6 sources are grouped by this prefix: 64 by default, as a host's privacy addresses are many in one /64; 56 or 48 for a site. |
| `source-connection-rate-family` | one of both, ipv4, ipv6 | `both` | live | The families the rate is on: both, ipv4 or ipv6. The other family has no rate limit. |
| `source-connection-rate-action` | one of drop, reject | `drop` | live | What a new connection over the rate gets: reject sends a TCP reset, or ICMP administratively prohibited, which a flood then gets back too. |
| `source-connection-rate-log` | yes or no | `false` | live | Log a refusal, under log-default-rate and the pair's per-source budget, with the prefix fw:\<from>>\<to>:source-connection-rate. |
| `source-connection-rate-size` | int, 1024 to 1048576 count | `65536` | live | How many sources, or prefixes, each family's set tracks at once; a quiet one's entry goes after a minute, or after its burst would have refilled if that's longer. A source past that is counted in source-connection-rate-untracked and gets source-connection-rate-when-full. |
| `source-connection-rate-when-full` | one of accept, drop | `accept` | live | What a new source gets while its family's set is full: accept leaves it to the rules, unlimited, and drop refuses it. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `verdict` | text, up to 256 characters | What this pair does with a packet no rule matches: the default action, or deny when there is no policy row. |
| `explicit` | yes or no | True when this pair has a policy row, false when it is only the built-in default. |
| `rule-count` | gauge | How many firewall rules apply to this pair. |
| `exception-count` | gauge | How many of those rules match only some of the pair's traffic, because they name an address, alias or interface. |
| `implicit-row-count` | gauge | How many implicit rows (established, invalid, ICMP errors and so on) the pair compiles to. |
| `packets` | counter | Packets that reached this pair. |
| `bytes` | counter | Bytes of the packets that reached this pair. |
| `default-hits` | counter | Packets the default action caught, as no rule did. |
| `default-last-hit` | time | When the default action's counter was last seen to move: the read that saw it, an RFC 3339 time. Hits are seen when the counters are read for a status, so it is within last-hit-within seconds before this. Left out until it has moved while watched. |
| `default-last-hit-within` | timespan | How long before last-hit the hit could have been: the time between the two reads that saw the counter move. |
| `default-last-hit-since` | time | From when the counter has been watched: the core's first read of it, or the read after it was last reset (reset-counters, or the table loaded anew as at a start). A commit keeps a row's counter. |
| `default-last-hit-before` | yes or no | True when the counter already had packets when the watch began, so it was hit at some time before last-hit-since. |
| `stateless-miss` | counter | Packets dropped in a stateless pair because no rule matched them but connection tracking had seen them. Above 0 means the stateless classifier disagreed with the real route. |
| `untracked-drop` | counter | Packets dropped in a stateful pair because connection tracking skipped them. Above 0 means the stateless classifier disagreed with the real route. |
| `log-lines` | counter | Log lines the pair's own log rows wrote: log-default, log-invalid, and the untracked-drop and stateless-miss drops. |
| `log-suppressed` | counter | Packets those rows didn't log: over their rate limit, or the per-source budget. |
| `log-per-source-held` | counter | Of those, what a source network's own budget kept out (log-default-per-source). |
| `log-per-source-set-full` | counter | Packets from a network the budget's full set had no room for, left to the shared limit alone. |
| `log-per-source-networks` | gauge | How many source networks the per-source log budget tracks now, both families, out of 65,536 each. |
| `source-connection-limit-effective` | text, up to 256 characters | The per-source limit as compiled, or none and why. |
| `source-connection-limit-refused` | counter | Packets of new connections the limit refused. |
| `source-connection-limit-sources` | gauge | Sources, or prefixes, holding connections the limit counts now, both families. |
| `source-connection-limit-untracked` | counter | Packets of new connections from a source the full set had no room for, which got source-connection-limit-when-full. |
| `source-connection-limit-over` | list of text, up to 256 characters, at most 4096 | Sources, or prefixes, refused in the last minute: how many packets, and when last. |
| `source-connection-rate-effective` | text, up to 256 characters | The per-source rate as compiled, or none and why. |
| `source-connection-rate-refused` | counter | Packets of new connections the rate refused. |
| `source-connection-rate-sources` | gauge | Sources, or prefixes, that opened a connection in this pair lately (their entry hasn't timed out), both families. |
| `source-connection-rate-untracked` | counter | Packets of new connections from a source the full set had no room for, which got source-connection-rate-when-full. |
| `source-connection-rate-over` | list of text, up to 256 characters, at most 4096 | Sources, or prefixes, refused in the last minute: how many packets, and when last. |
| `unreadable` | list of text, up to 256 characters, at most 4096 | Counts above that couldn't be read from the kernel, and why. They are left out, not shown as 0. |
| `findings` | list of text, up to 256 characters, at most 4096 | Warnings and errors from the configuration check that name this pair. |
| `interfaces` | list of text, up to 256 characters, at most 4096 | For a same-zone pair (A to A): the interfaces in the zone, which traffic between is judged by this pair. |
| `note` | text, up to 256 characters | For a same-zone pair (A to A): in words, whether those interfaces can really talk to each other, as being in one zone suggests they can. |
| `unzoned-interfaces` | list of text, up to 256 characters, at most 4096 | Interfaces that are in no zone, so can't pass traffic. Shown at the top of the matrix. |
| `lint-findings` | list of text, up to 256 characters, at most 4096 | Every warning and error from the configuration check, with its code and text. |

## Actions

### `matrix` {#action-matrix}

A table with one row for every ordered pair of zones, whether it has a policy row or not.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | A candidate's id. Without one, this compiles what's running. |

### `compile` {#action-compile}

Show the exact nft one pair compiles to, without applying it. Checks it with nft -c.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `from` | text, up to 32 characters |  | live | The pair's from zone. Give it with to to compile a pair that has no policy row. |
| `to` | text, up to 32 characters |  | live | The pair's to zone. Give it with from. |
| `candidate` | text, up to 64 characters |  | live | A candidate's id. Without one, this compiles what's running. |

### `reset-counters` {#action-reset-counters}

Zero the packet and byte counters of this pair, or of every pair with no row given.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-FW-03` | A duplicate `from` and `to` is an error. |
| `E-FW-04` | `any` in `from` or `to` is an error. |
| `E-FW-05` | NAT rule "{nat}" can apply to stateless zone pair {from} -> {to}. Stateless traffic has no connection tracking, so NAT cannot translate it. Set tracking=stateful on that pair, or narrow the rule with in-zone, out-zone or an address match so it cannot apply. |
| `E-FW-06` | `offload=yes` with `tracking=stateless` is an error. Flow offload needs a conntrack entry. |
| `E-FW-07` | A rule with `helper` in a pair with `tracking=stateless` is an error, as a helper needs conntrack. |
| `E-FW-12` | `tracking=stateless` on a pair involving `self` is an error in MVP. See P4. |
| `W-FW-03` | Zone pair {a} -> {b} is stateless but {b} -> {a} is stateful. Replies will be tracked as new connections. Set tracking=stateless on {b} -> {a}. |
| `W-FW-04` | Zone pair {a} -> {b} is stateless and {b} -> {a} has no accept rule. Replies will be denied. Add rules in both directions, or use both-directions. |
| `W-FW-05` | A classifier mismatch risk is a warning. `Zone pair {a} -> {b} is stateless, but route "{route}" or rule "{rule}" selects on {selector}, which the stateless classifier cannot see. Some traffic may be denied as stateless-miss or untracked-drop.` It fires for a `/routing/rule` with an input-interface or port selector, or a mark set after raw priority, whose source could overlap zone `{a}`. |
| `W-FW-07` | Zone pair {a} -> {b} has offload on and established-pin on. Offloaded packets skip the pin check, and a flow sent over PPPoE or a bridge is not torn down by a route change. Set offload=no for a strict kill switch. |
| `W-FW-08` | An implicit row turned off is a warning that names what breaks. |
| `E-FW-13` | Offload over a shaped path needs care. See the offload section of qos.md for the check on PPPoE. |
| `E-FW-58` | A `source-connection-limit` count on a stateless pair is an error: it counts conntrack's connections, which a stateless pair doesn't have. `auto` there is off, and status says why. |
| `W-FW-64` | A pair's `source-connection-limit`, set or `auto`'s 1,024, more than a sixteenth of a set `max-entries` is a warning: that few sources could fill the table, and a full table refuses the box's own new connections too. Not checked with `max-entries` unset, as the RAM it follows isn't known to the check. |
| `W-FW-65` | `source-connection-limit=none` on a stateful pair from a zone with `role=wan` is a warning: one source can then fill the table. |
| `E-FW-59` | A `source-connection-rate` on a stateless pair is an error, as for the count. `auto` there is off, and status says why. |
| `E-FW-60` | {field} {value} is out of range: {why} |
| `W-FW-66` | A pair's `source-connection-rate`, set or `auto`'s, at which one source leaves more closed connections in the table than a sixteenth of a set `max-entries` is a warning: the closed ones are the rate a second times `tcp-time-wait-timeout`, plus the burst. Not checked with `max-entries` unset. |
| `W-FW-67` | `source-connection-rate=none` on a stateful pair from a zone with `role=wan` is a warning: one source opening and closing quickly can then fill the table with closed entries. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/policy` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/firewall/policy` | Stage a new row. |
| `GET` | `/rest/firewall/policy/{selector}` | Read one row. |
| `PATCH` | `/rest/firewall/policy/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/firewall/policy/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/firewall/policy/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/firewall/policy/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/firewall/policy/{selector}/action/matrix` | Run `matrix`. |
| `POST` | `/rest/firewall/policy/{selector}/action/compile` | Run `compile`. |
| `POST` | `/rest/firewall/policy/{selector}/action/reset-counters` | Run `reset-counters`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/firewall/policy/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/firewall/policy` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "from": "example",
  "to": "example"
}
```

`from` names a row of `/firewall/zone`, by its key, or its id.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/firewall/policy/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `matrix` {#rest-action-matrix}

Every argument is optional; one is shown.

```json
{
  "candidate": "example"
}
```

#### `compile` {#rest-action-compile}

Every argument is optional; one is shown.

```json
{
  "from": "example"
}
```

#### `reset-counters` {#rest-action-reset-counters}

Takes no arguments: send no body, or `{}`.


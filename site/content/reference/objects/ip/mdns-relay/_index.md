---
title: "mDNS relay"
description: "Relays mDNS discovery one way, by service type, from where devices are to where clients are."
object: "/ip/mdns-relay"
generated: true
---

Path: `/ip/mdns-relay`

Relays mDNS discovery one way, by service type, from where devices are to where clients are. The IoT side learns nothing of the LAN, and casting itself still needs a firewall rule.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the rule, and stop relaying. |
| `name` | text, up to 64 characters |  | live | **required** The rule's name. |
| `from` | list of text, up to 15 characters, no repeats, at most 64 |  | live | **required** The interfaces the devices are on: where discovery is relayed from. |
| `to` | list of text, up to 15 characters, no repeats, at most 64 |  | live | **required** The interfaces the clients are on: where discovery is relayed to. |
| `direction` | one of one-way, both | `one-way` | live | one-way relays from from to to. both also relays to's services back to from, with the same filters. |
| `services` | list of text, up to 64 characters, no repeats, at most 64 |  | live | **required** Service types to relay, such as _googlecast._tcp, or any. any tells to everything from has. |
| `family` | one of both, ipv4, ipv6 | `both` | live | Which multicast groups to relay: 224.0.0.251 (ipv4), ff02::fb (ipv6), or both. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Filters {#group-filters}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `from-address` | list of text, up to 256 characters, no repeats, at most 256 |  | live | Only answers from these addresses, prefixes, or host and network aliases are relayed. Empty is any. |
| `instance-name` | list of text, up to 64 characters, no repeats, at most 64 |  | live | Patterns for instance names, * matching any run of characters, without case. Empty is any. |
| `rate-limit` | int, 1 to 10000 packet/s | `50` | live | Packets a second, per family, that the rule relays. What's over is dropped and counted. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | running, waiting (some of the rule's interfaces aren't there) or disabled. |
| `waiting` | list of text, up to 65536 characters | The rule's interfaces that aren't there. |
| `queries-relayed` | json | mDNS queries relayed, per family. |
| `answers-relayed` | json | mDNS answers relayed, per family. |
| `goodbyes-relayed` | json | Records with a TTL of 0 (a device going away) relayed, per family. |
| `dropped` | json | Packets dropped, counted by reason. |
| `seen` | json | Each service instance relayed: name, type, host, addresses, interface, last seen. |
| `name-conflicts` | json | Each name not relayed because a host on the other side claims it. |

## Actions

### `browse` {#action-browse}

What's on from for the rule's types now, without relaying anything.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `wait` | duration, 100ms to 10s | `2s` | live | How long to listen for answers. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/mdns-relay` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/mdns-relay` | Stage a new row. |
| `GET` | `/rest/ip/mdns-relay/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/mdns-relay/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/mdns-relay/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/mdns-relay/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ip/mdns-relay/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ip/mdns-relay/{selector}/action/browse` | Run `browse`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/mdns-relay/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/ip/mdns-relay/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ip/mdns-relay` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "from": ["example"],
  "to": ["example"],
  "services": ["example"]
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/mdns-relay/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `browse` {#rest-action-browse}

Every argument is optional; one is shown.

```json
{
  "wait": "100ms"
}
```


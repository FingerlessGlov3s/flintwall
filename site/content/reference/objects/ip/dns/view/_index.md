---
title: "DNS resolver views"
description: "A resolver of its own for one firewall zone's clients: it answers on the zone's interfaces in place of the main resolver, forwards only to its own servers and those published into it, such as a VPN provider's in-tunnel resolvers, and sends only from outgoing-interface's addresses."
object: "/ip/dns/view"
generated: true
---

Path: `/ip/dns/view`

A resolver of its own for one firewall zone's clients: it answers on the zone's interfaces in place of the main resolver, forwards only to its own servers and those published into it, such as a VPN provider's in-tunnel resolvers, and sends only from outgoing-interface's addresses. With no server or no address it doesn't answer, rather than asking anywhere else.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | restart | Keep the row, but run no resolver for it: the main resolver answers the zone again. |
| `name` | text, up to 32 characters |  | restart | **required** Its name. unbound's files for it are under the view's own directory. |
| `zone` | text, up to 16 characters |  | restart | **required** The firewall zone whose clients it answers, on the addresses /ip/address gives the zone's interfaces. The main resolver stops listening there, and refuses the zone's prefixes. |
| `outgoing-interface` | text, up to 15 characters |  | restart | **required** Where its queries leave from: outgoing-interface takes this interface's addresses, configured or published, such as a VPN tunnel's. With the tunnel down, its routing's blackhole fails lookups rather than letting them out elsewhere. |
| `servers` | list of text, up to 300 characters, at most 32 |  | live | Its own upstreams, as address[@port][#tls-name], asked before the published ones. |
| `use-published` | yes or no | `true` | live | Also forward to the servers published into this view in /ip/dns/view-server, such as the resolvers vpn-manager's provider gives each tunnel. |
| `use-tls` | yes or no | `false` | live | DNS over TLS to servers, port 853 unless one says otherwise. Each needs its #tls-name, so published servers, which have none, aren't used. |
| `tcp-upstream` | yes or no | `false` | live | Ask upstream over TCP only. |
| `dnssec` | yes or no | `true` | live | Validate, from the root's key, as the main resolver does. |
| `local-records` | yes or no | `true` | live | Answer /ip/dns/static's records here too, so a name the operator defined answers the same in every zone. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | running, stopped, or waiting with why: no servers, or no outgoing address. |
| `pid` | id | Its unbound's process. |
| `listen` | list of text, up to 256 characters, at most 65536 | The addresses it answers on: the zone's interfaces'. |
| `outgoing` | list of text, up to 256 characters, at most 65536 | The addresses its queries leave from. |
| `servers` | list of text, up to 256 characters, at most 65536 | What it forwards to now: its own servers, then the published ones, each saying which. |
| `refused-servers` | list of text, up to 256 characters, at most 65536 | Published servers left out, and why, such as having no TLS name with use-tls. |
| `ipv6` | text, up to 256 characters | ok, or why the zone's IPv6 has no way out of the tunnel. |

## Actions

### `flush-cache` {#action-flush-cache}

Empty this view's cache.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-DNS-22` | `zone` names no firewall zone. |
| `E-DNS-23` | Two views for one zone. |
| `E-DNS-24` | `outgoing-interface` is one of the view's own zone's interfaces. |
| `E-DNS-2` | `use-tls=yes` and one of `servers` has no `#tls-name`. |
| `W-DNS-12` | An `/ip/dns/access` entry names a view's zone: the main resolver refuses that zone whatever it says. |
| `W-DNS-13` | A view's zone gets IPv6, an IPv6 address or one from a pool on its interfaces, and the outgoing interface has no IPv6 address in the config. Unless what publishes its addresses gives it one, the zone's IPv6 has no way out but the blackhole. The warning names the zone, and the view's `ipv6` status says what's true now. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dns/view` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/dns/view` | Stage a new row. |
| `GET` | `/rest/ip/dns/view/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/dns/view/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/dns/view/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/dns/view/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ip/dns/view/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ip/dns/view/{selector}/action/flush-cache` | Run `flush-cache`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/dns/view/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/ip/dns/view/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ip/dns/view` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "zone": "example",
  "outgoing-interface": "eth0"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/dns/view/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `flush-cache` {#rest-action-flush-cache}

Takes no arguments: send no body, or `{}`.


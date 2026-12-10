---
title: "DNS forwards"
description: "Conditional forwarding: a zone's queries go to its own servers, such as an internal domain or a reverse zone."
object: "/ip/dns/forward"
generated: true
---

Path: `/ip/dns/forward`

Conditional forwarding: a zone's queries go to its own servers, such as an internal domain or a reverse zone.

Any number of rows. A row is named by `zone`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the row, but leave it out of unbound's config. |
| `zone` | text, up to 253 characters |  | live | **required** A DNS name, or an IP prefix on an octet or nibble boundary, which becomes its reverse zone. |
| `servers` | list of text, up to 300 characters, at most 32 |  | live | **required** The zone's own servers, each as address[@port][#tls-name]. |
| `dnssec` | yes or no | `false` | live | yes validates this zone. no, the default, marks it domain-insecure, as internal zones are usually unsigned. |
| `use-tls` | yes or no | `false` | live | DNS over TLS to these servers. |
| `use-tcp` | yes or no | `false` | live | Over TCP only, for a server that won't answer UDP. |
| `forward-first` | yes or no | `false` | live | If a server answers SERVFAIL, resolve the name the ordinary way instead. |
| `no-cache` | yes or no | `false` | live | Don't cache this zone's answers. |
| `allow-private` | yes or no | `true` | live | private-domain: the zone may answer with private addresses, which rebind-protection would otherwise strip. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `active` | yes or no | unbound has it, from list_forwards. |
| `effective-zone` | text, up to 256 characters | The zone, a prefix turned into its reverse zone. |
| `nodefault-emitted` | yes or no | It overrides one of unbound's built-in local zones, such as a private reverse zone. |

## Actions

### `test` {#action-test}

Asks each server for the zone's SOA, and says what each answered.

### `flush` {#action-flush}

Forget the zone's cached answers.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-DNS-11` | Two enabled entries for one zone, a prefix counted as its reverse zone. |
| `E-DNS-8` | A prefix that is not on an octet boundary for IPv4, or on a nibble boundary for IPv6. |
| `E-DNS-2` | `use-tls=yes` with a server that has no `#tls-name`. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dns/forward` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/dns/forward` | Stage a new row. |
| `GET` | `/rest/ip/dns/forward/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/dns/forward/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/dns/forward/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/dns/forward/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ip/dns/forward/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ip/dns/forward/{selector}/action/test` | Run `test`. |
| `POST` | `/rest/ip/dns/forward/{selector}/action/flush` | Run `flush`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/dns/forward/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `zone`: `/rest/ip/dns/forward/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ip/dns/forward` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "zone": "example",
  "servers": ["192.0.2.53"]
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/dns/forward/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `test` {#rest-action-test}

Takes no arguments: send no body, or `{}`.

#### `flush` {#rest-action-flush}

Takes no arguments: send no body, or `{}`.


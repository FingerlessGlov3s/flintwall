---
title: "DNS update servers"
description: "An authoritative DNS server that takes dynamic updates (RFC 2136) signed with TSIG, for ACME's dns-01."
object: "/system/certificate/dns-update"
generated: true
---

Path: `/system/certificate/dns-update`

An authoritative DNS server that takes dynamic updates (RFC 2136) signed with TSIG, for ACME's dns-01. Other DNS hosts' APIs are addons.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 64 characters |  | live | **required** What certificates call it. |
| `server` | address |  | live | **required** The primary server's address, IPv4 or IPv6. |
| `port` | int, 1 to 65535 | `53` | live | The server's DNS port, UDP or TCP. |
| `zone` | text, up to 253 characters |  | live | **required** The zone the challenge records go in. |
| `tsig-key-name` | text, up to 253 characters |  | live | **required** The TSIG key's name, as the server has it. |
| `tsig-algorithm` | one of hmac-sha1, hmac-sha224, hmac-sha256, hmac-sha384, hmac-sha512 | `hmac-sha256` | live | The TSIG algorithm. |
| `tsig-secret` | secret |  | live | The TSIG key's secret, write-only. A secret: shown as a reference, never as its value. |
| `transport` | one of udp, tcp | `udp` | live | udp, with TCP when a reply is cut short, or TCP alone. |
| `ttl` | int, 1 to 86400 s | `60` | live | The challenge record's TTL. |
| `check-visible` | yes or no | `true` | live | Ask the server for the record before telling the CA, so a slow server can't fail the challenge. |
| `propagation-delay` | duration, 0s to 1h | `0s` | live | How long to wait after that, for secondaries the CA may ask instead. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `last-update` | time | When an update was last sent. |
| `last-result` | text, up to 131072 characters | What the server said. |
| `last-error` | text, up to 131072 characters | The last refusal, with its rcode and TSIG error. |
| `updates` | text, up to 131072 characters | Updates sent. |
| `failures` | text, up to 131072 characters | Updates refused or unanswered. |

## Actions

### `test` {#action-test}

Add a TXT record at _flintwall-test in the zone, read it back, and take it away, to check the key and the server's policy.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/certificate/dns-update` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/certificate/dns-update` | Stage a new row. |
| `GET` | `/rest/system/certificate/dns-update/{selector}` | Read one row. |
| `PATCH` | `/rest/system/certificate/dns-update/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/certificate/dns-update/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/certificate/dns-update/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/certificate/dns-update/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/system/certificate/dns-update/{selector}/action/test` | Run `test`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/certificate/dns-update/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/system/certificate/dns-update/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/certificate/dns-update` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "server": "2001:db8::1",
  "zone": "example.org",
  "tsig-key-name": "example.org"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/certificate/dns-update/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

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


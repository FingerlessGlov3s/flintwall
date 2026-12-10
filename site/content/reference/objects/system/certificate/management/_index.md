---
title: "Management certificate"
description: "The certificate management services use unless told otherwise, issued by the box CA for the box's name and the addresses of zones with management."
object: "/system/certificate/management"
generated: true
---

Path: `/system/certificate/management`

The certificate management services use unless told otherwise, issued by the box CA for the box's name and the addresses of zones with management. It's made again, with no commit, when those change.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `include-host-name` | yes or no | `true` | live | The box's name from /system/identity. |
| `include-addresses` | yes or no | `true` | live | The addresses of interfaces in zones with any management service, as /ip/address has them. |
| `extra-names` | list of text, up to 253 characters, no repeats, at most 32 |  | live | More DNS names and addresses, such as the box's name in a domain. |
| `key-type` | one of ec, rsa | `ec` | live | The key's type. Browsers take no Ed25519 server certificate. |
| `key-size` | one of auto, prime256v1, secp384r1, secp521r1, 2048, 3072, 4096 | `auto` | live | As a certificate's key-size. |
| `days-valid` | int, 1 to 825 | `397` | live | Its lifetime: browsers take at most 825 days from a CA a user added. |
| `renew-before` | duration, 1h to 3650d, or one of auto | `auto` | live | How long before the end it's made again. auto is two thirds of the way through. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | text, up to 131072 characters | ok, or why it couldn't be made. |
| `fingerprint` | text, up to 131072 characters | SHA-256 of the certificate. |
| `serial-number` | text, up to 131072 characters | Its serial number. |
| `subject` | text, up to 131072 characters | Its subject. |
| `issuer` | text, up to 131072 characters | The box CA. |
| `names` | list of text, up to 1024 characters | The DNS names and addresses the certificate holds. |
| `uncovered` | list of text, up to 1024 characters | Names the box CA's constraints don't permit, so they're left out. |
| `invalid-before` | text, up to 131072 characters | When it starts, UTC. |
| `invalid-after` | text, up to 131072 characters | When it ends, UTC. |
| `expires-after` | timespan | Time left. |
| `key-type` | text, up to 131072 characters | The key's type and size. |
| `certificate` | text, up to 131072 characters | The certificate as PEM. |
| `last-issued` | time | When it was last made. |
| `issued-because` | text, up to 131072 characters | Why it was last made: first start, names changed, renewal, rotate or asked for. |
| `next-renewal` | text, up to 131072 characters | When it will be made again. |
| `in-use-by` | list of text, up to 1024 characters | What uses it. |

## Actions

### `renew` {#action-renew}

Make it again now.

### `export` {#action-export}

The certificate and the box CA's, as PEM. The key isn't exported.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/certificate/management` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/certificate/management` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/certificate/management` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/certificate/management/status` | Read the live status. |
| `POST` | `/rest/system/certificate/management/action/renew` | Run `renew`. |
| `POST` | `/rest/system/certificate/management/action/export` | Run `export`. |

### Changing a row

`PATCH /rest/system/certificate/management` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `renew` {#rest-action-renew}

Takes no arguments: send no body, or `{}`.

#### `export` {#rest-action-export}

Takes no arguments: send no body, or `{}`.


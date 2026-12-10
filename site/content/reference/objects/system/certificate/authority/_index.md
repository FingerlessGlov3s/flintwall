---
title: "Box CA"
description: "The box's own CA, made on first start."
object: "/system/certificate/authority"
generated: true
---

Path: `/system/certificate/authority`

The box's own CA, made on first start. It issues the management certificate and local-ca rows, so installing it once in a browser removes the warning for good. Its key never leaves the core. A change here takes effect at rotate.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `common-name` | text, up to 64 characters |  | live | The CA's name. Empty is Flintwall CA, with the box's name and the date it was made. |
| `key-type` | one of ec, rsa | `ec` | live | The CA key's type: ec or rsa. Applies at rotate. |
| `key-size` | one of auto, prime256v1, secp384r1, secp521r1, 2048, 3072, 4096 | `auto` | live | As a certificate's key-size. |
| `days-valid` | int, 365 to 7300 | `3650` | live | The CA's lifetime in days, 365 to 7300. A longer one means a browser need not be given a new CA as often. Applies at rotate. |
| `name-constraints` | yes or no | `true` | live | Limit what the CA can issue for to the box's own names and addresses, so a browser that trusts it trusts nothing else it might sign. |
| `permitted-names` | list of text, up to 253 characters, no repeats, at most 64 |  | live | DNS suffixes and prefixes permitted beside the box's own, such as a domain or a network it will move to. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `fingerprint` | text, up to 131072 characters | SHA-256 of the CA's certificate, to check against what a browser shows. |
| `subject` | text, up to 131072 characters | The CA's name. |
| `serial-number` | text, up to 131072 characters | Its serial number. |
| `invalid-before` | text, up to 131072 characters | When it starts, UTC. |
| `invalid-after` | text, up to 131072 characters | When it ends, UTC. |
| `expires-after` | timespan | Time left. |
| `key-type` | text, up to 131072 characters | The key's type and size. |
| `constrained` | text, up to 131072 characters | yes when the certificate has name constraints. |
| `permitted` | list of text, up to 1024 characters | The names and prefixes the certificate permits. |
| `certificate` | text, up to 131072 characters | The CA's certificate as PEM, to install in a browser. |
| `differs-from-config` | text, up to 131072 characters | What's set here that the CA in use doesn't have yet, until rotate. |
| `issued` | text, up to 131072 characters | Certificates in use that it signed. |
| `created` | time | When it was made. |

## Actions

### `rotate` {#action-rotate}

Make a new CA from these settings, and issue every certificate it signs again. Browsers that trusted the old one have to be given the new one.

### `export` {#action-export}

The CA's certificate as PEM. Its key is never exported.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/certificate/authority` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/certificate/authority` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/certificate/authority` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/certificate/authority/status` | Read the live status. |
| `POST` | `/rest/system/certificate/authority/action/rotate` | Run `rotate`. |
| `POST` | `/rest/system/certificate/authority/action/export` | Run `export`. |

### Changing a row

`PATCH /rest/system/certificate/authority` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "common-name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `rotate` {#rest-action-rotate}

Takes no arguments: send no body, or `{}`.

#### `export` {#rest-action-export}

Takes no arguments: send no body, or `{}`.


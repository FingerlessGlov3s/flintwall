---
title: "ACME accounts"
description: "An account at an ACME CA, registered when a certificate first needs it."
object: "/system/certificate/acme-account"
generated: true
---

Path: `/system/certificate/acme-account`

An account at an ACME CA, registered when a certificate first needs it. Its key is made by the core and never leaves it. No CA is assumed: the directory is always named.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 64 characters |  | live | **required** What certificates call it. |
| `directory-url` | text, up to 1024 characters |  | live | **required** The CA's ACME directory, over HTTPS. |
| `contact` | list of text, up to 254 characters, no repeats, at most 8 |  | live | Email addresses the CA may write to about the account. |
| `key-algorithm` | one of es256, es384, rs256 | `es256` | live | The account key's algorithm. A change rolls the key over at the CA. |
| `terms-agreed` | yes or no | `false` | live | Agree to the CA's terms of service, which status links to. An account can't register without it. |
| `eab-key-id` | text, up to 256 characters |  | live | External Account Binding: the key id the CA gave, for a CA that needs one. |
| `eab-hmac-key` | secret |  | live | External Account Binding: the HMAC key the CA gave, write-only. A secret: shown as a reference, never as its value. |
| `trusted-certs` | list of reference to `/system/certificate`, no repeats, at most 16 |  | live | Trusted rows the CA's HTTPS server is checked against, for a private CA. Empty is the system's CA bundle. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | unregistered, valid, deactivated or failed, and why. |
| `account-url` | text, up to 131072 characters | The account's URL at the CA. |
| `contact` | list of text, up to 1024 characters | Contacts as the CA holds them. |
| `terms-of-service` | text, up to 131072 characters | The CA's terms, from its directory. |
| `website` | text, up to 131072 characters | The CA's website, from its directory. |
| `profiles` | list of text, up to 1024 characters | Profiles the CA offers. |
| `renewal-info` | text, up to 131072 characters | yes when the CA offers renewal information (RFC 9773). |
| `external-account-required` | text, up to 131072 characters | yes when the CA needs External Account Binding. |
| `key-algorithm` | text, up to 131072 characters | The key the account has at the CA. |
| `registered` | text, up to 131072 characters | When it was registered. |
| `last-error` | text, up to 131072 characters | The CA's last refusal. |

## Actions

### `deactivate` {#action-deactivate}

Deactivate the account at the CA, for good. A certificate that needs it registers a new one.

### `rotate-key` {#action-rotate-key}

Roll the account key over at the CA to a new one.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/certificate/acme-account` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/certificate/acme-account` | Stage a new row. |
| `GET` | `/rest/system/certificate/acme-account/{selector}` | Read one row. |
| `PATCH` | `/rest/system/certificate/acme-account/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/certificate/acme-account/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/certificate/acme-account/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/certificate/acme-account/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/system/certificate/acme-account/{selector}/action/deactivate` | Run `deactivate`. |
| `POST` | `/rest/system/certificate/acme-account/{selector}/action/rotate-key` | Run `rotate-key`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/certificate/acme-account/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/system/certificate/acme-account/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/certificate/acme-account` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "directory-url": "https://acme.example.org/directory"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/certificate/acme-account/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "eab-key-id": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `deactivate` {#rest-action-deactivate}

Takes no arguments: send no body, or `{}`.

#### `rotate-key` {#rest-action-rotate-key}

Takes no arguments: send no body, or `{}`.


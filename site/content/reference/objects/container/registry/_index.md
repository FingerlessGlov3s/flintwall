---
title: "Container registries"
description: "Where images may come from, and the keys their signatures must be by."
object: "/container/registry"
generated: true
---

Path: `/container/registry`

Where images may come from, and the keys their signatures must be by. No row means no pull.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 64 characters |  | live | **required** The registry's name. |
| `host` | text, up to 260 characters |  | live | **required** Host name, with an optional port. |
| `repository-prefix` | text, up to 255 characters |  | live | Only repositories under this path prefix, such as apps/, may be pulled from this registry. Unset allows all. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Authentication {#group-authentication}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `username` | text, up to 255 characters |  | live | The user name to log in to the registry with, for token or basic authentication. |
| `password` | secret |  | live | The registry password or access token. Write-only: it is never shown again. A secret: shown as a reference, never as its value. |
| `auth-hosts` | list of text, up to 253 characters, no repeats, at most 8 |  | live | Other hosts the registry may name as its token server. Any host not listed here is refused. |

### Signatures {#group-signatures}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `signature-policy` | one of require, warn, none | `require` | live | require refuses an image whose signature does not verify. warn pulls it with a warning. none checks nothing and needs force-no-signature. |
| `force-no-signature` | yes or no | `false` | live | Allow signature-policy=none, which runs images with no signature check. Warns on every commit. |
| `trusted-key` | list of text, up to 4096 characters, no repeats, at most 16 |  | live | Public keys images must be signed by: ECDSA P-256 or Ed25519, as PEM or base64 DER. List the old and new key together while rotating. |

### Transport {#group-transport}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `ca-certificate` | reference to `/system/certificate` |  | live | The /system/certificate CA that a private registry's certificate must chain to. It stays on this box, so on a pair each box names its own; ca-pem gives the CA by content for both. Unset, with no ca-pem, uses the system's certificate authorities. Stays on this box and isn't sent to an HA peer. |
| `ca-pem` | text, up to 65536 characters |  | live | The CA that a private registry's certificate must chain to, as PEM. A CA holds no key, so it is shared with the other box of a pair. Set this or ca-certificate, not both. |

### Limits {#group-limits}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `pull-timeout` | duration, 10s to 6h | `10m` | live | The longest a whole pull may take. |
| `max-image-size` | size, 1048576 to 17592186044416 bytes | `2147483648` | live | The largest image allowed, by the manifest's compressed sizes. A bigger image is refused before download. |
| `fetch-memory-max` | size, 8388608 to 17179869184 bytes | `134217728` | live | memory.max on the cgroup of the process that downloads this registry's images, one for each pull, with no swap. A pull that passes it is stopped and fails saying so. |
| `max-unpacked-size` | size, 1048576 to 70368744177664 bytes | `4294967296` | live | The largest unpacked size allowed. The count runs during unpacking, which stops and removes the dataset if the limit is passed. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `last-contact` | time | When the registry was last reached. |
| `last-error` | text, up to 65536 characters | Why the last contact or pull failed. A pull refused for size says which limit it passed. |
| `password-is-set` | text, up to 65536 characters | Whether a password is stored. It is never shown. |
| `key-fingerprints` | list of text, up to 65536 characters | The SHA-256 fingerprint of each trusted-key's DER encoding. |
| `pull-limit` | text, up to 65536 characters | The registry's rate-limit headers from the last response, if it sent any. |

## Actions

### `test` {#action-test}

Connect to the registry and authenticate, and show the error if it fails. Changes nothing.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-CT-98` | name the registry's CA by ca-certificate or by ca-pem, not both |
| `E-CT-99` | ca-pem holds no certificate: paste the CA's PEM, from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE----- |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/container/registry` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/container/registry` | Stage a new row. |
| `GET` | `/rest/container/registry/{selector}` | Read one row. |
| `PATCH` | `/rest/container/registry/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/container/registry/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/container/registry/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/container/registry/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/container/registry/{selector}/action/test` | Run `test`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/container/registry/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/container/registry/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/container/registry` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "host": "registry.example.org"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/container/registry/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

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


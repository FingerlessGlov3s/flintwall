---
title: "Root's SSH keys"
description: "Public keys root logs in over SSH with, only while /system/service/ssh root-login=key, and never by password."
object: "/system/user/root-key"
generated: true
---

Path: `/system/user/root-key`

Public keys root logs in over SSH with, only while /system/service/ssh root-login=key, and never by password. Changes apply at the next login.

Any number of rows. A row is named by `key`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the key, but don't let it log in. |
| `key` | text, up to 16384 characters |  | live | **required** **fixed after creation** One OpenSSH public key: type, base64, and a comment, which isn't kept here. DSA is refused. |
| `allowed-from` | list of prefix, no repeats, at most 64 |  | live | **required** Where this key may log in from. Required, as root has no allowed-address. A bare address is a /32 or /128. |
| `expires` | text, up to 32 characters, or one of unlimited | `unlimited` | live | After this, the key is left out and sshd's expiry-time refuses it as well. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Security key {#group-security-key}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `verify-required` | yes or no | `false` | live | A security key must verify the user too, as by a PIN. |
| `touch-required` | yes or no | `true` | live | A security key must be touched. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `key-type` | text, up to 64 characters | The key's type, saying when it's a security key. |
| `bits` | gauge | The key's size. |
| `fingerprint` | text, up to 64 characters | SHA-256, as ssh-keygen -l prints it. |
| `last-used` | time | The last root login with it, as the login helper recorded it. Left out until it has been used. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/user/root-key` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/user/root-key` | Stage a new row. |
| `GET` | `/rest/system/user/root-key/{selector}` | Read one row. |
| `PATCH` | `/rest/system/user/root-key/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/user/root-key/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/user/root-key/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/user/root-key/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/user/root-key/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `key`: `/rest/system/user/root-key/ssh-ed25519%20AAAAC3NzaC1lZDI1NTE5AAAAIJzI63tSwp29aj6gtccUTznXsOkNq08sroku8MOL5CRe`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/user/root-key` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJzI63tSwp29aj6gtccUTznXsOkNq08sroku8MOL5CRe",
  "allowed-from": ["2001:db8::/32"]
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. These can be set when the row is created and not changed after: `key`.

### Changing a row

`PATCH /rest/system/user/root-key/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


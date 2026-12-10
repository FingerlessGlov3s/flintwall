---
title: "SSH keys"
description: "Public keys for SSH login."
object: "/system/user/ssh-key"
generated: true
---

Path: `/system/user/ssh-key`

Public keys for SSH login. Changes apply at the next login. From a web session, adding, changing or removing a key of your own user needs your current password, given with the commit; an SSH or console session needs none.

Any number of rows. A row is named by `key`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the key, but don't let it log in. |
| `user` | reference to `/system/user` |  | live | **required** Whose key this is. |
| `key` | text, up to 16384 characters |  | live | **required** **fixed after creation** One OpenSSH public key: type, base64, and a comment, which isn't kept here. DSA is refused. |
| `allowed-from` | list of prefix, no repeats, at most 64 |  | live | Where this key may log in from, within the user's allowed-address. Empty means the user's. |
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
| `last-used` | time | The last login with it, from sshd's ExposeAuthInfo. Left out until it has been used. |

## Actions

### `import` {#action-import}

Stages one row per line of an authorized_keys file, refusing them all if any line fails.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `user` | text, up to 32 characters |  | live | **required** Whose keys these are. |
| `keys` | list of text, up to 16384 characters, at most 1000 |  | live | **required** The lines, one key each. |
| `candidate` | text, up to 64 characters |  | live | **required** The candidate to stage them in. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/user/ssh-key` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/user/ssh-key` | Stage a new row. |
| `GET` | `/rest/system/user/ssh-key/{selector}` | Read one row. |
| `PATCH` | `/rest/system/user/ssh-key/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/user/ssh-key/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/user/ssh-key/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/user/ssh-key/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/system/user/ssh-key/{selector}/action/import` | Run `import`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/user/ssh-key/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `key`: `/rest/system/user/ssh-key/ssh-ed25519%20AAAAC3NzaC1lZDI1NTE5AAAAIHEA3bwEl9oOQz+bI%2FW3p7I+ERfwXwCWSvIy7Ed60%2FYI`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/user/ssh-key` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "user": "example",
  "key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHEA3bwEl9oOQz+bI/W3p7I+ERfwXwCWSvIy7Ed60/YI"
}
```

`user` names a row of `/system/user`, by its key, or its id.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. These can be set when the row is created and not changed after: `key`.

### Changing a row

`PATCH /rest/system/user/ssh-key/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `import` {#rest-action-import}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "user": "example",
  "keys": ["example"],
  "candidate": "example"
}
```


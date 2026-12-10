---
title: "API tokens"
description: "Tokens for REST API access, scoped by path, with an expiry and the addresses they may be used from."
object: "/system/user/api-token"
generated: true
---

Path: `/system/user/api-token`

Tokens for REST API access, scoped by path, with an expiry and the addresses they may be used from. A token is sent as Authorization: Bearer fwt_\<id>_\<secret>. Adding a row makes the secret and shows the token once, on the reply: it is stored only as a hash and can't be read back. Its rights are the intersection of its scope and permissions with its user's group, never more.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | The token is refused while this is set. |
| `name` | text, up to 40 characters |  | live | **required** The token's name, shown in the audit log beside the user. |
| `user` | reference to `/system/user` |  | live | **required** **fixed after creation** The Flintwall user the token acts as. The user's group must allow the api channel. |
| `expires` | text, up to 40 characters | `90d` | live | A date, a duration from when the token was made (kept as a date), or unlimited, which draws a warning. |
| `token-id` | text, up to 16 characters |  | live | **fixed after creation** The token's public part, fwt_\<id>, to find it from a log line. Set by the box when the token is made. |
| `created` | text, up to 40 characters |  | live | **fixed after creation** When the token was made. Set by the box. |
| `secret` | secret |  | live | The token's secret, as a hash. Write-only. A secret: shown as a reference, never as its value. |
| `comment` | text, up to 256 characters |  | live | A note for whoever reads this next. |

### Rights {#group-rights}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `scope` | list of text, up to 256 characters, no repeats, at most 64 |  | live | **required** \<path-prefix>:\<verbs>, as in a group. No default, so an unscoped token cannot exist. It can't go beyond the user's group (never narrowed silently). |
| `permissions` | list of one of commit, rollback, safe-mode, shell, tools, capture, reboot, user-admin, backup-secrets, addon, update, dns-raw, no repeats, at most 12 |  | live | Permissions the token holds beyond read and write, a subset of its group's. Empty by default. user-admin lets the token change users, groups, SSH keys and other users' tokens through the API (its own changes are audited as the token, and it can still give no more than its group holds). shell and dns-raw are never allowed on a token. |
| `rate-limit` | int, 1 to 100000 count/min, or one of none |  | live | Requests this token may make a minute, REST and MCP together. Unset follows the api service's token-request-rate; none puts no limit on this token. The burst is the service's token-request-burst. |
| `allowed-from` | list of text, up to 80 characters, no repeats, at most 64 |  | live | **required** The source prefixes the token may be used from, within the user's allowed-address. A link-local prefix needs its interface: fe80::/64%lan0. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `token` | yes or no | Whether a secret is set. The token itself is shown once when it is made. |
| `state` | one of active, disabled, expired, revoked, user-disabled, channel-refused, no-secret | Whether the token works now, and if not, why. |
| `id` | text, up to 24 characters | fwt_\<id>: the public part, to find the token from a log line. |
| `expires-after` | timespan | Time left, or never. |
| `last-used` | time | When it last worked. Left out until it has worked. |
| `last-used-from` | text, up to 64 characters | Where from. |
| `refused-uses` | counter | Uses refused for this token: the right id with the wrong secret, or from outside allowed-from. |
| `last-refused-from` | text, up to 64 characters | The source of the last refused use. |
| `rate-limited-requests` | counter | Requests refused because the token was over the api service's token-request-rate, since the core started. They are not refused uses and count toward no lockout. |
| `last-rate-limited-at` | time | When the last of them was. Left out until there has been one. |

## Actions

### `rotate` {#action-rotate}

Makes a new secret and shows the token once. The old secret stops working at once, with no commit, and a rollback can't bring it back. From a web session, give your current password: a token is a login that outlives the session.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `current-password` | text, up to 256 characters |  | live | Your current password, from a web session. A wrong one counts as a failed login from here. Never logged or shown. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |

### `revoke` {#action-revoke}

Retires the secret at once, with no commit. The row stays, with state revoked, until it is removed; a rollback can't undo it.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-TOKEN-1` | must be a Flintwall user of this box |
| `E-TOKEN-2` | the rule {rule} goes beyond the user's group, and a token is never narrowed silently: remove it or give the group more |
| `E-TOKEN-3` | {prefix} is outside the user's allowed-address: a token can't be used from where its user can't log in |
| `E-TOKEN-4` | the {permission} permission is not one the user's group holds |
| `E-TOKEN-5` | {permission} is never allowed on a token: a leaked token must not be root on the box |
| `E-TOKEN-6` | the user's group doesn't allow the api channel, so a token for them could never be used |
| `E-TOKEN-8` | the token has no secret, as after a restore from a plain export: restore from /export show-secrets or a backup with secrets to keep its original secret, or set secret=auto on it for a new one, shown once, or remove it |
| `E-TOKEN-9` | `rotate` or `revoke` could not write the retired set, so the old secret still works. The action fails and says so. |
| `W-TOKEN-1` | the token never expires: a leaked one works for ever |
| `W-TOKEN-2` | this token may take secrets off the box under a passphrase |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/user/api-token` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/user/api-token` | Stage a new row. |
| `GET` | `/rest/system/user/api-token/{selector}` | Read one row. |
| `PATCH` | `/rest/system/user/api-token/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/user/api-token/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/user/api-token/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/user/api-token/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/system/user/api-token/{selector}/action/rotate` | Run `rotate`. |
| `POST` | `/rest/system/user/api-token/{selector}/action/revoke` | Run `revoke`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/user/api-token/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/system/user/api-token/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/user/api-token` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "user": "example",
  "scope": ["/system/user:read"],
  "allowed-from": ["2001:db8::/32"]
}
```

`user` names a row of `/system/user`, by its key, or its id.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. These can be set when the row is created and not changed after: `user`, `token-id`, `created`.

### Changing a row

`PATCH /rest/system/user/api-token/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `rotate` {#rest-action-rotate}

Every argument is optional; one is shown.

```json
{
  "current-password": "example"
}
```

#### `revoke` {#rest-action-revoke}

Takes no arguments: send no body, or `{}`.


---
title: "Users"
description: "Local accounts."
object: "/system/user"
generated: true
---

Path: `/system/user`

Local accounts. Each has a group, a password or keys, and the addresses it may log in from.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | No logins, and open sessions end. |
| `name` | text, up to 32 characters |  | live | **required** The account's name, as it logs in. |
| `group` | text, up to 32 characters |  | live | **required** A built-in group (full can do everything, read can only read) or one of /system/user/group. Applies at the next check, including in open sessions. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Login {#group-login}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `password` | secret |  | live | Stored as an argon2id hash. Given with no value, the CLI asks with no echo. A secret: shown as a reference, never as its value. |
| `allowed-address` | list of prefix, no repeats, at most 64 |  | live | **required** The prefixes this account may log in from, on every channel but the console. A bare address is a /32 or /128. |
| `principals` | list of text, up to 256 characters, no repeats, at most 32 |  | live | Certificate principals that log in as this user. Empty means the user's name. |
| `inactivity-timeout` | duration, 1m to 1d | `10m` | live | How long a session may sit with no input before the inactivity policy applies. |
| `inactivity-policy` | one of none, logout | `logout` | live | What happens after inactivity-timeout. |
| `must-change-password` | yes or no | `false` | live | Forces a new password at the next password login: the session may do nothing but set-password on its own row until it has. Cleared when the password is set. |
| `totp-required` | yes or no | `false` | live | A password login must give a TOTP code, and enrol first if it hasn't. A key or an API token is enough alone. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `password` | yes or no | Whether a password is set. The hash is never returned. |
| `totp` | one of none, pending, enrolled, unreadable | The user's TOTP enrolment: pending until confirmed with a code. |
| `totp-enrolled` | time | When TOTP was confirmed. Left out until it is. |
| `recovery-codes-left` | gauge | Unused recovery codes. |
| `uid` | id | The account's number. |
| `password-changed` | time | When the password was last set. Left out until it has been. |
| `last-logged-in` | time | The last good login. Left out until there has been one. |
| `last-login-from` | text, up to 64 characters | Where from, and on which channel. |
| `previous-login` | text, up to 128 characters | The login before the last, when and where from, which the login summary shows. |
| `failed-logins` | gauge | Failures counted now, from every source. |
| `locked-until` | text, up to 256 characters | Each source locked out, and until when. |

## Actions

### `set-password` {#action-set-password}

Sets a password, enforcing /system/user/settings. Your own needs no permission but your current password; another user's needs write on /system/user, user-admin, and a group that holds everything theirs gives. An API token may set another user's password when it holds user-admin, never its own user's. Clears must-change-password.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `password` | text, up to 256 characters |  | live | **required** The new password. Never logged or shown. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |
| `current-password` | text, up to 256 characters |  | live | Your current password: for your own row, and from a web session for another user who reaches a shell. A wrong one counts as a failed login from here. Never logged or shown. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |
| `current-code` | text, up to 16 characters |  | live | A current code from your authenticator app, for your own row when it has no password and a second factor is enrolled. A wrong one counts as a failed login from here. Never logged or shown. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |

### `expire-password` {#action-expire-password}

Sets must-change-password, so the user is held to set-password at their next password login. Needs user-admin, and a group that holds everything theirs gives.

### `unlock` {#action-unlock}

Clears this user's lockouts, from every source.

### `enrol-totp` {#action-enrol-totp}

Your own row only: makes a TOTP secret and shows it once, with its otpauth URI. Nothing changes until confirm-totp.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `current-password` | text, up to 256 characters |  | live | Your current password. A wrong one counts as a failed login from here. Never logged or shown. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |
| `current-code` | text, up to 16 characters |  | live | A current code from your authenticator app, for your own row when it has no password and a second factor is enrolled. A wrong one counts as a failed login from here. Never logged or shown. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |

### `confirm-totp` {#action-confirm-totp}

Your own row only: turns TOTP on with a code from the app, and shows 10 single-use recovery codes once.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `code` | text, up to 16 characters |  | live | **required** The six digits the app shows now. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |

### `disable-totp` {#action-disable-totp}

Your own row only: turns TOTP off, unless totp-required is set.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `current-password` | text, up to 256 characters |  | live | Your current password. A wrong one counts as a failed login from here. Never logged or shown. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |
| `current-code` | text, up to 16 characters |  | live | A current code from your authenticator app, for your own row when it has no password and a second factor is enrolled. A wrong one counts as a failed login from here. Never logged or shown. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |

### `new-recovery-codes` {#action-new-recovery-codes}

Your own row only: 10 new recovery codes, retiring the old ones.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `current-password` | text, up to 256 characters |  | live | Your current password. A wrong one counts as a failed login from here. Never logged or shown. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |
| `current-code` | text, up to 16 characters |  | live | A current code from your authenticator app, for your own row when it has no password and a second factor is enrolled. A wrong one counts as a failed login from here. Never logged or shown. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |

### `reset-totp` {#action-reset-totp}

Removes a user's TOTP enrolment, as when a phone is lost. Needs user-admin, and a group that holds everything theirs gives. From a web session, for a user who reaches a shell, give your current password too.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `current-password` | text, up to 256 characters |  | live | Your current password. A wrong one counts as a failed login from here. Never logged or shown. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-USER-5` | `group` is neither a built-in group nor a group of `/system/user/group`. |
| `E-USER-6` | this password has expired: set a new one first |
| `E-USER-7` | an API token without the user-admin permission can't change how a user logs in |
| `E-USER-8` | the current password was not accepted |
| `E-USER-9` | the current code was not accepted |
| `W-USER-2` | Automatic reverts, to the safe-mode checkpoint or before an unconfirmed commit, are exempt. A token's secret never comes back either way. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/user` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/user` | Stage a new row. |
| `GET` | `/rest/system/user/{selector}` | Read one row. |
| `PATCH` | `/rest/system/user/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/user/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/user/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/user/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/system/user/{selector}/action/set-password` | Run `set-password`. |
| `POST` | `/rest/system/user/{selector}/action/expire-password` | Run `expire-password`. |
| `POST` | `/rest/system/user/{selector}/action/unlock` | Run `unlock`. |
| `POST` | `/rest/system/user/{selector}/action/enrol-totp` | Run `enrol-totp`. |
| `POST` | `/rest/system/user/{selector}/action/confirm-totp` | Run `confirm-totp`. |
| `POST` | `/rest/system/user/{selector}/action/disable-totp` | Run `disable-totp`. |
| `POST` | `/rest/system/user/{selector}/action/new-recovery-codes` | Run `new-recovery-codes`. |
| `POST` | `/rest/system/user/{selector}/action/reset-totp` | Run `reset-totp`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/user/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/system/user/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/user` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "group": "full",
  "allowed-address": ["2001:db8::/32"]
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/user/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `set-password` {#rest-action-set-password}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "password": "example"
}
```

#### `expire-password` {#rest-action-expire-password}

Takes no arguments: send no body, or `{}`.

#### `unlock` {#rest-action-unlock}

Takes no arguments: send no body, or `{}`.

#### `enrol-totp` {#rest-action-enrol-totp}

Every argument is optional; one is shown.

```json
{
  "current-password": "example"
}
```

#### `confirm-totp` {#rest-action-confirm-totp}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "code": "example"
}
```

#### `disable-totp` {#rest-action-disable-totp}

Every argument is optional; one is shown.

```json
{
  "current-password": "example"
}
```

#### `new-recovery-codes` {#rest-action-new-recovery-codes}

Every argument is optional; one is shown.

```json
{
  "current-password": "example"
}
```

#### `reset-totp` {#rest-action-reset-totp}

Every argument is optional; one is shown.

```json
{
  "current-password": "example"
}
```


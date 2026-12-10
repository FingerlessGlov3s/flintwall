---
title: "User settings"
description: "Password policy and failed-login lockout, for every channel but the console."
object: "/system/user/settings"
generated: true
---

Path: `/system/user/settings`

Password policy and failed-login lockout, for every channel but the console.

There is exactly one of these, and it always exists.

## Fields

### Passwords {#group-passwords}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `minimum-password-length` | int, 8 to 128 | `12` | live | Checked when a password is set. |
| `minimum-categories` | int, 0 to 4 | `0` | live | How many of digits, lowercase, uppercase and symbols a new password needs. |
| `reject-username-in-password` | yes or no | `true` | live | Refuse a new password that contains the user's name. |

### Lockout {#group-lockout}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `lockout-threshold` | int, 0 to 100 | `5` | live | Failures from one source, within lockout-window, that lock that user out from it. 0 is off. |
| `lockout-window` | duration, 1m to 1d | `15m` | live | How long a failure counts for. |
| `lockout-duration` | duration, 1m to 1d | `15m` | live | How long a lockout lasts. Within one boot it is measured by the boot clock, so a step of the system clock (the first NTP sync of a box whose clock was wrong) neither ends it early nor lengthens it; after a reboot it is judged by the system clock. |
| `lockout-ipv6-prefix` | int, 48 to 128 | `64` | live | An IPv6 source counts as its prefix of this length, so a host with a /64 can't try from a fresh address each time. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `locked-users` | list of text, up to 256 characters | User, source and until when. |

## Actions

### `clear-lockouts` {#action-clear-lockouts}

Clears every lockout: user logins and the sources locked out of the API by refused tokens.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `W-USER-3` | `lockout-threshold=0`. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/user/settings` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/user/settings` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/user/settings` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/user/settings/status` | Read the live status. |
| `POST` | `/rest/system/user/settings/action/clear-lockouts` | Run `clear-lockouts`. |

### Changing a row

`PATCH /rest/system/user/settings` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `clear-lockouts` {#rest-action-clear-lockouts}

Takes no arguments: send no body, or `{}`.


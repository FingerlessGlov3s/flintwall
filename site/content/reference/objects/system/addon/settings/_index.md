---
title: "Addon settings"
description: "Which keys may sign addons, and whether unsigned ones may be installed."
object: "/system/addon/settings"
generated: true
---

Path: `/system/addon/settings`

Which keys may sign addons, and whether unsigned ones may be installed.

There is exactly one of these, and it always exists.

## Fields

### Trust {#group-trust}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `allow-unsigned` | yes or no | `false` | live | Install packages with no signature, or one from a key that isn't trusted. Shows a permanent warning, and each install is in the audit log. Changing it needs the addon permission. |
| `trusted-keys` | list of text, up to 160 characters, no repeats, at most 32 |  | live | The operator's own keys, each with the publishers it may sign for. The image's project key is always trusted, and only it signs for flintwall. Removing a key leaves its addons running, with a warning, and stops their upgrades. Changing them needs the addon permission. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `uploaded` | list of text, up to 512 characters | The packages uploaded to the box, with their sizes and times, and each upload in progress. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/addon/settings` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/addon/settings` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/addon/settings` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/addon/settings/status` | Read the live status. |

### Changing a row

`PATCH /rest/system/addon/settings` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


---
title: "Note"
description: "Text shown around login: a banner before it, on SSH and the console, and a note after it, in the CLI's login summary."
object: "/system/note"
generated: true
---

Path: `/system/note`

Text shown around login: a banner before it, on SSH and the console, and a note after it, in the CLI's login summary.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `login-banner` | text, up to 4096 characters |  | live | Shown before login, such as a legal notice: sshd's Banner, and the console's login prompt. |
| `note` | text, up to 4096 characters |  | live | An operator's note, shown after login in the CLI's summary. |
| `show-at-login` | yes or no | `true` | live | Show the note after login. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/note` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/note` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/note` | Stage a whole-form save: fields left out go back to their defaults. |

### Changing a row

`PATCH /rest/system/note` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "login-banner": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


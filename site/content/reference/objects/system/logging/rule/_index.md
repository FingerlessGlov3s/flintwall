---
title: "Logging rules"
description: "Sends messages, by topic and severity, to an action."
object: "/system/logging/rule"
generated: true
---

Path: `/system/logging/rule`

Sends messages, by topic and severity, to an action. Every matching rule fires, and an action gets a message once however many rules send it there.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the rule, but match nothing. |
| `action` | text, up to 64 characters |  | live | **required** The action, by name: a row of /system/logging/action, or a built-in one with default-rules=yes. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Logging {#group-logging}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `topics` | list of text, up to 32 characters, no repeats, at most 64 |  | live | Topics this rule takes, any of them. Empty is all. ! in front excludes one. |
| `severity` | one of emerg, alert, crit, err, warning, notice, info, debug | `info` | live | The least severe level taken. |
| `syslog-facility` | one of action, kern, user, mail, daemon, auth, syslog, lpr, news, uucp, cron, authpriv, ftp, ntp, security, console, solaris-cron, local0, local1, local2, local3, local4, local5, local6, local7 | `action` | live | The facility for what this rule sends. action is the action's own. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `matched` | counter | Messages this rule has matched since logd started. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/logging/rule` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/logging/rule` | Stage a new row. |
| `GET` | `/rest/system/logging/rule/{selector}` | Read one row. |
| `PATCH` | `/rest/system/logging/rule/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/logging/rule/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/logging/rule/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/logging/rule/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/logging/rule/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/system/logging/rule` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "action": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/logging/rule/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


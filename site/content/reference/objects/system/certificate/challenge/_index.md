---
title: "ACME challenges"
description: "Challenges open now."
object: "/system/certificate/challenge"
generated: true
---

Path: `/system/certificate/challenge`

Challenges open now. An http-01 challenge is also an implicit firewall row, acme-http-01, giving its zones port 80 to the box until the CA has checked.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `certificate` | text, up to 131072 characters | The certificate being ordered. |
| `identifier` | text, up to 131072 characters | The name or address being proved. |
| `type` | text, up to 131072 characters | http-01 or dns-01. |
| `zones` | list of text, up to 1024 characters | For http-01, the zones given port 80. |
| `record` | text, up to 131072 characters | For dns-01, the TXT record's name. |
| `state` | text, up to 131072 characters | What it's waiting for. |
| `started` | time | When it opened. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/certificate/challenge` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/system/certificate/challenge/{selector}` | Read one row, selected by its `name`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/certificate/challenge/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.


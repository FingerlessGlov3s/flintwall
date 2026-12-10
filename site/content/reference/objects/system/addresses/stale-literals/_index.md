---
title: "Addresses that will go stale"
description: "Literal addresses and prefixes in the running configuration that are inside a prefix delegated now, or equal an address a DHCP or PPP client holds now: each changes when the delegation or the lease does, and the setting would then point at an address the box no longer has."
object: "/system/addresses/stale-literals"
generated: true
---

Path: `/system/addresses/stale-literals`

Literal addresses and prefixes in the running configuration that are inside a prefix delegated now, or equal an address a DHCP or PPP client holds now: each changes when the delegation or the lease does, and the setting would then point at an address the box no longer has. Each row says what to use instead. Read from the running configuration and what the box holds at this moment, never stored. Only objects the reader may read are listed.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `object` | text, up to 128 characters | The object the literal is in, such as /firewall/alias-list/entry. |
| `row` | text, up to 64 characters | The row's id in that object. |
| `field` | text, up to 64 characters | The setting that holds it. |
| `value` | text, up to 256 characters | The literal, as written. |
| `advice` | text, up to 1024 characters | What it is inside or equal to, and what to use in its place. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/addresses/stale-literals` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/system/addresses/stale-literals/{selector}` | Read one row, selected by its `name`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/addresses/stale-literals/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.


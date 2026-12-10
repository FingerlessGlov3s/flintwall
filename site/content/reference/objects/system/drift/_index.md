---
title: "Drift"
description: "Differences between the kernel and the config."
object: "/system/drift"
generated: true
---

Path: `/system/drift`

Differences between the kernel and the config. Read from the reconciler, never stored.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `object` | text, up to 256 characters | What differs: the kernel setting or object that does not match the configuration. |
| `expected` | text, up to 256 characters | What the running configuration says it should be. |
| `actual` | text, up to 256 characters | What the kernel has now. |
| `owner` | text, up to 64 characters | The subsystem that reports it, or external for something Flintwall doesn't own. |
| `since` | time | When it was first seen. |

## Actions

### `repair` {#action-repair}

Reapplies desired state now. A subsystem that fails doesn't stop the rest: the answer lists each failure, and each part skipped because it follows one, and the reconcile alarm says the same.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/drift` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/system/drift/{selector}` | Read one row, selected by its `name`. |
| `POST` | `/rest/system/drift/action/repair` | Run `repair`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/drift/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `repair` {#rest-action-repair}

Takes no arguments: send no body, or `{}`.


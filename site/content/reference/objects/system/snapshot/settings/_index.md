---
title: "Snapshot schedule"
description: "Hourly snapshots are at the top of the hour in UTC; daily, weekly (Sunday) and monthly (the 1st) at midnight in the box's zone."
object: "/system/snapshot/settings"
generated: true
---

Path: `/system/snapshot/settings`

Hourly snapshots are at the top of the hour in UTC; daily, weekly (Sunday) and monthly (the 1st) at midnight in the box's zone. One snapshot serves every period it falls in. Retention removes only the snapshots this schedule took.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `hourly-keep` | int, 0 to 168 | `48` | live | How many hourly snapshots of config to keep. |
| `daily-keep` | int, 0 to 365 | `30` | live | How many daily config snapshots to keep, taken at midnight in the box's zone. 0 keeps none. |
| `weekly-keep` | int, 0 to 104 | `0` | live | How many weekly config snapshots to keep, taken on Sunday at midnight. 0 keeps none. |
| `monthly-keep` | int, 0 to 120 | `0` | live | How many monthly config snapshots to keep, taken on the 1st at midnight. 0 keeps none. |
| `include-state` | yes or no | `false` | live | Take the state dataset on the schedule too. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/snapshot/settings` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/snapshot/settings` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/snapshot/settings` | Stage a whole-form save: fields left out go back to their defaults. |

### Changing a row

`PATCH /rest/system/snapshot/settings` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


---
title: "Health settings"
description: "How the box watches its own hardware and memory, and the count of alarms by severity."
object: "/system/health/settings"
generated: true
---

Path: `/system/health/settings`

How the box watches its own hardware and memory, and the count of alarms by severity. Acknowledged alarms are not counted.

There is exactly one of these, and it always exists.

## Fields

### Sensors {#group-sensors}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `sensor-interval` | duration, 10s to 10m | `30s` | live | How often sensors, memory and the error counters are read. |
| `ecc` | yes or no | `true` | live | Watch the memory controller's error counts, where a driver is loaded. |
| `throttle` | yes or no | `true` | live | Raise an alarm when the processor slows itself down to stay cool. |
| `drift-alarm-after` | duration, 1m to 1d, or one of none | `10m` | live | How long a difference the box cannot put right may stand before it is an alarm. |
| `memory-warn` | int, 1 to 50, or one of none | `10` | live | Percent of memory available below which a warning is raised, after three readings in a row. none turns the alarm off. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `count-critical` | gauge | Unacknowledged critical alarms. |
| `count-error` | gauge | Unacknowledged error alarms. |
| `count-warning` | gauge | Unacknowledged warning alarms. |
| `count-info` | gauge | Unacknowledged info alarms. |
| `acknowledged` | gauge | Acknowledged alarms. |
| `highest` | text, up to 16 characters | The highest severity among unacknowledged alarms, or none. |
| `last-change` | time | When an alarm last started, ended or changed severity. |
| `peer` | text, up to 128 characters | On a pair: the other box's highest alarm severity and counts, from its last heartbeat. not a pair, or not reported, otherwise. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/health/settings` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/health/settings` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/health/settings` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/health/settings/status` | Read the live status. |

### Changing a row

`PATCH /rest/system/health/settings` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


---
title: "Sensors"
description: "Every temperature, fan, voltage and thermal zone the box can read, with the limits it is judged against."
object: "/system/health/sensor-reading"
generated: true
---

Path: `/system/health/sensor-reading`

Every temperature, fan, voltage and thermal zone the box can read, with the limits it is judged against.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `sensor` | text, up to 128 characters | name/device/input, or thermal/\<type>. |
| `type` | one of temp, fan, in, power, curr, intrusion, thermal-zone | What it measures. |
| `label` | text, up to 64 characters | The label the driver gives it, such as Package id 0 or fan1. |
| `value` | text, up to 32 characters | The reading now, in the unit shown. |
| `unit` | text, up to 8 characters | C, RPM, V, W, A or none. |
| `warn` | text, up to 32 characters | The warning limit and where it came from: override, driver, trip point or none. |
| `crit` | text, up to 32 characters | The critical limit and where it came from. |
| `alarm` | yes or no | Whether the driver itself flags this sensor as out of range, whatever the limits here say. |
| `judged` | yes or no | Whether it is judged against a limit. A sensor with none, an ignored one and one with no probe is shown and never alarms. |
| `ignored` | yes or no | Whether the sensor is set to be ignored: it raises no alarm, whatever it reads. |
| `ignore-comment` | text, up to 256 characters | Why the sensor is ignored, as written when it was set. |
| `no-probe` | yes or no | Whether the reading is what an input with nothing wired to it gives, such as -70 C. The value is left empty, and the sensor never alarms. |
| `reading-time` | text, up to 64 characters | When the sensor was last read, UTC. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/health/sensor-reading` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/system/health/sensor-reading/{selector}` | Read one row, selected by its `name`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/health/sensor-reading/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.


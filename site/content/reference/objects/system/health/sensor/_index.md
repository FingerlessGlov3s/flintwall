---
title: "Sensor limits"
description: "A sensor's own limits."
object: "/system/health/sensor"
generated: true
---

Path: `/system/health/sensor`

A sensor's own limits. A sensor is named name/device/input, such as coretemp/coretemp.0/Package id 0, because the kernel's numbering changes between boots; a thermal zone is thermal/\<type>.

Any number of rows. A row is named by `sensor`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `sensor` | text, up to 128 characters |  | live | **required** The sensor, as /system/health/sensor-reading lists it. |
| `warn` | text, up to 16 characters |  | live | A number in the sensor's unit. Replaces the driver's own maximum or the first passive trip point. |
| `crit` | text, up to 16 characters |  | live | A number in the sensor's unit, above warn. Replaces the driver's critical limit. |
| `ignore` | yes or no | `false` | live | For a sensor that reads nonsense or is not fitted, such as the fan header of a fanless board or a chassis switch the case has no switch for: it is shown, as ignored, and never raises an alarm. An alarm it had clears at the next reading. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/health/sensor` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/health/sensor` | Stage a new row. |
| `GET` | `/rest/system/health/sensor/{selector}` | Read one row. |
| `PATCH` | `/rest/system/health/sensor/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/health/sensor/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/health/sensor/{selector}` | Stage removing the row. It is refused while another row refers to it. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/health/sensor/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `sensor`: `/rest/system/health/sensor/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/health/sensor` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "sensor": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/health/sensor/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


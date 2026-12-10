---
title: "Disk SMART settings"
description: "One disk's settings where it differs from /system/disk/health, by its serial."
object: "/system/disk/smart"
generated: true
---

Path: `/system/disk/smart`

One disk's settings where it differs from /system/disk/health, by its serial.

Any number of rows. A row is named by `disk`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `disk` | text, up to 72 characters |  | live | **required** The drive, written serial: and its serial number, as /system/disk/device lists it. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Thresholds {#group-thresholds}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `temperature-warn` | int, 30 to 100, or one of auto |  | live | Degrees C above which this disk raises an alarm, or auto for the drive's own threshold. Unset keeps /system/disk/health's. |
| `wear-warn` | int, 1 to 100 percent |  | live | Percent of rated life used at which this disk raises a warning. Unset keeps /system/disk/health's. |

### SMART {#group-smart}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `smart-short-test` | text, up to 20 characters |  | live | When this disk's short self-test runs, in place of /system/disk/health's. Same forms: none, daily HH:MM, sun 03:00, first-sun 04:00. |
| `smart-long-test` | text, up to 20 characters |  | live | When this disk's long self-test runs, in place of /system/disk/health's. Same forms as smart-short-test. |
| `error-recovery-time` | text, up to 11 characters | `leave` | live | ATA drives only: how long the drive retries a bad sector before giving up, as read,write in tenths of a second (smartctl -l scterc), such as 70,70, so a mirror member fails fast instead of stalling the pool. leave changes nothing. Some drives forget it at power-off. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `present` | yes or no | Whether a disk of this serial is there now. |
| `error-recovery-time-actual` | text, up to 65536 characters | The error recovery time the drive reports now, read,write in tenths of a second, or off. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/disk/smart` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/disk/smart` | Stage a new row. |
| `GET` | `/rest/system/disk/smart/{selector}` | Read one row. |
| `PATCH` | `/rest/system/disk/smart/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/disk/smart/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/disk/smart/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/disk/smart/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/disk/smart/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `disk`: `/rest/system/disk/smart/serial:EX0001`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/disk/smart` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "disk": "serial:EXAMPLE0001"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/disk/smart/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


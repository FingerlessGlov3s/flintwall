---
title: "Disks"
description: "Each disk as smartctl last read it."
object: "/system/disk/device"
generated: true
---

Path: `/system/disk/device`

Each disk as smartctl last read it. Filter with ?disk=.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `disk` | text, up to 65536 characters | The disk's name here: serial: and the drive's serial, which stays the same if it moves port. The device node for a drive with no serial. |
| `device` | text, up to 65536 characters | The device node the disk has now, such as /dev/sda. It can change between boots. |
| `type` | text, up to 65536 characters | The kind of interface smartctl found the disk on, such as sat, scsi or nvme. |
| `model` | text, up to 65536 characters | The drive's model name. |
| `serial` | text, up to 65536 characters | The drive's serial number. |
| `firmware` | text, up to 65536 characters | The drive's firmware version. |
| `size` | gauge | The drive's capacity, in bytes. |
| `rotation` | gauge | The spindle speed in RPM, 0 for an SSD. Empty when the drive does not say, as for NVMe. |
| `smart-support` | text, up to 65536 characters | supported if the drive reports SMART health data, else not supported. |
| `health` | text, up to 65536 characters | The drive's own overall SMART verdict: passed or failed. |
| `temperature` | gauge | The drive's temperature now, in degrees C. Left out for a drive with no SMART data. |
| `temperature-warn` | gauge | The temperature in degrees C above which this drive raises an alarm, from the per-disk or box-wide setting, else the drive's own threshold. Left out for a drive with no SMART data. |
| `lifetime-temperature` | text, up to 65536 characters | The lowest and highest temperature the drive has recorded over its life, such as 18 to 52 C, where it keeps them. |
| `wear` | gauge | Percent of the drive's rated write life used, where it reports it. Empty when it does not. |
| `power-on-hours` | text, up to 65536 characters | Hours the drive has been powered on. Left out for a drive with no SMART data. |
| `power-cycles` | counter | Times the drive has been powered on. Left out for a drive with no SMART data. |
| `unsafe-shutdowns` | counter | Times the drive lost power without being told to shut down, where it counts them. Left out for a drive with no SMART data. |
| `written` | counter | Data written to the drive over its life, in bytes, where it counts it. Empty when it does not. |
| `critical-warning` | text, up to 65536 characters | An NVMe drive's critical warning flags: spare, temperature, reliability, read-only or volatile memory backup. Zero is none. |
| `available-spare` | gauge | Percent of an NVMe drive's spare capacity left. |
| `available-spare-threshold` | gauge | The percent of spare capacity at which an NVMe drive raises a warning. |
| `reallocated` | counter | Sectors the drive has moved to spares because they went bad. A rising count means it is failing. Left out for a drive with no SMART data. |
| `pending` | counter | Sectors waiting to be reallocated because they could not be read. Any is a sign of trouble. Left out for a drive with no SMART data. |
| `uncorrectable` | counter | Sectors the drive could not read or fix. Any is a sign of trouble. Left out for a drive with no SMART data. |
| `media-errors` | counter | Errors an NVMe drive found in its flash that it could not correct. Left out for a drive with no SMART data. |
| `udma-crc-errors` | counter | Transfers between the drive and the controller that failed their checksum, which points at the cable or port. Left out for a drive with no SMART data. |
| `error-log-count` | gauge | Entries in the drive's own error log. Left out for a drive with no SMART data. |
| `self-test` | text, up to 65536 characters | The result of the drive's last self-test. |
| `test-in-progress` | text, up to 65536 characters | The self-test running now and how far along it is, if any. |
| `attributes` | json | Every SMART attribute the drive reports, with its value, worst value and threshold. |
| `reading-time` | time | When smartctl last read this drive. |

## Actions

### `smart-test` {#action-smart-test}

Start or stop a self-test now.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disk` | text, up to 72 characters |  | live | **required** The drive, written serial: and its serial number, as /system/disk/device lists it. |
| `type` | one of short, long, abort | `short` | live | Which test, or abort the one running. |

### `smart-report` {#action-smart-report}

The full smartctl -a report, as text.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disk` | text, up to 72 characters |  | live | **required** The drive, written serial: and its serial number, as /system/disk/device lists it. |

### `forget` {#action-forget}

Drops what the box holds for a drive that is not there: its last reading, which lets its serial name it, and any alarms raised from it, which stand while it is missing. For a drive taken out on purpose. A drive that is there is refused, and so is one nothing is held for. It is in the audit log.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disk` | text, up to 72 characters |  | live | **required** serial: and the drive's serial. |

### `acknowledge-errors` {#action-acknowledge-errors}

Take the error log and UDMA CRC counts as they are now, so only a rise from here raises an alarm.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disk` | text, up to 72 characters |  | live | **required** The drive, written serial: and its serial number, as /system/disk/device lists it. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/disk/device` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/system/disk/device/{selector}` | Read one row, selected by its `name`. |
| `POST` | `/rest/system/disk/device/{selector}/action/smart-test` | Run `smart-test`. |
| `POST` | `/rest/system/disk/device/{selector}/action/smart-report` | Run `smart-report`. |
| `POST` | `/rest/system/disk/device/{selector}/action/forget` | Run `forget`. |
| `POST` | `/rest/system/disk/device/{selector}/action/acknowledge-errors` | Run `acknowledge-errors`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/disk/device/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `smart-test` {#rest-action-smart-test}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "disk": "serial:EXAMPLE0001"
}
```

#### `smart-report` {#rest-action-smart-report}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "disk": "serial:EXAMPLE0001"
}
```

#### `forget` {#rest-action-forget}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "disk": "serial:EXAMPLE0001"
}
```

#### `acknowledge-errors` {#rest-action-acknowledge-errors}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "disk": "serial:EXAMPLE0001"
}
```


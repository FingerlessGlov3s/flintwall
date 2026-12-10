---
title: "Disk"
description: "The ZFS pool the box runs from: its settings, how it and its disks are doing, and the actions that change its disks."
object: "/system/disk"
generated: true
---

Path: `/system/disk`

The ZFS pool the box runs from: its settings, how it and its disks are doing, and the actions that change its disks.

There is exactly one of these, and it always exists.

## Fields

### Maintenance {#group-maintenance}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `scrub-schedule` | text, up to 20 characters | `first-sat 03:00` | live | When the pool is scrubbed, in the box's time zone: none, daily HH:MM, a weekday and time such as sat 03:00, or first- and a weekday such as first-sat 03:00. A scrub waits for a SMART long test while smart-avoid-scrub says so, for at most a day. |
| `trim-schedule` | text, up to 20 characters | `none` | live | When the pool's disks are trimmed (told which blocks are free), in the box's time zone: none, daily HH:MM, a weekday and time such as sun 04:00, or first- and a weekday such as first-sun 04:00. A slot is skipped, and said, while a trim already runs; a trim the trim action suspended is resumed by the next slot. A trim that has not run for two periods of the schedule (a slot that came while the core was down is not caught up) raises disk-trim-failed. A pool with no disk that can trim raises an alarm at each slot, and autotrim is the way to trim as blocks are freed. |
| `space-warn` | int, 1 to 94 percent | `80` | live | Percent of the pool in use at which a warning is raised. At 95 it is an error: ZFS slows badly when nearly full. |

### Quotas {#group-quotas}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `log-quota` | size, 16777216 to 1125899906842624 bytes, or one of auto | `auto` | live | The most the log dataset may use. auto is 5% of the pool. |
| `metrics-quota` | size, 16777216 to 1125899906842624 bytes | `536870912` | live | The most the metrics dataset may use. |
| `arc-max` | size, 67108864 to 17592186044416 bytes, or one of auto | `auto` | live | The most memory the pool's read cache may use. auto is an eighth of the memory, between 256 MiB and 1 GiB. Applied now, and at the next boot. |

### Pool {#group-pool}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `autotrim` | one of yes, no, auto | `auto` | live | Tell SSDs which blocks are free as they are freed. auto is on for a pool of SSDs alone. |
| `failmode` | one of wait, continue | `continue` | live | What the pool does when it loses every disk. wait blocks every process that touches it, this core included, until a disk returns. continue returns errors to new writes, so the box can still raise alarms. |
| `autoexpand` | yes or no | `true` | live | Grow the pool by itself when every disk of a mirror has been replaced by a larger one. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | The pool's state: online, degraded, faulted or suspended. |
| `status` | text, up to 65536 characters | What the pool says is wrong, in its own words. |
| `action` | text, up to 65536 characters | What the pool suggests doing about it, in its own words. |
| `data-errors` | text, up to 65536 characters | Permanent errors, and the files they hit. A pool can be online with them. |
| `layout` | list of record of name, type, depth, state, read-errors, write-errors, checksum-errors, slow-ios, serial, trim, trimmed | The pool's tree: the pool, any mirror under it and each disk, with its state, its read, write and checksum errors, its serial, its trim state and its slow I/O count. |
| `size` | gauge | The pool's total size, in bytes. |
| `allocated` | gauge | Bytes of the pool in use. |
| `free` | gauge | Bytes of the pool still free. |
| `fragmentation` | gauge | Percent of the pool's free space that is split into small pieces. High values slow writes. |
| `guid` | text, up to 65536 characters | The pool's identity. The boot pool is found by it. |
| `ashift` | id | The sector size the pool was made for, as a power of two. |
| `compatibility` | text, up to 65536 characters | The feature set the pool is held to. |
| `last-scrub` | text, up to 65536 characters | When the last scrub finished, how it ended, and the bytes it repaired and errors it found. |
| `scrub-progress` | text, up to 65536 characters | How far the scrub running now has got, and when it should finish. Empty when none runs. |
| `next-scrub` | time | When the schedule starts the next scrub. |
| `last-trim` | text, up to 65536 characters | How the last trim went, from the newest disk's report: its state, when, the bytes trimmed and the errors. Says failed, and why, when the scheduled trim could not run since. Empty when none has. |
| `next-trim` | time | When the schedule starts the next trim. Left out for none. |
| `resilver-progress` | text, up to 65536 characters | How far the resilver running now has got, and when it should finish. Empty when none runs. |
| `scan` | record of function, state, started, ended, examined, total, percent, repaired, errors | The last or running scrub or resilver, as the pool reports it: what and how it stands, when it started and ended, how far it has got, the bytes it repaired and the errors it found. Left out when the pool has never had one. |
| `datasets` | list of record of name, used, available, quota, compression-ratio, snapshot-space | Each dataset: the space it uses and has left, its quota, its compression ratio and the space its snapshots hold. |
| `arc` | record of size, target, maximum, hit-ratio, hits, misses | The read cache: its size now, the size it is aiming for, the maximum in force (arc-max) and the share of reads it answered. |
| `esp` | list of record of disk, present, in-step, boot-entry, detail | Each disk's boot partition: in step with the running one, and its boot entry present. A disk that has gone from the machine says so. It is the last reading, at most ten minutes old: see esp-checked, and check-esp for a new one. |
| `esp-error` | text, up to 65536 characters | Why the boot partitions could not be read, when they could not. |
| `esp-checked` | time | When the boot partitions were last read. Left out if they have not been. |
| `busy` | text, up to 65536 characters | The pool action running now, if any. |

## Actions

### `attach` {#action-attach}

Adds a disk to the pool as a mirror of an existing one. Partitions it like the others, copies the boot partition and adds a boot entry. The resilver is the progress.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `new` | text, up to 80 characters |  | live | **required** The disk to add, as /dev name or serial: and the drive's serial. |
| `existing` | text, up to 80 characters |  | live | The disk to mirror. Needed when the pool has more than one. |
| `force` | yes or no | `false` | live | Overwrite what is on the new disk. Without it a disk holding a filesystem is refused, and what is on it is listed. |

### `replace` {#action-replace}

Replaces a disk with another: the new disk is prepared as for attach, and the old one leaves the pool when the resilver is done.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `old` | text, up to 80 characters |  | live | **required** The disk to replace. A disk that has died or been pulled can still be named by its serial when the core read it before it went (it is listed as missing in the alarms), and then it must be the pool member that drive was; otherwise name it as the pool shows it, by its /dev name or the number zpool status lists for it. |
| `new` | text, up to 80 characters |  | live | **required** The disk to put in its place. |
| `force` | yes or no | `false` | live | Overwrite what is on the new disk. |

### `wipe` {#action-wipe}

Clears a partition that is no longer needed, by zeroing its first and last megabyte and nothing else, so that an install beside another system can use it. It destroys what is on the partition and needs force. Refused for a partition of the pool, the boot partition or the pool's partition on any disk the pool uses, and anything mounted or in use as swap. In the audit log.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `partition` | text, up to 160 characters |  | live | **required** The partition, as serial: the drive's serial, a colon and the partition number, or a kernel name such as /dev/sda3 when only one fixed disk is there. |
| `force` | yes or no | `false` | live | Go ahead and destroy what is on the partition. Without it nothing is written. |

### `detach` {#action-detach}

Takes a disk out of a mirror. The last disk is refused.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disk` | text, up to 80 characters |  | live | **required** The disk to remove. A disk that has died or been pulled can still be named by its serial when the core read it before it went, and then it must be the pool member that drive was; otherwise name it as the pool shows it, by its /dev name or the number zpool status lists for it. |

### `scrub` {#action-scrub}

Starts, pauses or stops a scrub. A start resumes a paused one.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `action` | one of start, pause, stop | `start` | live | start (or resume a paused scrub), pause or stop. |

### `trim` {#action-trim}

Starts or stops a trim of every disk that can.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `action` | one of start, stop | `start` | live | What to do. |

### `sync-esp` {#action-sync-esp}

Copies the boot partition to every disk now.

### `check-esp` {#action-check-esp}

Reads every disk's boot partition now and compares it with the running one, without changing anything. Status shows the last reading, which is at most ten minutes old.

### `clear` {#action-clear}

Resets the pool's error counts, or one disk's, after a cable or power fault. The counts stay until this is done, and so does the alarm they raise.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disk` | text, up to 80 characters |  | live | One disk. Empty is the whole pool. |

### `offline` {#action-offline}

Takes a mirror's disk out of use, before it is pulled.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disk` | text, up to 80 characters |  | live | **required** The disk to take offline. |
| `temporary` | yes or no | `false` | live | Only until the next reboot. |

### `online` {#action-online}

Brings a disk back, and resilvers what it missed.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disk` | text, up to 80 characters |  | live | **required** The disk to bring back. |
| `expand` | yes or no | `false` | live | Grow the disk's partition to the whole disk's new size. |

### `history` {#action-history}

Every command that changed the pool or a dataset, as text, for support.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-DISK-3` | `detach` of the last disk. |
| `E-DISK-4` | E-DISK-4: {new} is smaller than {existing}: {n} against {m} bytes |
| `E-DISK-5` | E-DISK-5: {disk} holds something: {what}. force=yes overwrites it |
| `E-DISK-6` | A disk name that isn't one disk. |
| `E-DISK-7` | Another pool action is running, named. |
| `E-DISK-8` | `wipe` without `force`. |
| `W-DISK-2` | A quota set below what the dataset uses. Refused before anything is applied, as ZFS would refuse the property part way. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/disk` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/disk` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/disk` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/disk/status` | Read the live status. |
| `POST` | `/rest/system/disk/action/attach` | Run `attach`. |
| `POST` | `/rest/system/disk/action/replace` | Run `replace`. |
| `POST` | `/rest/system/disk/action/wipe` | Run `wipe`. |
| `POST` | `/rest/system/disk/action/detach` | Run `detach`. |
| `POST` | `/rest/system/disk/action/scrub` | Run `scrub`. |
| `POST` | `/rest/system/disk/action/trim` | Run `trim`. |
| `POST` | `/rest/system/disk/action/sync-esp` | Run `sync-esp`. |
| `POST` | `/rest/system/disk/action/check-esp` | Run `check-esp`. |
| `POST` | `/rest/system/disk/action/clear` | Run `clear`. |
| `POST` | `/rest/system/disk/action/offline` | Run `offline`. |
| `POST` | `/rest/system/disk/action/online` | Run `online`. |
| `POST` | `/rest/system/disk/action/history` | Run `history`. |

### Changing a row

`PATCH /rest/system/disk` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "log-quota": 16777216
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `attach` {#rest-action-attach}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "new": "serial:EXAMPLE0001"
}
```

#### `replace` {#rest-action-replace}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "old": "serial:EXAMPLE0002",
  "new": "serial:EXAMPLE0001"
}
```

#### `wipe` {#rest-action-wipe}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "partition": "/dev/sda3"
}
```

#### `detach` {#rest-action-detach}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "disk": "serial:EXAMPLE0001"
}
```

#### `scrub` {#rest-action-scrub}

Every argument is optional; one is shown.

```json
{
  "action": "start"
}
```

#### `trim` {#rest-action-trim}

Every argument is optional; one is shown.

```json
{
  "action": "start"
}
```

#### `sync-esp` {#rest-action-sync-esp}

Takes no arguments: send no body, or `{}`.

#### `check-esp` {#rest-action-check-esp}

Takes no arguments: send no body, or `{}`.

#### `clear` {#rest-action-clear}

Every argument is optional; one is shown.

```json
{
  "disk": "serial:EXAMPLE0001"
}
```

#### `offline` {#rest-action-offline}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "disk": "serial:EXAMPLE0001"
}
```

#### `online` {#rest-action-online}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "disk": "serial:EXAMPLE0001"
}
```

#### `history` {#rest-action-history}

Takes no arguments: send no body, or `{}`.


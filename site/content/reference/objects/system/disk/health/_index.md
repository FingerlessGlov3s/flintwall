---
title: "Disk health"
description: "SMART readings and self-tests of every disk, and the pools' health from zpool, with an alarm for each sign of trouble."
object: "/system/disk/health"
generated: true
---

Path: `/system/disk/health`

SMART readings and self-tests of every disk, and the pools' health from zpool, with an alarm for each sign of trouble.

There is exactly one of these, and it always exists.

## Fields

### SMART {#group-smart}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `smart` | yes or no | `true` | live | Raise alarms for what each disk's SMART shows, and run the scheduled self-tests. With this off the drives are still read, so each drive's serial, model and links are always shown and can be used in serial: names; only the SMART alarms and the self-tests stop. |
| `smart-interval` | duration, 1m to 1d | `1h` | live | How often the disks are read. A disk that is asleep is left asleep and skipped. |
| `smart-short-test` | text, up to 20 characters | `sun 03:00` | live | When the short self-test runs, in the box's time zone: none, daily HH:MM, a weekday and time such as sun 03:00, or first- and a weekday such as first-sun 04:00. It takes a few minutes and the disk stays in use. |
| `smart-long-test` | text, up to 20 characters | `first-sun 04:00` | live | When the long self-test runs, in the same forms as smart-short-test. It scans the whole surface and takes hours on a large disk. |
| `smart-avoid-scrub` | yes or no | `true` | live | Hold a long self-test back while a scrub runs, so the two do not slow each other. |

### Thresholds {#group-thresholds}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `wear-warn` | int, 1 to 100 percent | `80` | live | Percent of an SSD's rated life used at which a warning is raised. |
| `temperature-warn` | int, 30 to 100, or one of auto | `auto` | live | Degrees C. auto is the drive's own threshold, else 60 for a disk that spins and 70 for one that doesn't. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `disks` | text, up to 65536 characters | How many, and how many have SMART. |
| `last-reading` | time | When the disks were last read. |
| `pools` | list of text, up to 65536 characters | Each pool's state and its devices' errors. |
| `zfs-events` | text, up to 65536 characters | How many events ZFS has reported since the core started, and the last one. |
| `next-short-test` | text, up to 65536 characters | When the schedule starts the next short self-test. |
| `next-long-test` | text, up to 65536 characters | When the schedule starts the next long self-test. |

## Actions

### `read-now` {#action-read-now}

Read every disk now.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/disk/health` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/disk/health` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/disk/health` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/disk/health/status` | Read the live status. |
| `POST` | `/rest/system/disk/health/action/read-now` | Run `read-now`. |

### Changing a row

`PATCH /rest/system/disk/health` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `read-now` {#rest-action-read-now}

Takes no arguments: send no body, or `{}`.


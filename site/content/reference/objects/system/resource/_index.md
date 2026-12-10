---
title: "Resources"
description: "What the box is and how it's doing, in one place."
object: "/system/resource"
generated: true
---

Path: `/system/resource`

What the box is and how it's doing, in one place. The login summary and the CLI's rescue set read it.

There is exactly one of these, and it always exists.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `uptime` | timespan | How long the box has been running since its last boot. |
| `version` | text, up to 64 characters | The image's version. |
| `kernel` | text, up to 128 characters | The running kernel's release. |
| `cpu-count` | gauge | How many processors (threads) the kernel runs on. |
| `cpu-usage` | gauge | How busy the processors were, all of them together, over the time since the last reading (at least a second; the first reading covers the time since boot). Time waiting for disk is not counted as busy. |
| `cpu-core-usage` | list of gauge | The same for each processor, in the kernel's order, so the first is processor 0. |
| `cpu-load` | text, up to 64 characters | The 1, 5 and 15 minute load averages, from /proc/loadavg. |
| `memory-total` | gauge | The box's memory the kernel can use. |
| `memory-free` | gauge | Memory available to start programs without swapping (MemAvailable), which counts reclaimable cache as free. |
| `storage` | list of text, up to 256 characters | Each pool's size, free space and health, from /system/disk. |
| `temperatures` | list of text, up to 128 characters | Each temperature sensor the kernel has, in degrees Celsius. |
| `core-state` | text, up to 4096 characters | A problem the core found reading the kernel's state for this page. Left out when everything read. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/resource` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/resource` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/resource` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/resource/status` | Read the live status. |

### Changing a row

`PATCH /rest/system/resource` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


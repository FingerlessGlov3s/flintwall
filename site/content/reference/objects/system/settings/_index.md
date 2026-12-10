---
title: "System settings"
description: "Box-wide settings that have no better home."
object: "/system/settings"
generated: true
---

Path: `/system/settings`

Box-wide settings that have no better home.

There is exactly one of these, and it always exists.

## Fields

### Kernel {#group-kernel}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `module-lock` | yes or no | `true` | restart | yes seals kernel module loading once the box is up (kernel.modules_disabled), so code can't be loaded into a running kernel. Turning it off, and turning it on again, take a reboot. It is set after the watchdog driver has loaded. |
| `preload-modules` | one of in-use, all | `in-use` | restart | Modules loaded before the lock. in-use is the core set and the modules the running config needs. all is every module the image allows, so a first GRE or VXLAN tunnel needs no reboot, in exchange for code loaded whether it is used or not. |
| `smt` | yes or no | `true` | restart | Simultaneous multithreading: two threads on each core. no puts nosmt on the kernel's command line, from the next boot, so code on one thread can't read what its sibling leaves in the core's shared buffers, at the cost of half the threads. yes keeps every thread, and the kernel warns at each boot about MDS, MMIO Stale Data and VMSCAPE. |

### Sessions and history {#group-sessions-and-history}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate-retention` | text, up to 16 characters | `7d` | live | How long a candidate nobody has touched is kept, 1h to 365d. |
| `history-retention` | text, up to 16 characters | `2000` | live | How much commit history is kept: a number of commits (100 to 1000000), or a duration (1d to 3650d, such as 90d). Commits a safe-mode checkpoint, a confirmation or a candidate still needs are kept past it. |
| `safe-mode-grace` | text, up to 16 characters | `30s` | live | How long a lost session has before safe mode reverts what it changed, 10s to 10m. Read at each commit. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `smt-active` | yes or no | Whether sibling threads run now, from /sys/devices/system/cpu/smt/active. Left out when the kernel doesn't say. |
| `smt-control` | text, up to 32 characters | The kernel's own word, from /sys/devices/system/cpu/smt/control: on, off, forceoff, notsupported or notimplemented. Empty when the kernel doesn't say. |
| `smt-next-boot` | text, up to 8 characters | on or off: what the kernel's command line holds for the next boot, from fw-platform. Empty when this daemon has no fw-platform. |
| `module-lock-active` | yes or no | Whether the kernel is sealed now, from /proc/sys/kernel/modules_disabled. Left out when the kernel doesn't say. |
| `module-lock-next-boot` | yes or no | Whether the next boot will seal the kernel, from the box's boot file, so a change waiting for a reboot shows beside module-lock-active. Left out when this daemon keeps no boot file. |
| `preload-next-boot` | text, up to 16 characters | in-use or all: what the next boot will load before the lock, from the same file. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/settings` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/settings` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/settings` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/settings/status` | Read the live status. |

### Changing a row

`PATCH /rest/system/settings` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


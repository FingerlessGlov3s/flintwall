---
title: "Clock"
description: "The time zone, the clock as the kernel and the hardware clock see it, and setting the time by hand."
object: "/system/clock"
generated: true
---

Path: `/system/clock`

The time zone, the clock as the kernel and the hardware clock see it, and setting the time by hand. The zone is for people and for schedules: the daemons the box runs keep UTC.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `time-zone-name` | text, up to 64 characters | `UTC` | live | An IANA zone name, case sensitive. Schedules, time rules and displayed times move at once; running daemons are untouched. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `time` | text, up to 16 characters | The time in the box's zone. |
| `date` | text, up to 16 characters | The date in the box's zone. |
| `gmt-offset` | text, up to 16 characters | The zone's offset from UTC now. |
| `dst-active` | yes or no | Whether the zone is on summer time. |
| `next-transition` | text, up to 64 characters | When the zone's offset next changes, and to what. Empty for a zone that does not change. |
| `synced` | yes or no | Whether the time client says it is synchronised. Left out when it could not be read. |
| `kernel-sync` | yes or no | Whether the kernel says the clock is synchronised: what every other process sees. Left out when it could not be read. |
| `max-error` | text, up to 32 characters | The kernel's bound on how wrong the clock can be. |
| `est-error` | text, up to 32 characters | The kernel's estimate of how wrong it is. |
| `tai-offset` | timespan | Seconds the kernel adds to UTC to get atomic time. Left out when it could not be read. |
| `rtc-present` | yes or no | Whether the box has a hardware clock. |
| `rtc-time` | text, up to 64 characters | The hardware clock's time, in UTC. |
| `rtc-offset` | text, up to 32 characters | How far the hardware clock is from the system clock. |
| `rtc-battery` | text, up to 64 characters | The hardware clock's battery, where the driver says. Not reported otherwise. |
| `clock-source` | text, up to 32 characters | The kernel's time source. One that falls back from the processor's counter may drift. |
| `time-source-at-boot` | one of rtc, floor, none, unknown | Where the clock came from before the time client: the hardware clock, the floor (the image's build time or the last time the core saw), or nothing. |
| `tzdata` | text, up to 64 characters | The version of the zone database. |
| `leap-list-expires` | text, up to 64 characters | When the leap second list the image carries runs out. |

## Actions

### `set` {#action-set}

Sets the time once. While the time client is synchronised it is refused unless force is yes; otherwise the client takes the time as a reference; with it stopped, the clock is set directly. Audited with the old and new times.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `time` | text, up to 40 characters |  | live | **required** The time to set. |
| `force` | yes or no | `false` | live | Even while the time client is synchronised, which will then pull the clock back. |

### `release-retention` {#action-release-retention}

Lets, once, each place whose age cut is refused because it would remove more than half of what the place holds make that cut at its next pass (the retention-held alarm names them): what the cut removes is gone. A cut held by a forward step of the clock is not lifted: put the clock right, or it goes ahead after a day. Without this a refusal that has stood 7 days on the same place is accepted by itself. Audited with the places lifted.

### `sync-rtc` {#action-sync-rtc}

Writes the system time to the hardware clock now. Refused with no hardware clock.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-CLOCK-1` | `time-zone-name` is not in the installed `tzdata`. |
| `E-CLOCK-2` | `set` while chrony is synchronised, without `force=yes`. |
| `W-CLOCK-1` | `set` with NTP enabled: it will be overwritten. A large jump also affects DNSSEC, NTS and certificate checks. |
| `W-CLOCK-2` | `set` moves the clock backwards: WireGuard peers refuse a handshake older than the last they saw from this box until the clock passes it, and leases and logs see the jump. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/clock` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/clock` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/clock` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/clock/status` | Read the live status. |
| `POST` | `/rest/system/clock/action/set` | Run `set`. |
| `POST` | `/rest/system/clock/action/release-retention` | Run `release-retention`. |
| `POST` | `/rest/system/clock/action/sync-rtc` | Run `sync-rtc`. |

### Changing a row

`PATCH /rest/system/clock` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `set` {#rest-action-set}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "time": "2026-01-02T15:04:05Z"
}
```

#### `release-retention` {#rest-action-release-retention}

Takes no arguments: send no body, or `{}`.

#### `sync-rtc` {#rest-action-sync-rtc}

Takes no arguments: send no body, or `{}`.


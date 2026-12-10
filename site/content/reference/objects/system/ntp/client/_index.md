---
title: "NTP client"
description: "Time synchronisation by chronyd."
object: "/system/ntp/client"
generated: true
---

Path: `/system/ntp/client`

Time synchronisation by chronyd. There's no default source: with none, chronyd doesn't run unless the server is on, and an alarm says so.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | restart | Keep the configuration, but don't run it. yes stops the clock being synchronised from the sources. |
| `makestep-threshold` | duration, 0s to 365d | `1s` | restart | An offset larger than this is stepped rather than slewed, for the first makestep-limit updates. |
| `makestep-limit` | int, -1 to 1000000 | `3` | restart | Updates during which a step is allowed. -1 is always. |
| `rtcsync` | yes or no | `true` | restart | The kernel copies the time to the RTC every 11 minutes. |
| `authselectmode` | one of require, prefer, mix, ignore | `mix` | restart | How authenticated and plain sources mix. prefer leaves plain sources out while an authenticated one, by NTS or by a key, is usable. |
| `nocerttimecheck` | int, 0 to 100 | `1` | restart | Clock updates before an NTS certificate's dates are checked, for a box with no RTC. |
| `trusted-certs` | list of reference to `/system/certificate`, no repeats, at most 16 |  | restart | Trusted /system/certificate rows NTS servers' certificates are checked against, beside the system's CAs: for a server with a private CA. |
| `nosystemcert` | yes or no | `false` | restart | Trust only trusted-certs, not the system's CAs, for NTS. |
| `nts-refresh` | duration, 1h to 365d | `28d` | restart | How often each NTS source's keys are agreed again by NTS-KE. |
| `minsources` | int, 1 to 16 | `1` | restart | Sources that have to agree before the clock is adjusted. Above 1, one bad source can't steer it alone. |
| `maxdistance` | int, 1 to 100 s | `3` | restart | The largest root distance, in seconds, a source may have and still be used. |
| `maxchange-offset` | duration, 1ms to 365d |  | restart | Refuse a clock update that would move the clock by more than this, once maxchange-start updates have happened: one source that goes wrong can't carry the clock a long way. Empty is off. chronyd exits after maxchange-ignore refusals, and is started again. |
| `maxchange-start` | int, 0 to 1000000 | `1` | restart | Clock updates after chronyd starts before maxchange-offset applies, so the first correction of a clock that is far out is allowed. |
| `maxchange-ignore` | int, 0 to 1000 | `1` | restart | Updates larger than maxchange-offset to ignore, before chronyd exits. |
| `maxclockerror` | text, up to 16 characters | `1` | restart | The most the system clock's frequency may be out, in parts per million, as chronyd assumes it when it weighs the sources. |
| `leapsecmode` | one of system, step, slew, ignore | `system` | restart | How a leap second is handled: system leaves it to the kernel, step makes a step at the leap, slew spreads it over about 12 seconds, and ignore leaves the clock to be corrected afterwards. |
| `dscp` | int, 0 to 63 | `0` | restart | The DSCP value of the NTP packets the box sends, as a number. |
| `refresh` | duration, 1m to 365d | `14d` | restart | How often names of sources are looked up again for an address that changed. |
| `acquisition-port` | int, 1 to 65535 |  | restart | The source port the box sends NTP requests from. Empty is one chosen at random for each, which a firewall in the way may not like. |
| `acquisition-device` | text, up to 15 characters |  | restart | Send the box's own NTP requests through this interface alone. |
| `source-address` | list of address, no repeats, at most 2 |  | restart | The address the box's NTP requests come from, one of each family. Empty lets the route choose. |
| `hwtimestamp` | list of text, up to 15 characters, at most 16 |  | restart | Interfaces whose network card timestamps NTP packets itself, which is more exact. A card that can't makes chronyd refuse to start. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `status` | state | synchronised, unsynchronised, stopped or no-source. Left out when it could not be read. |
| `synced-server` | text, up to 65536 characters | The source the clock follows. |
| `stratum` | text, up to 65536 characters | The clock's stratum. |
| `offset` | text, up to 65536 characters | Seconds from true time now. |
| `last-offset` | text, up to 65536 characters | The last update's offset. |
| `rms-offset` | text, up to 65536 characters | The long-term average offset. |
| `frequency` | text, up to 65536 characters | ppm the clock runs fast or slow. |
| `leap-status` | text, up to 65536 characters | Normal, Insert second, Delete second or Not synchronised. |
| `skew` | text, up to 65536 characters | ppm, the frequency's error bound. |
| `root-delay` | text, up to 65536 characters | To the stratum 1 at the root. |
| `root-dispersion` | text, up to 65536 characters | Error accumulated to the root. |
| `update-interval` | text, up to 65536 characters | Seconds between the last two updates. |
| `sources` | list of text, up to 65536 characters | Each source as chronyd has it. |
| `activity` | text, up to 65536 characters | Sources online, offline, in a burst, and unresolved. |
| `clock-steps` | text, up to 65536 characters | Changes of more than half a second, and the last. |

## Actions

### `step-now` {#action-step-now}

Step the clock to the sources' time now, chronyc makestep.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/ntp/client` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/ntp/client` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/ntp/client` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/ntp/client/status` | Read the live status. |
| `POST` | `/rest/system/ntp/client/action/step-now` | Run `step-now`. |

### Changing a row

`PATCH /rest/system/ntp/client` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `step-now` {#rest-action-step-now}

Takes no arguments: send no body, or `{}`.


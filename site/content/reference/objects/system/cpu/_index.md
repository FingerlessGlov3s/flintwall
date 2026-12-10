---
title: "CPU"
description: "The processor's speed policy on real hardware: the governor, how low and how high the clock may go, and the energy preference."
object: "/system/cpu"
generated: true
---

Path: `/system/cpu`

The processor's speed policy on real hardware: the governor, how low and how high the clock may go, and the energy preference. One policy for every core. A setting left unset is not written, and the kernel's value stays and is shown.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `governor` | text, up to 64 characters |  | live | The cpufreq governor, one of available-governors. performance holds the clock at the highest the limits allow. powersave on intel_pstate still follows load, with energy-preference setting how fast it climbs. Unset leaves the kernel's. |
| `min-frequency` | text, up to 24 characters |  | live | The lowest the clock may drop to, such as 800MHz or 1.2GHz, within the processor's range. Equal to max-frequency it pins the clock. Under the performance governor it changes nothing a reader can see. Unset leaves the kernel's. |
| `max-frequency` | text, up to 24 characters |  | live | The highest the clock may rise to, for a quiet or cool box, within the processor's range and not below min-frequency. Unset leaves the kernel's. |
| `energy-preference` | text, up to 64 characters |  | live | How fast the clock climbs, one of energy-preferences-available, such as performance, balance_performance, balance_power, power or default. Only where the driver has one (intel_pstate, amd-pstate). Unset leaves the kernel's. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `supported` | text, up to 256 characters | yes or no. No says why: no cpufreq on this machine, as on a virtual machine, or a driver that offers no control. |
| `driver` | text, up to 64 characters | The cpufreq driver, such as intel_pstate, amd-pstate or acpi-cpufreq. |
| `available-governors` | list of text, up to 64 characters | The governors this machine offers: what governor accepts here. |
| `energy-preferences-available` | list of text, up to 64 characters | The energy preferences this driver offers. Empty where it has none. |
| `hardware-min-frequency` | text, up to 24 characters | The lowest frequency any core supports: the floor for both limits. On a processor with two kinds of core it is the lowest of them; a core whose own floor is higher is held to it. |
| `hardware-max-frequency` | text, up to 24 characters | The highest frequency any core supports: the ceiling for both limits. On a processor with two kinds of core it is the highest of them; a core whose own top is lower is held to it. |
| `governor` | text, up to 64 characters | The governor the first core holds now. |
| `min-frequency` | text, up to 24 characters | The minimum the first core holds now. |
| `max-frequency` | text, up to 24 characters | The maximum the first core holds now. |
| `energy-preference` | text, up to 64 characters | The energy preference the first core holds now. Empty where the driver has none. |
| `cpu` | list of record of core, governor, min-frequency, max-frequency, frequency, hardware-max-frequency, energy-preference | Each core: its number, governor, the limits it holds, its clock now and its energy preference. |
| `turbo` | text, up to 64 characters | supported, enabled or disabled, or not reported by this driver. Read-only: it is shown and not set. |
| `idle-driver` | text, up to 64 characters | The cpuidle driver, which deep idle states the box uses. Empty when there is none. |
| `idle-governor` | text, up to 64 characters | The cpuidle governor. Empty when there is none. |
| `mismatch` | list of text, up to 256 characters | Each core whose value differs from the config, with the value the kernel holds. An alarm stands while there is one. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-CPU-1` | governor {name} is not offered by the {driver} driver; it offers {list} |
| `E-CPU-2` | min-frequency {min} is above max-frequency {max}; lower the minimum or raise the maximum |
| `E-CPU-3` | {setting} {value} is outside this processor's {low} to {high}; pick a value inside it |
| `E-CPU-4` | energy-preference {name} is not offered; this driver offers {list, or none} |
| `W-CPU-1` | A setting is set on a machine with no cpufreq. A VM, or hardware with the driver off. `no cpufreq on this machine, so {setting} is not applied`. It needs acknowledging, and the status says `supported` is no. |
| `W-CPU-2` | min-frequency is ignored under the performance governor |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/cpu` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/cpu` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/cpu` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/cpu/status` | Read the live status. |

### Changing a row

`PATCH /rest/system/cpu` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


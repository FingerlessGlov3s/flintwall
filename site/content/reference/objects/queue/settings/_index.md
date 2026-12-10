---
title: "Queue settings"
description: "The qdisc an interface with no /queue row gets."
object: "/queue/settings"
generated: true
---

Path: `/queue/settings`

The qdisc an interface with no /queue row gets.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `default-qdisc` | one of fq_codel, fq, cake, pfifo_fast, sfq, fq_pie, pie, codel | `fq_codel` | live | net.core.default_qdisc. The kernel gives it to interfaces made after it changes, so the core puts it on the config's interfaces that already exist and have no /queue row. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `kernel-default-qdisc` | text, up to 65536 characters | What net.core.default_qdisc holds, or that this network namespace has none, as only the first one does. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/queue/settings` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/queue/settings` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/queue/settings` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/queue/settings/status` | Read the live status. |

### Changing a row

`PATCH /rest/queue/settings` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


---
title: "Identity"
description: "The router's name, which appears in the CLI prompt, syslog, SNMP, DHCP client hostname and LLDP."
object: "/system/identity"
generated: true
---

Path: `/system/identity`

The router's name, which appears in the CLI prompt, syslog, SNMP, DHCP client hostname and LLDP.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `name` | label, 1 to 63 characters | `flintwall` | live | The name of this box: a DNS label of 1 to 63 characters. Stays on this box and isn't sent to an HA peer. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/identity` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/identity` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/identity` | Stage a whole-form save: fields left out go back to their defaults. |

### Changing a row

`PATCH /rest/system/identity` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


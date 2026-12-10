---
title: "Simulate a packet"
description: "Says which route, zones, zone pair, rule and NAT a packet you describe would meet, without sending anything."
object: "/firewall/simulate"
generated: true
---

Path: `/firewall/simulate`

Says which route, zones, zone pair, rule and NAT a packet you describe would meet, without sending anything. The packet is the first of a new connection, walked through the rules exactly as they are compiled, in the order the kernel runs them: the box's own rows, the raw stage, NAT and the checks outside a zone pair included. What it can't know, such as a rate limit or a DSCP it wasn't given, it lists under may-match rather than guess. It works on the running configuration, or on a candidate to check a change first.

There is exactly one of these, and it always exists.

## Actions

### `evaluate` {#action-evaluate}

Work out what the firewall would do with the packet described.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `src` | address |  | live | **required** The source address. |
| `dst` | address |  | live | **required** The destination address. |
| `proto` | text, up to 16 characters |  | live | The protocol: tcp, udp, icmp and so on. Required, unless a service gives it. |
| `sport` | int, 0 to 65535 |  | live | The source port. |
| `dport` | int, 0 to 65535 |  | live | The destination port. |
| `src-service` | text, up to 32 characters |  | live | In place of proto and sport: a service's protocols and ports, with one answer for each. |
| `dst-service` | text, up to 32 characters |  | live | In place of proto and dport: a service's protocols and ports, with one answer for each. |
| `icmp-type` | text, up to 32 characters |  | live | For ICMP: the type, by name, such as echo-request. |
| `in-interface` | text, up to 15 characters |  | live | The interface the packet arrives on. Empty means it comes from this box. |
| `out-interface` | text, up to 15 characters |  | live | The interface to treat the packet as leaving by, as if the route said so. Otherwise the kernel's route lookup decides. |
| `mark` | int, 0 to 4294967295 |  | live | Treat the packet as carrying this mark number, to test rules that match marks. |
| `ttl` | int, 1 to 255 |  | live | The packet's TTL, or hop limit on IPv6, to test rules that match it. Unset, a rule that matches it is listed under may-match, except for neighbour discovery, which always has 255. |
| `candidate` | text, up to 64 characters |  | live | A candidate's id. Without one, this is what's running. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/simulate` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/firewall/simulate` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/firewall/simulate` | Stage a whole-form save: fields left out go back to their defaults. |
| `POST` | `/rest/firewall/simulate/action/evaluate` | Run `evaluate`. |

### Changing a row

`PATCH /rest/firewall/simulate` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `evaluate` {#rest-action-evaluate}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "src": "2001:db8::1",
  "dst": "2001:db8::1"
}
```


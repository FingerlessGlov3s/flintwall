---
title: "Timeout policies"
description: "Named timeouts for one protocol's states, set on the connections a rule or a pair accepts, in place of /firewall/conntrack's."
object: "/firewall/ct-timeout-policy"
generated: true
---

Path: `/firewall/ct-timeout-policy`

Named timeouts for one protocol's states, set on the connections a rule or a pair accepts, in place of /firewall/conntrack's. An nft ct timeout object each.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the row, but don't compile it. What names it then keeps /firewall/conntrack's timeouts, and a warning says so. |
| `name` | text, up to 32 characters |  | live | **required** The policy's name, which rules and zone policy rows give in ct-timeout-policy. |
| `protocol` | one of tcp, udp |  | live | **required** The one protocol this policy is for, tcp or udp: nft's timeout objects take only those two. The state timeouts below must match it. |
| `l3proto` | one of both, ipv4, ipv6 | `both` | live | Which family's connections the policy is for: both, ipv4 or ipv6. The kernel doesn't check this, so the compiler only attaches it to connections of that family. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Timeouts {#group-timeouts}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `tcp-syn-sent-timeout` | int, 1 to 2147483647 s |  | live | Seconds, in nft's state syn_sent. Only with protocol=tcp. Unset, it's /firewall/conntrack's tcp-syn-sent-timeout. Applies when `protocol` is `tcp`. |
| `tcp-syn-received-timeout` | int, 1 to 2147483647 s |  | live | Seconds, in nft's state syn_recv. Only with protocol=tcp. Unset, it's /firewall/conntrack's tcp-syn-received-timeout. Applies when `protocol` is `tcp`. |
| `tcp-established-timeout` | int, 1 to 2147483647 s |  | live | Seconds, in nft's state established. Only with protocol=tcp. Unset, it's /firewall/conntrack's tcp-established-timeout. Applies when `protocol` is `tcp`. |
| `tcp-fin-wait-timeout` | int, 1 to 2147483647 s |  | live | Seconds, in nft's state fin_wait. Only with protocol=tcp. Unset, it's /firewall/conntrack's tcp-fin-wait-timeout. Applies when `protocol` is `tcp`. |
| `tcp-close-wait-timeout` | int, 1 to 2147483647 s |  | live | Seconds, in nft's state close_wait. Only with protocol=tcp. Unset, it's /firewall/conntrack's tcp-close-wait-timeout. Applies when `protocol` is `tcp`. |
| `tcp-last-ack-timeout` | int, 1 to 2147483647 s |  | live | Seconds, in nft's state last_ack. Only with protocol=tcp. Unset, it's /firewall/conntrack's tcp-last-ack-timeout. Applies when `protocol` is `tcp`. |
| `tcp-time-wait-timeout` | int, 1 to 2147483647 s |  | live | Seconds, in nft's state time_wait. Only with protocol=tcp. Unset, it's /firewall/conntrack's tcp-time-wait-timeout. Applies when `protocol` is `tcp`. |
| `tcp-close-timeout` | int, 1 to 2147483647 s |  | live | Seconds, in nft's state close. Only with protocol=tcp. Unset, it's /firewall/conntrack's tcp-close-timeout. Applies when `protocol` is `tcp`. |
| `tcp-syn-sent2-timeout` | int, 1 to 2147483647 s |  | live | Seconds, in nft's state syn_sent2. Only with protocol=tcp. Unset, it's the kernel's 120. Applies when `protocol` is `tcp`. |
| `tcp-max-retrans-timeout` | int, 1 to 2147483647 s |  | live | Seconds, in nft's state retrans. Only with protocol=tcp. Unset, it's /firewall/conntrack's tcp-max-retrans-timeout. Applies when `protocol` is `tcp`. |
| `tcp-unacked-timeout` | int, 1 to 2147483647 s |  | live | Seconds, in nft's state unack. Only with protocol=tcp. Unset, it's /firewall/conntrack's tcp-unacked-timeout. Applies when `protocol` is `tcp`. |
| `udp-timeout` | int, 1 to 2147483647 s |  | live | Seconds, in nft's state unreplied. Only with protocol=udp. Unset, it's /firewall/conntrack's udp-timeout. Applies when `protocol` is `udp`. |
| `udp-stream-timeout` | int, 1 to 2147483647 s |  | live | Seconds, in nft's state replied. Only with protocol=udp. Unset, it's /firewall/conntrack's udp-stream-timeout. Applies when `protocol` is `udp`. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `object` | text, up to 256 characters | The name of the nft object this policy compiles to. A change to the policy makes a new object. |
| `loaded` | yes or no | Whether the kernel has that object now, from nft's listing. |
| `timeouts` | list of text, up to 256 characters, at most 4096 | Every state with the seconds the object holds: the ones set here, and the rest taken from /firewall/conntrack. |
| `referenced-by` | list of text, up to 256 characters, at most 4096 | The firewall rules and zone policy rows that name this policy. |

## Actions

### `compile` {#action-compile}

Show the nft object this policy compiles to, without applying it.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | A candidate's id. Without one, this compiles what's running. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-FW-45` | `ct-timeout-policy` naming no policy. |
| `E-FW-46` | Two policies in one list for the same protocol on a family both cover, as a connection keeps only the last. |
| `E-FW-47` | `ct-timeout-policy` where there's no connection to set it on: a rule that doesn't accept, one with `track=no`, or a stateless pair. |
| `W-FW-52` | A disabled policy that something names, which then sets nothing. |
| `W-FW-53` | A policy that can't apply to what the rule matches: for another protocol, or another family. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/ct-timeout-policy` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/firewall/ct-timeout-policy` | Stage a new row. |
| `GET` | `/rest/firewall/ct-timeout-policy/{selector}` | Read one row. |
| `PATCH` | `/rest/firewall/ct-timeout-policy/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/firewall/ct-timeout-policy/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/firewall/ct-timeout-policy/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/firewall/ct-timeout-policy/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/firewall/ct-timeout-policy/{selector}/action/compile` | Run `compile`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/firewall/ct-timeout-policy/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/firewall/ct-timeout-policy/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/firewall/ct-timeout-policy` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "protocol": "tcp"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/firewall/ct-timeout-policy/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `compile` {#rest-action-compile}

Every argument is optional; one is shown.

```json
{
  "candidate": "example"
}
```


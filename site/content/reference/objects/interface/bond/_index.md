---
title: "Bond"
description: "A bond of Ethernet-type ports, in any of the kernel's modes."
object: "/interface/bond"
generated: true
---

Path: `/interface/bond`

A bond of Ethernet-type ports, in any of the kernel's modes.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 15 characters |  | live | **required** The kernel's name for this interface. |
| `mode` | one of balance-rr, active-backup, balance-xor, broadcast, 802.3ad, balance-tlb, balance-alb |  | recreate | **required** The kernel needs the bond down and with no members to change it, so all members are released and re-added. The routes, nexthops and static neighbours the kernel deletes with the bond going down, on it and on its VLANs, are put back in the same commit. |
| `slaves` | list of text, up to 15 characters, no repeats, at least 1, at most 64 |  | flap | **required** Members. Each added port flaps, as it must be down to join. Other members keep running. |
| `mac-address` | MAC address |  | flap | Without one, the first member's address. |
| `min-links` | int, 0 to 64 | `0` | live | Carrier stays off below this many working links. |
| `all-slaves-active` | yes or no | `false` | live | Deliver frames received on inactive members. |
| `arp` | one of no, yes, proxy-arp, local-proxy-arp | `yes` | live | ARP on the bond. proxy-arp answers for addresses routed elsewhere, and local-proxy-arp also for hosts on the same port, as private VLANs need. |
| `arp-timeout` | duration, 1s to 1h, or one of auto | `auto` | live | How long a neighbour stays reachable, or auto for the kernel's default. Set here, it's ahead of /ip/settings/interface. |
| `mtu` | int, 68 to 65535 bytes | `1500` | flap | Written to every member in turn, and each resets on igb and e1000e. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### LACP {#group-lacp}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `lacp-rate` | one of slow, fast | `slow` | flap | Needs the bond down, so the whole trunk stops. slow is 30s, fast is 1s. Applies when `mode` is `802.3ad`. |
| `lacp-mode` | one of active, passive | `active` | flap | Needs the bond down. Applies when `mode` is `802.3ad`. |
| `ad-select` | one of stable, bandwidth, count, actor_port_prio | `stable` | flap | How the active aggregator is chosen. Needs the bond down. Applies when `mode` is `802.3ad`. |
| `lacp-system-id` | MAC address |  | flap | Without one, the bond's address. Applies when `mode` is `802.3ad`. |
| `lacp-system-priority` | int, 1 to 65535 | `65535` | flap | The system priority sent to the partner. Applies when `mode` is `802.3ad`. |
| `lacp-strict` | yes or no | `false` | live | Keep the bond down without a partner. Refused at commit if this kernel lacks it. Applies when `mode` is `802.3ad`. |
| `member-actor-port-prio` | list of text, up to 32 characters, no repeats, at most 64 |  | live | LACP port priorities, as member=number. Refused at commit if this kernel lacks it. Applies when `mode` is `802.3ad`. |
| `lacp-user-key` | int, 0 to 1023 | `0` | flap | The user part of the LACP key. Needs the bond down, so the whole trunk stops. Applies when `mode` is `802.3ad`. |
| `coupled-control` | yes or no | `true` | flap | Collecting and distributing are switched together. In 802.3ad. Needs the bond down. Applies when `mode` is `802.3ad`. |
| `broadcast-neighbor` | yes or no | `false` | live | Send ARP and neighbour discovery out of every member. In 802.3ad. Applies when `mode` is `802.3ad`. |

### Balancing {#group-balancing}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `xmit-hash-policy` | one of layer2, layer2+3, layer3+4, encap2+3, encap3+4, vlan+srcmac | `layer2` | live | How flows are spread over links. On a routed trunk, use layer2+3 or layer3+4. |
| `lp-interval` | int, 1 to 65535 s | `1` | live | Seconds between learning packets, in balance-tlb and balance-alb. Applies when `mode` is `balance-tlb` or `balance-alb`. |
| `packets-per-slave` | int, 0 to 65535 packets | `1` | live | In balance-rr. 0 picks randomly. Applies when `mode` is `balance-rr`. |
| `tlb-dynamic-lb` | yes or no | `true` | flap | Balance by load, in balance-tlb and balance-alb. Needs the bond down. Applies when `mode` is `balance-tlb` or `balance-alb`. |
| `member-queue-id` | list of text, up to 32 characters, no repeats, at most 64 |  | live | Transmit queue ids, as member=number. Unlisted members get 0. |

### Failover {#group-failover}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `primary` | text, up to 15 characters |  | live | Preferred member, in active-backup, balance-tlb and balance-alb. Applies when `mode` is `active-backup` or `balance-tlb` or `balance-alb`. |
| `primary-reselect` | one of always, better, failure | `always` | live | When the primary takes back over. |
| `fail-over-mac` | one of none, active, follow | `none` | recreate | Needs the bond empty, so all members are released and re-added. |
| `peer-notifications` | int, 0 to 255 | `1` | live | Gratuitous ARPs and unsolicited neighbour adverts after a failover. |
| `peer-notif-delay` | duration, 0s to 5m | `0s` | live | Delay between those. |
| `member-prio` | list of text, up to 32 characters, no repeats, at most 64 |  | live | Member priorities, as member=number, in active-backup, balance-tlb and balance-alb. Applies when `mode` is `active-backup` or `balance-tlb` or `balance-alb`. |
| `resend-igmp` | int, 0 to 255 | `1` | live | IGMP reports sent after a failover. |

### Monitoring {#group-monitoring}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `miimon` | duration, 0s to 1h | `100ms` | live | MII polling interval. 0 is off. Excludes arp-interval. |
| `link-monitoring` | one of mii, arp, none | `mii` | live | Which of miimon and arp-interval is in use. |
| `up-delay` | duration, 0s to 1h | `0s` | live | A multiple of miimon. The kernel rounds down. |
| `down-delay` | duration, 0s to 1h | `0s` | live | A multiple of miimon. The kernel rounds down. |
| `arp-interval` | duration, 0s to 1h | `0s` | live | ARP probing interval. 0 is off. Not in 802.3ad, balance-tlb or balance-alb. |
| `arp-ip-targets` | list of IPv4 address, no repeats, at most 16 |  | live | IPv4 addresses to probe. |
| `ns-ip6-targets` | list of IPv6 address, no repeats, at most 16 |  | live | IPv6 addresses to probe with neighbour solicitations. |
| `arp-validate` | one of none, active, backup, all, filter, filter_active, filter_backup | `none` | live | Which replies count as proof of life. |
| `arp-all-targets` | one of any, all | `any` | live | Whether any or all targets must answer. |
| `arp-missed-max` | int, 1 to 255 | `2` | live | Missed probes before a link counts as down. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `running` | yes or no | Up, with a carrier. Can be used as a trigger condition. |
| `mode` | text, up to 128 characters | The mode the kernel has. |
| `active-ports` | list of text, up to 15 characters, at most 64 | Members in active state. |
| `inactive-ports` | list of text, up to 15 characters, at most 64 | Members in backup state. |
| `active-slave` | text, up to 128 characters | The active member. |
| `member-link` | list of text, up to 128 characters, at most 64 | Each member's MII status. |
| `member-link-failures` | list of text, up to 128 characters, at most 64 | Each member's link failure count. |
| `member-perm-mac` | list of text, up to 128 characters, at most 64 | Each member's permanent address. |
| `lacp-aggregator` | text, up to 128 characters | The active aggregator and its port count. |
| `lacp-actor-key` | gauge | Our LACP key. |
| `lacp-partner-key` | gauge | The partner's LACP key. |
| `lacp-partner-system-id` | text, up to 128 characters | All zeroes means no partner, the most common LACP fault. |
| `member-aggregator` | list of text, up to 128 characters, at most 64 | A member on a different aggregator isn't carrying traffic with the rest. |
| `member-actor-state` | list of text, up to 128 characters, at most 64 | Each member's LACP state. |
| `member-partner-state` | list of text, up to 128 characters, at most 64 | The partner's LACP state, for each member. |
| `member-churn-state` | list of text, up to 128 characters, at most 64 | Each member's churn state, where the kernel gives it. |
| `partner-sys-priority` | gauge | The partner's system priority. |
| `rx-rate` | gauge | Bits per second received, sampled each second. |
| `tx-rate` | gauge | Bits per second sent. |
| `rx-packet-rate` | gauge | Packets per second received. |
| `tx-packet-rate` | gauge | Packets per second sent. |
| `rx-error-rate` | gauge | Receive errors per second. |
| `tx-error-rate` | gauge | Transmit errors per second. |
| `rx-drop-rate` | gauge | Receive drops per second. |
| `tx-drop-rate` | gauge | Transmit drops per second. |
| `utilisation` | text, up to 64 characters | Percent of the negotiated speed, each way. Empty with no real speed. |
| `peak-rx-rate` | gauge | Highest receive rate in the last 5 minutes. |
| `peak-tx-rate` | gauge | Highest transmit rate in the last 5 minutes. |
| `rate-history` | json | The last 5 minutes at one sample per second, for the small graph: a list of rx and tx bits per second. |
| `rx-byte` | counter | Bytes received, from a 64-bit counter, relative to the last reset-counters. |
| `tx-byte` | counter | Bytes sent. |
| `rx-packet` | counter | Packets received. |
| `tx-packet` | counter | Packets sent. |
| `rx-error` | counter | Receive errors. |
| `tx-error` | counter | Transmit errors. |
| `rx-drop` | counter | Receive drops. |
| `tx-drop` | counter | Transmit drops. |
| `link-downs` | counter | Times the carrier has gone down. |
| `last-link-up-time` | time | When the carrier last came up, as seen by the watcher. Left out until it has. |
| `last-link-down-time` | time | When the carrier last went down. Left out until it has. |

## Actions

### `monitor` {#action-monitor}

Returns the current status.

### `monitor-slaves` {#action-monitor-slaves}

Returns each member's LACP state.

### `set-active-slave` {#action-set-active-slave}

Fails over to the named member at once. In active-backup, balance-tlb and balance-alb.

Arguments:

### General {#group-general-set-active-slave}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `member` | text, up to 15 characters |  | live | **required** The member to make active. |

### `reset-counters` {#action-reset-counters}

Stores a baseline, see /interface.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/interface/bond` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/interface/bond` | Stage a new row. |
| `GET` | `/rest/interface/bond/{selector}` | Read one row. |
| `PATCH` | `/rest/interface/bond/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/interface/bond/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/interface/bond/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/interface/bond/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/interface/bond/{selector}/action/monitor` | Run `monitor`. |
| `POST` | `/rest/interface/bond/{selector}/action/monitor-slaves` | Run `monitor-slaves`. |
| `POST` | `/rest/interface/bond/{selector}/action/set-active-slave` | Run `set-active-slave`. |
| `POST` | `/rest/interface/bond/{selector}/action/reset-counters` | Run `reset-counters`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/interface/bond/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/interface/bond/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/interface/bond` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "mode": "balance-rr",
  "slaves": ["example"]
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/interface/bond/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `monitor` {#rest-action-monitor}

Takes no arguments: send no body, or `{}`.

#### `monitor-slaves` {#rest-action-monitor-slaves}

Takes no arguments: send no body, or `{}`.

#### `set-active-slave` {#rest-action-set-active-slave}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "member": "example"
}
```

#### `reset-counters` {#rest-action-reset-counters}

Takes no arguments: send no body, or `{}`.


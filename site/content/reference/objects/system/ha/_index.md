---
title: "HA"
description: "A two-box active/passive pair: VRRP moves the virtual addresses, conntrackd the firewall's state, and the replicator the shared config."
object: "/system/ha"
generated: true
---

Path: `/system/ha`

A two-box active/passive pair: VRRP moves the virtual addresses, conntrackd the firewall's state, and the replicator the shared config.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `true` | restart | Keep the configuration, but don't run it. The HA pair is keepalived (VRRP), conntrackd (connection state sync) and the config replicator: yes means no HA process runs at all. Changing it restarts them. A config secondary takes its users, groups, tokens and keys from the primary, so this needs a group that holds every permission, never an API token, and the current password from a web session. |
| `config-role` | one of primary, secondary |  | live | Which box takes shared config commits, primary or secondary. It is separate from which box is active in VRRP, and is changed only through promote-config. A config secondary takes its users, groups, tokens and keys from the primary, so this needs a group that holds every permission, never an API token, and the current password from a web session. Stays on this box and isn't sent to an HA peer. |
| `peer-certificate` | text, up to 95 characters |  | live | The SHA-256 fingerprint of the peer's pinned certificate. Set by the pair action, not by hand. A config secondary takes its users, groups, tokens and keys from the primary, so this needs a group that holds every permission, never an API token, and the current password from a web session. Stays on this box and isn't sent to an HA peer. |
| `active-only` | list of text, up to 128 characters, no repeats, at most 256 |  | live | Objects that run on the active box only, each as \<path>:\<name>, such as /interface/pppoe-client:wan. They start when this box takes over and stop when it gives up the active role. |
| `takeover-gate` | yes or no | `true` | live | Drop new forwarded connections while the box is standby, and at takeover until conntrackd has committed the synced connection state, so a flow is not mistaken for a new one. |

### Failover {#group-failover}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `failover-hold-down` | int, 0 to 86400 s | `300` | live | Seconds after a check-driven failover during which no further check-driven failover happens, so the pair cannot flap. A manual failover ignores it. |
| `split-brain-hold` | int, 1 to 3600 s | `5` | live | Seconds both boxes may claim to be active before split-brain-action is taken. |
| `split-brain-action` | one of fault-lower, alarm-only | `fault-lower` | live | What to do when both boxes stay active. fault-lower: the lower-priority box faults itself until the peer stops being active. alarm-only: only raise the alarm. A lower box held in fault is let back by split-brain-settle. |
| `split-brain-settle` | int, 0 to 3600 s | `30` | live | Seconds the other box must be the one active box, with this one held in fault by a split, before the hold lifts by itself. It doubles each time a split returns soon after. 0 keeps the hold until the other box stops being active. |
| `witness` | reference to `/routing/check` |  | live | A /routing/check of a third host. A box that can reach neither its peer nor the witness goes to FAULT, which stops an isolated box taking over. Pick a host on the LAN side. |
| `clock-skew-warn` | int, 0 to 60000 ms | `1000` | live | Milliseconds of clock difference with the peer that raise a warning. 0 is off. A planned failover is refused above ten times this. |
| `soak-time` | int, 0 to 86400 s | `900` | live | Seconds the updated box runs as active during update-pair, to prove it, before the second box is updated. |

### keepalived {#group-keepalived}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `startup-delay` | int, 0 to 3600 s | `0` | flap | Seconds keepalived waits after starting before its first master election (vrrp_startup_delay). |
| `rt-priority` | int, 1 to 99 |  | flap | The realtime scheduling priority of the VRRP process, 1 to 99 (vrrp_rt_priority). Unset leaves it at normal scheduling. |
| `nice` | int, -20 to 19 |  | flap | The nice value of the VRRP process, -20 to 19 (vrrp_priority). Unset leaves it as it is. |
| `keep-vip-on-stop` | yes or no | `false` | restart | Keep the virtual addresses on this box when keepalived stops, instead of removing them (--dont-release-vrrp). |

## Actions

### `pair` {#action-pair}

Exchange and pin certificates with the peer over the sync link. Give the peer's fingerprint, as its own box shows it, to confirm it. A config secondary takes its users, groups, tokens and keys from the primary, so this needs a group that holds every permission, never an API token, and the current password from a web session.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `fingerprint` | text, up to 95 characters |  | live | The peer's fingerprint, as its own box shows it. |
| `current-password` | text, up to 256 characters |  | live | Your current password. A web session gives it to pair the box or move its config role; SSH and the console need none. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |

### `unpair` {#action-unpair}

Stop HA on this box, keep its config as a standalone box's, and remove the peer's pin.

### `renew-pair-certificate` {#action-renew-pair-certificate}

Make a new pair certificate and pin it on the peer. The old one is advice only past its end date: the link trusts the pinned fingerprint and keeps working, so renew before it ends to keep the alarm quiet.

### `failover` {#action-failover}

Hand the active role to the peer.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `force` | yes or no |  | live | Hand over even if the peer is unhealthy, held or unreachable, which can leave no box active. |

### `clear-failover` {#action-clear-failover}

Let this box take over again after failover.

### `maintenance` {#action-maintenance}

Hold this box out of the active role until cleared, across reboots.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `force` | yes or no |  | live | Hold this box out even if the peer is held, unhealthy or unreachable, which can leave no box active. |

### `clear-maintenance` {#action-clear-maintenance}

End the maintenance hold.

### `promote-config` {#action-promote-config}

Make this box the config primary, with a new epoch. The other box becomes the secondary and takes its config. A config secondary takes its users, groups, tokens and keys from the primary, so this needs a group that holds every permission, never an API token, and the current password from a web session.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `current-password` | text, up to 256 characters |  | live | Your current password. A web session gives it to pair the box or move its config role; SSH and the console need none. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |

### `resync-config` {#action-resync-config}

Discard this box's shared config and take a snapshot from the primary. A config secondary takes its users, groups, tokens and keys from the primary, so this needs a group that holds every permission, never an API token, and the current password from a web session.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `current-password` | text, up to 256 characters |  | live | Your current password. A web session gives it to pair the box or move its config role; SSH and the console need none. A secret typed each time: asked for with no echo, and kept out of history, logs and error text. |

### `update-pair` {#action-update-pair}

Update both boxes one after the other, the standby first, sending the one release file to the peer. From the start until it ends or abort-update, commits are refused on this box, and on the peer while it hears this box, so not while this box reboots for its own update. Dry runs and HA config replication still go through.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `ack` | list of one of no-watchdog, degraded-pool, addons-disabled, encrypted-root, no repeats, at most 4 |  | live | Acknowledgements for the warnings each box's own preflight raises, given to both boxes' installs. A box with no timer proved by a self-test needs no-watchdog, once; it is kept on each box, as an install on one box keeps it. Without one, a box whose preflight needs it stops the update at its install, and the message names it. |

### `abort-update` {#action-abort-update}

Lift the commit freeze and stop update-pair before its next step. What it has already done stays.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/ha` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/ha` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/ha` | Stage a whole-form save: fields left out go back to their defaults. |
| `POST` | `/rest/system/ha/action/pair` | Run `pair`. |
| `POST` | `/rest/system/ha/action/unpair` | Run `unpair`. |
| `POST` | `/rest/system/ha/action/renew-pair-certificate` | Run `renew-pair-certificate`. |
| `POST` | `/rest/system/ha/action/failover` | Run `failover`. |
| `POST` | `/rest/system/ha/action/clear-failover` | Run `clear-failover`. |
| `POST` | `/rest/system/ha/action/maintenance` | Run `maintenance`. |
| `POST` | `/rest/system/ha/action/clear-maintenance` | Run `clear-maintenance`. |
| `POST` | `/rest/system/ha/action/promote-config` | Run `promote-config`. |
| `POST` | `/rest/system/ha/action/resync-config` | Run `resync-config`. |
| `POST` | `/rest/system/ha/action/update-pair` | Run `update-pair`. |
| `POST` | `/rest/system/ha/action/abort-update` | Run `abort-update`. |

### Changing a row

`PATCH /rest/system/ha` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `pair` {#rest-action-pair}

Every argument is optional; one is shown.

```json
{
  "fingerprint": "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff"
}
```

#### `unpair` {#rest-action-unpair}

Takes no arguments: send no body, or `{}`.

#### `renew-pair-certificate` {#rest-action-renew-pair-certificate}

Takes no arguments: send no body, or `{}`.

#### `failover` {#rest-action-failover}

Every argument is optional; one is shown.

```json
{
  "force": true
}
```

#### `clear-failover` {#rest-action-clear-failover}

Takes no arguments: send no body, or `{}`.

#### `maintenance` {#rest-action-maintenance}

Every argument is optional; one is shown.

```json
{
  "force": true
}
```

#### `clear-maintenance` {#rest-action-clear-maintenance}

Takes no arguments: send no body, or `{}`.

#### `promote-config` {#rest-action-promote-config}

Every argument is optional; one is shown.

```json
{
  "current-password": "example"
}
```

#### `resync-config` {#rest-action-resync-config}

Every argument is optional; one is shown.

```json
{
  "current-password": "example"
}
```

#### `update-pair` {#rest-action-update-pair}

Every argument is optional; one is shown.

```json
{
  "ack": ["no-watchdog"]
}
```

#### `abort-update` {#rest-action-abort-update}

Takes no arguments: send no body, or `{}`.


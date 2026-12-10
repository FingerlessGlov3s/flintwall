---
title: "HA status"
description: "The pair as this box sees it."
object: "/system/ha/status"
generated: true
---

Path: `/system/ha/status`

The pair as this box sees it. Every field is watchable.

There is exactly one of these, and it always exists.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `role` | text, up to 4096 characters | active, standby, fault, mixed or disabled. mixed means instances disagree. Can be used as a trigger condition. |
| `config-role` | text, up to 4096 characters | primary or secondary. Can be used as a trigger condition. |
| `peer-state` | state | up, down or unreachable-on-sync. Can be used as a trigger condition. |
| `peer-role` | text, up to 4096 characters | The peer's role, as it says over sync. Can be used as a trigger condition. |
| `takeover-ready` | text, up to 4096 characters | Whether this box is ready to take over: config is in sync and conntrackd's bulk resync has finished, with how many entries arrived. Can be used as a trigger condition. |
| `track-check-state` | list of text, up to 1024 characters | Each tracked check: up, down or not-applicable. Can be used as a trigger condition. |
| `peer-track-check-state` | list of text, up to 1024 characters | The same for the peer, as it reports over sync. Can be used as a trigger condition. |
| `hold-down-remaining` | timespan | Seconds of failover-hold-down left. Can be used as a trigger condition. |
| `failover-held` | text, up to 4096 characters | Whether this box is held out of the active role by a failover, until clear-failover. Can be used as a trigger condition. |
| `maintenance` | text, up to 4096 characters | Which box is held, by whom and since when. Can be used as a trigger condition. |
| `active-only-state` | list of text, up to 1024 characters | Each active-only object and its state: running, held (this box is standby) or failed. Can be used as a trigger condition. |
| `last-failover` | text, up to 4096 characters | When, why, which instance, and how long it took. Can be used as a trigger condition. |
| `takeover-last-duration` | text, up to 4096 characters | How long the last takeover took, from keepalived reporting it to the takeover gate opening. Can be used as a trigger condition. |
| `takeover-last-commit` | text, up to 4096 characters | The result of the last conntrackd commit at takeover, how many entries it committed and how many the external cache held. Can be used as a trigger condition. |
| `takeover-steps` | list of text, up to 1024 characters | Each step of the last takeover and give-up, with its time. Can be used as a trigger condition. |
| `sync-link-state` | text, up to 4096 characters | The state of the sync interface: whether it is up. Can be used as a trigger condition. |
| `sync-mode` | text, up to 4096 characters | The sync mode conntrackd is running in. Can be used as a trigger condition. |
| `sync-internal-entries` | gauge | conntrackd's internal cache. Left out when it could not be read. Can be used as a trigger condition. |
| `sync-external-entries` | gauge | conntrackd's external cache. Left out when it could not be read. Can be used as a trigger condition. |
| `sync-network` | text, up to 4096 characters | Messages and bytes sent and received, and errors, from conntrackd -s network. Can be used as a trigger condition. |
| `sync-overruns` | text, up to 4096 characters | How often conntrackd lost kernel events (overruns), from conntrackd -s runtime. Can be used as a trigger condition. |
| `conntrackd-state` | state | running, starting or stopped, with restarts since the core started, its failures and the last of them, with how it ended and what it last printed, and the scheduling policy the core set on it as read back, or what the kernel refused. Can be used as a trigger condition. |
| `keepalived-state` | state | running, stopped or failed, with restarts since boot. Can be used as a trigger condition. |
| `conntrackd-version` | text, up to 4096 characters | The conntrackd version on this box. Can be used as a trigger condition. |
| `keepalived-version` | text, up to 4096 characters | The keepalived version on this box. Can be used as a trigger condition. |
| `peer-conntrackd-version` | text, up to 4096 characters | The conntrackd version on the peer. Can be used as a trigger condition. |
| `peer-keepalived-version` | text, up to 4096 characters | The keepalived version on the peer. Can be used as a trigger condition. |
| `config-sequence` | text, up to 4096 characters | The number of the last shared config commit applied on this box. Can be used as a trigger condition. |
| `peer-config-sequence` | text, up to 4096 characters | The number of the last shared config commit applied on the peer. Can be used as a trigger condition. |
| `replication-lag` | text, up to 4096 characters | How far the secondary is behind the primary: commits and seconds. Can be used as a trigger condition. |
| `config-in-sync` | text, up to 4096 characters | Whether the shared trees' hashes agree. Can be used as a trigger condition. |
| `config-epoch` | text, up to 4096 characters | The config epoch. promote-config sets it one above the highest either box has had, and the secondary takes the primary's with each config it applies. A box refuses config from a lower epoch, and a primary whose peer has a higher one stops sending, so a box replaced as primary can't push its config. resync-config sets it back to 0. Can be used as a trigger condition. |
| `sync-blocked` | text, up to 4096 characters | Why the secondary stopped applying, in plain words. Can be used as a trigger condition. |
| `totp-sync` | text, up to 4096 characters | ok, or why the peer's TOTP enrolments could not be merged or this box's could not be read. Can be used as a trigger condition. |
| `instance-mismatch` | text, up to 4096 characters | Mismatches found when the boxes connected: an instance on one box only, a different VRID, or equal priorities; differing firewall configs without config sync; or an active-only BGP peer whose router id differs between the boxes. Can be used as a trigger condition. |
| `diverged` | text, up to 4096 characters | Commits this box holds that the primary lacks, so the two configs have diverged. Can be used as a trigger condition. |
| `schema-version` | text, up to 4096 characters | The config schema version of this box. Can be used as a trigger condition. |
| `peer-schema-version` | text, up to 4096 characters | The config schema version of the peer. Can be used as a trigger condition. |
| `clock-skew` | text, up to 4096 characters | The difference between the two boxes' clocks, in milliseconds. Can be used as a trigger condition. |
| `split-brain-suspected` | text, up to 4096 characters | Whether split-brain is suspected: both boxes active, or a higher-priority peer heard on some segments only. Can be used as a trigger condition. |
| `witness-state` | state | The state of the witness check: up, down, or not-applicable when the check is bound to an interface held on the standby. Can be used as a trigger condition. |
| `foreign-nft-table` | list of text, up to 1024 characters | Any nftables table on the box other than Flintwall's own (inet flintwall). Should always be empty. Can be used as a trigger condition. |
| `pair-certificate-expiry` | text, up to 4096 characters | When this box's pair certificate expires. Can be used as a trigger condition. |
| `peer-certificate-expiry` | text, up to 4096 characters | When the peer's pair certificate expires. Can be used as a trigger condition. |
| `update-state` | text, up to 4096 characters | update-pair's step, the commit freeze and who started it. Can be used as a trigger condition. |
| `runtime-state-lag` | list of text, up to 1024 characters | For each class of runtime state: entries waiting to be sent, and entries not kept because a table was full. Can be used as a trigger condition. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/ha/status` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/ha/status` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/ha/status` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/ha/status/status` | Read the live status. |

### Changing a row

`PATCH /rest/system/ha/status` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


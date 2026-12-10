---
title: "SNMP"
description: "The SNMP agent, snmpd, off by default."
object: "/system/snmp"
generated: true
---

Path: `/system/snmp`

The SNMP agent, snmpd, off by default. Who reaches it is each zone's management naming snmp, narrowed to the users' allowed-from.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `true` | restart | Keep the configuration, but don't run it. Off by default: with this on, snmpd, the SNMP agent, does not run. Running it needs listen-address. A change restarts snmpd. |
| `contact` | text, up to 255 characters |  | restart | The contact person for this box, as the agent reports it (sysContact). Applies when snmpd restarts. |
| `location` | text, up to 255 characters |  | restart | Where the box is, as the agent reports it (sysLocation). Applies when snmpd restarts. |
| `listen-address` | list of text, up to 64 characters, no repeats, at most 32 |  | restart | Addresses, each with an optional port, or interfaces, whose addresses are used: those in /ip/address, or, for an interface with a DHCP client, the address it holds, read when snmpd is configured and again when the lease changes. Required when enabled, so the agent is never on every address by default. |
| `engine-id` | text, up to 66 characters |  | restart | The SNMPv3 engine ID, in hex. Unset generates one once and keeps it. Changing it means managers have to learn the new ID. |
| `engine-id-type` | one of generated, mac | `generated` | restart | How the engine id is made when engine-id is empty: generated is random and kept, as it has been; mac has snmpd build it from the MAC address of engine-id-interface, which follows that interface's card. Either way it changes what v3 clients have cached. |
| `engine-id-interface` | text, up to 15 characters |  | restart | With engine-id-type=mac, the interface whose MAC address the engine id is built from. Empty lets snmpd choose one. |
| `sys-object-id` | text, up to 256 characters |  | restart | sysObjectID, the agent's own object id, which a poller may use to tell what a box is. Empty is snmpd's own. |
| `interface-fadeout` | int, 0 to 31536000 s | `300` | restart | Seconds an interface that is gone is still listed, with its counters, before it leaves the interface table. A tunnel or PPP link that comes and goes keeps its row for this long. |
| `max-getbulk-repeats` | int, 1 to 1000000 |  | restart | The most repetitions one GETBULK request is answered for, however many it asks. Empty is no limit. |
| `max-getbulk-responses` | int, 1 to 1000000 | `100` | restart | The most values one GETBULK answer holds. The rest is asked for again from where it stopped. |
| `sys-descr` | text, up to 255 characters |  | restart | sysDescr. Empty is snmpd's own, with the kernel's name and version. |
| `temperature` | yes or no | `false` | restart | Serve the hottest of the box's thermal zones, in thousandths of a degree Celsius, at .1.3.6.1.4.1.32473.1.1.1.0. A box with no thermal zone serves nothing there. |
| `extend` | list of one of conntrack, version, pool-health, alarms, update-state, ntp-offset, ha-role, no repeats, at most 8 |  | restart | Status programs Flintwall provides, whose one line of output a poller reads in NET-SNMP-EXTEND-MIB, by the name: conntrack is the connection table's size and limit, version the kernel and the release, pool-health each ZFS pool's health, alarms the alarms raised and how many of them are acknowledged, update-state the update flow's state, ntp-offset the clock's offset from true time in seconds, and ha-role this box's role in a pair. The last four are read from the control plane every ten seconds, and say none when it has not said for a minute or has nothing to say. A poller can run nothing else. |
| `traps` | list of one of link-up-down, auth-failure, alarm, no repeats, at most 3 | `["link-up-down","auth-failure"]` | restart | What's sent to each trap target, beside the cold start snmpd always sends as it starts. Links are looked at every 10 s. alarm sends a trap for each alarm raised or cleared, with its kind, severity and cause. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | running, disabled or failed. |
| `engine-id` | text, up to 65536 characters | As snmpd was started with it. |
| `listening-on` | list of text, up to 65536 characters | The UDP sockets snmpd has open. |
| `allowed-zones` | list of text, up to 65536 characters | Zones whose management names snmp. |
| `effective-sources` | list of text, up to 65536 characters | What the firewall's snmp row lets in. |
| `auth-failures` | text, up to 65536 characters | From snmpd's log since it started: a count, and the last user named. |
| `usm-errors` | list of text, up to 512 characters, at most 8 | A line for each of snmpd's own USM counters, its name and its count: unknown users, wrong digests, decryption errors, not in time window, unsupported levels, unknown engine ids. Sources are in the connection log. |

## Actions

### `acknowledge-usm-errors` {#action-acknowledge-usm-errors}

Take the USM counters as they are now, so only a rise from here raises snmp-usm-errors.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/snmp` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/snmp` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/snmp` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/snmp/status` | Read the live status. |
| `POST` | `/rest/system/snmp/action/acknowledge-usm-errors` | Run `acknowledge-usm-errors`. |

### Changing a row

`PATCH /rest/system/snmp` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "contact": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `acknowledge-usm-errors` {#rest-action-acknowledge-usm-errors}

Takes no arguments: send no body, or `{}`.


---
title: "USB tether"
description: "A phone's USB tethering, as a WAN or any other interface."
object: "/interface/usb-tether"
generated: true
---

Path: `/interface/usb-tether`

A phone's USB tethering, as a WAN or any other interface. The row matches a USB network device by what is set under Match, unset meaning any, and gives it this name, however often it is unplugged and plugged back in and whatever name and address the kernel gives it. A row can wait for a phone that isn't there, as a standby backup: plug one in and it comes up configured. A phone no row matches stays down, with no address and in no zone.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 15 characters |  | live | **required** The kernel's name for this interface. |
| `expect-present` | yes or no | `false` | live | yes if the phone should always be plugged in: its absence is then an alarm. no for a standby, ready for a phone to be plugged in when needed, whose absence only shows in status. |
| `mac-address` | MAC address |  | flap | A fixed address on the box's side. Without one, the device's own, which an Android phone may change on every connection. |
| `arp` | one of no, yes, proxy-arp, local-proxy-arp | `yes` | live | ARP on the tether. proxy-arp answers for addresses routed elsewhere, and local-proxy-arp also for hosts on the same port, as private VLANs need. |
| `arp-timeout` | duration, 1s to 1h, or one of auto | `auto` | live | How long a neighbour stays reachable, or auto for the kernel's default. Set here, it's ahead of /ip/settings/interface. |
| `mtu` | int, 68 to 65535 bytes, or one of auto | `auto` | live | auto keeps the driver's, which for RNDIS comes from the phone. |
| `tx-queue-len` | int, 0 to 4294967295 packets |  | live | Packets the device queue holds. Unset leaves the kernel's. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Match {#group-match}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `protocol` | one of any, rndis, ncm, ecm, iphone | `any` | flap | The phone's USB network function: rndis (most Android phones), ncm (newer Android), ecm, iphone, or any of them. |
| `vendor-id` | text, up to 4 characters |  | flap | The USB vendor id, as four hex digits. Unset matches any. |
| `product-id` | text, up to 4 characters |  | flap | The USB product id, as four hex digits. Unset matches any. |
| `serial` | text, up to 126 characters |  | flap | The device's USB serial number, as status usb-serial shows it. Unset matches any. |
| `usb-port` | text, up to 32 characters |  | flap | The USB port it is plugged into, as status usb-port shows it. Unset matches any port. |
| `usb-configuration` | int, 1 to 255, or one of auto | `auto` | flap | auto selects a configuration with a network function when the device's current one has none, as an iPhone needs; a number selects that configuration. A device with no row is never changed. |

### NCM {#group-ncm}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `ncm-rx-max` | int, 2048 to 65536 bytes |  | flap | The largest transfer block the device may send, up to what it offers. Unset leaves the driver's. NCM only. |
| `ncm-tx-max` | int, 2048 to 65536 bytes |  | flap | The largest transfer block sent to the device, up to what it offers. Unset leaves the driver's. NCM only. |
| `ncm-tx-timer` | int, 0 to 4294967 us |  | live | How long the driver waits to fill a transfer block before sending it: 0, or 5 and up. Unset leaves the driver's. NCM only. |
| `ncm-min-tx-packets` | int, 0 to 65535 packets |  | live | Below this many frames a transfer block isn't padded to its full size. Unset leaves the driver's. NCM only. |
| `ncm-ndp-to-end` | yes or no |  | live | Put the block's datagram table at its end, which some devices need. Unset leaves the driver's. NCM only. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | one of running, no-carrier, disabled, no-device | running; no-carrier; disabled; no-device when nothing plugged in matches. Can be used as a trigger condition. |
| `present` | yes or no | A device matches and has this name. |
| `running` | yes or no | Up, with a carrier. Can be used as a trigger condition. |
| `actual-mtu` | gauge | The MTU in use. |
| `mac-address` | MAC address | The address in use. |
| `orig-mac-address` | MAC address | The address the device gave. |
| `driver` | text, up to 128 characters | The kernel driver bound to it: rndis_host, cdc_ncm, cdc_ether or ipheth. |
| `usb-vendor-id` | text, up to 128 characters | The device's USB vendor id. |
| `usb-product-id` | text, up to 128 characters | The device's USB product id. |
| `usb-serial` | text, up to 128 characters | The device's USB serial number. |
| `usb-manufacturer` | text, up to 128 characters | The device's manufacturer string. |
| `usb-product` | text, up to 128 characters | The device's product string. |
| `usb-port` | text, up to 128 characters | The USB port it is plugged into. |
| `usb-speed` | text, up to 128 characters | The USB speed, in Mb/s. |
| `usb-configuration` | gauge | The configuration the device is in. |
| `also-matching` | list of text, up to 128 characters, at most 64 | Other devices this row matches but doesn't use, by USB port: they stay unconfigured. The device the row has keeps it; narrow the match to choose. |
| `ncm` | list of text, up to 128 characters, at most 32 | The NCM driver's values, as name=value, when the driver is cdc_ncm. |
| `missing-reason` | text, up to 128 characters | Why it isn't present. |
| `iphone-pairing` | one of paired, not-paired, locked, trust-waiting, denied, no-device, error, unknown, unavailable | For an iPhone: whether it trusts this box. An iPhone carries no traffic until it does: paired; not-paired means run the pair action; locked and trust-waiting mean unlock the phone and tap Trust; unavailable means the image has no pairing tools. |
| `iphone-message` | text, up to 128 characters | For an iPhone: what to do about its pairing, in words. |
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

### `reset-counters` {#action-reset-counters}

Stores a baseline, see /interface.

### `pair` {#action-pair}

Pairs the iPhone this row has with this box, once: unlock the phone and tap Trust on it when it asks. The pairing is kept across reboots and updates and checked again each time the phone is plugged in. Answers with an error naming what to do when the phone is locked, nobody taps Trust in time, or Trust is refused.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/interface/usb-tether` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/interface/usb-tether` | Stage a new row. |
| `GET` | `/rest/interface/usb-tether/{selector}` | Read one row. |
| `PATCH` | `/rest/interface/usb-tether/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/interface/usb-tether/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/interface/usb-tether/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/interface/usb-tether/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/interface/usb-tether/{selector}/action/reset-counters` | Run `reset-counters`. |
| `POST` | `/rest/interface/usb-tether/{selector}/action/pair` | Run `pair`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/interface/usb-tether/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/interface/usb-tether/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/interface/usb-tether` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/interface/usb-tether/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `reset-counters` {#rest-action-reset-counters}

Takes no arguments: send no body, or `{}`.

#### `pair` {#rest-action-pair}

Takes no arguments: send no body, or `{}`.


---
title: "Ethernet"
description: "A physical port."
object: "/interface/ethernet"
generated: true
---

Path: `/interface/ethernet`

A physical port. A row configures the port the kernel first called default-name, and config for a missing port is kept until it returns.

Any number of rows. A row is named by `default-name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `default-name` | text, up to 15 characters |  | recreate | **required** **fixed after creation** The port's name when first seen, which this row configures. |
| `name` | text, up to 15 characters |  | live | The name to use. Without one, the port keeps default-name. |
| `mac-address` | MAC address |  | live | Without one, the permanent address. A change kills PPPoE sessions on the port. |
| `arp` | one of no, yes, proxy-arp, local-proxy-arp | `yes` | live | ARP on the port. proxy-arp answers for addresses routed elsewhere, and local-proxy-arp also for hosts on the same port, as private VLANs need. |
| `arp-timeout` | duration, 1s to 1h, or one of auto | `auto` | live | How long a neighbour stays reachable, or auto for the kernel's default. Set here, it's ahead of /ip/settings/interface. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Link {#group-link}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `auto-negotiation` | yes or no | `true` | flap | Negotiate speed and duplex. |
| `advertise` | list of one of 10M-baseT-half, 10M-baseT-full, 100M-baseT-half, 100M-baseT-full, 1G-baseT-half, 1G-baseT-full, 10G-baseT-full, 2.5G-baseX-full, 1G-baseKX-full, 10G-baseKX4-full, 10G-baseKR-full, 10G-baseR_FEC, 20G-baseMLD2-full, 20G-baseKR2-full, 40G-baseKR4-full, 40G-baseCR4-full, 40G-baseSR4-full, 40G-baseLR4-full, 56G-baseKR4-full, 56G-baseCR4-full, 56G-baseSR4-full, 56G-baseLR4-full, 25G-baseCR-full, 25G-baseKR-full, 25G-baseSR-full, 50G-baseCR2-full, 50G-baseKR2-full, 100G-baseKR4-full, 100G-baseSR4-full, 100G-baseCR4-full, 100G-baseLR4_ER4-full, 50G-baseSR2-full, 1G-baseX-full, 10G-baseCR-full, 10G-baseSR-full, 10G-baseLR-full, 10G-baseLRM-full, 10G-baseER-full, 2.5G-baseT-full, 5G-baseT-full, 50G-baseKR-full, 50G-baseSR-full, 50G-baseCR-full, 50G-baseLR_ER_FR-full, 50G-baseDR-full, 100G-baseKR2-full, 100G-baseSR2-full, 100G-baseCR2-full, 100G-baseLR2_ER2_FR2-full, 100G-baseDR2-full, 200G-baseKR4-full, 200G-baseSR4-full, 200G-baseLR4_ER4_FR4-full, 200G-baseDR4-full, 200G-baseCR4-full, 100M-baseT1-full, 1G-baseT1-full, 400G-baseKR8-full, 400G-baseSR8-full, 400G-baseLR8_ER8_FR8-full, 400G-baseDR8-full, 400G-baseCR8-full, 100G-baseKR-full, 100G-baseSR-full, 100G-baseLR_ER_FR-full, 100G-baseCR-full, 100G-baseDR-full, 200G-baseKR2-full, 200G-baseSR2-full, 200G-baseLR2_ER2_FR2-full, 200G-baseDR2-full, 200G-baseCR2-full, 400G-baseKR4-full, 400G-baseSR4-full, 400G-baseLR4_ER4_FR4-full, 400G-baseDR4-full, 400G-baseCR4-full, 100M-baseFX-half, 100M-baseFX-full, 10M-baseT1L-full, 800G-baseCR8-full, 800G-baseKR8-full, 800G-baseDR8-full, 800G-baseDR8_2-full, 800G-baseSR8-full, 800G-baseVR8-full, 10M-baseT1S-full, 10M-baseT1S-half, 10M-baseT1S_P2MP-half, 10M-baseT1BRR-full, 200G-baseCR-full, 200G-baseKR-full, 200G-baseDR-full, 200G-baseDR_2-full, 200G-baseSR-full, 200G-baseVR-full, 400G-baseCR2-full, 400G-baseKR2-full, 400G-baseDR2-full, 400G-baseDR2_2-full, 400G-baseSR2-full, 400G-baseVR2-full, 800G-baseCR4-full, 800G-baseKR4-full, 800G-baseDR4-full, 800G-baseDR4_2-full, 800G-baseSR4-full, 800G-baseVR4-full, no repeats, at most 121 |  | flap | Link modes to advertise, in the form 1G-baseT-full or 100G-baseSR4-full: every speed mode the kernel knows. Only with auto-negotiation on. Pause, connector and error-correction advertising are left as they are. |
| `speed` | one of driver, 10M, 100M, 1G, 2.5G, 5G, 10G, 20G, 25G, 40G, 50G, 56G, 100G, 200G, 400G, 800G | `driver` | flap | Forced speed. Only with auto-negotiation off. |
| `duplex` | one of half, full | `full` | flap | Forced duplex. Only with auto-negotiation off. |
| `rx-flow-control` | one of yes, no, auto, driver | `driver` | flap | Pause frames received. auto needs auto-negotiation on. |
| `tx-flow-control` | one of yes, no, auto, driver | `driver` | flap | Pause frames sent. auto needs auto-negotiation on. |
| `mdix` | one of auto, yes, no |  | flap | Crossover. Copper only. Unset leaves the driver's. |
| `fec-mode` | one of auto, none, rs, baser, llrs |  | flap | Forward error correction. Not used at 1G. Unset leaves the driver's. |

### MTU {#group-mtu}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `mtu` | int, 68 to 65535 bytes | `1500` | flap | Excludes the Ethernet header. Resets the NIC on igb and e1000e, and kills PPPoE sessions on the port. |
| `l2mtu` | int, 68 to 65535 bytes, or one of auto | `auto` | flap | Room children need. Linux has one device MTU, which becomes the larger of mtu and l2mtu. |

### Offload {#group-offload}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `gro` | one of yes, no, driver | `driver` | live | Generic receive offload: merge received packets into larger ones before the stack. driver leaves the driver's choice. |
| `gso` | one of yes, no, driver | `driver` | live | Generic segmentation offload: the stack builds large packets and splits them late. driver leaves the driver's choice. |
| `tso` | one of yes, no, driver | `driver` | live | TCP segmentation offload. Status shows what's active. |
| `lro` | one of yes, no, driver | `driver` | live | Large receive offload. The kernel turns it off on a forwarding box. |
| `rx-checksum` | one of yes, no, driver | `driver` | flap | Let the NIC verify received checksums. driver leaves the driver's choice. |
| `tx-checksum` | one of yes, no, driver | `driver` | live | Let the NIC compute transmitted checksums. driver leaves the driver's choice. |
| `rx-vlan` | one of yes, no, driver | `driver` | flap | VLAN tag stripping in hardware. VLANs still work with it off. |
| `tx-vlan` | one of yes, no, driver | `driver` | flap | VLAN tag insertion in hardware. Resets e1000e. igb and e1000e tie it to rx-vlan, so it goes off only with rx-vlan off. |
| `sg` | one of yes, no, driver | `driver` | live | Scatter-gather. Segmentation offloads need it. |
| `rx-hash` | one of yes, no, driver | `driver` | flap | Receive hashing, which spreads flows over queues. Resets e1000e. |
| `ntuple` | one of yes, no, driver | `driver` | flap | Hardware flow filters. Resets igb, and off erases every filter. |
| `gso-max-size` | size, 1 to 524288 bytes |  | live | Largest packet the stack builds for segmentation offload. The kernel refuses one above what the driver can take. |
| `gro-max-size` | size, 1 to 524288 bytes |  | live | Largest packet receive offload builds. |
| `priv-flags` | list of text, up to 40 characters, no repeats, at most 32 |  | flap | The driver's own switches, as name=on or name=off, such as disable-fw-lldp=on on an i40e card, which stops the card's firmware answering LLDP frames before the kernel sees them. The names are the driver's: status priv-flags lists the ones this port has, and a name it lacks is refused at commit. A flag the row doesn't name keeps its state. A change can reset the NIC. |

### Queues {#group-queues}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `rx-ring` | int, 1 to 65536 |  | flap | Receive descriptors. Unset leaves the driver's. The driver resets the NIC to change it. |
| `tx-ring` | int, 1 to 65536 |  | flap | Transmit descriptors. Unset leaves the driver's. |
| `channels` | int, 1 to 1024 |  | flap | Combined queues. Unset leaves the driver's. A driver with no channels refuses it at commit. |
| `rx-flow-hash` | list of text, up to 32 characters, no repeats, at most 12 |  | live | What each flow type hashes on, as tcp4=sdfn: m destination MAC, v VLAN, t L3 protocol, s and d the addresses, f and n the L4 ports, e the GTP tunnel id, l the IPv6 flow label. |
| `rss-table` | text, up to 512 characters |  | live | How hashes map to receive queues: equal N spreads over the first N, or one weight per queue, such as 2 1 1. A table written here is kept by the kernel, which then refuses fewer channels than it uses; default hands the table back to the driver, which spreads it over whatever channels there are. Unset leaves the table as it is. Existing flows may move. |
| `rss-key` | text, up to 765 characters |  | live | The hash key, in hex bytes such as 6d:5a:... Its length has to be the driver's. |
| `tx-queue-len` | int, 0 to 4294967295 packets |  | live | Packets the device queue holds. Unset leaves the driver's. |

### Coalescing {#group-coalescing}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `rx-usecs` | int, 0 to 4294967295 us |  | live | Microseconds to wait before a receive interrupt. Unset leaves the driver's. |
| `tx-usecs` | int, 0 to 4294967295 us |  | live | Microseconds to wait before a transmit interrupt. Unset leaves the driver's. |

### CPU {#group-cpu}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `rps-cpus` | text, up to 64 characters | `0` | live | CPUs that receive packet steering may hand packets to, as a hex mask, written to every receive queue. 0 is off. |
| `rps-flow-count` | int, 0 to 2147483647 | `0` | live | Flow table entries for each receive queue. Needs net.core.rps_sock_flow_entries as well. |
| `xps-cpus` | text, up to 64 characters |  | live | CPUs that send on each transmit queue, as a hex mask, written to every transmit queue. Unset leaves the driver's. |
| `irq-affinity` | text, up to 64 characters, or one of kernel | `kernel` | live | CPUs the port's interrupts go to, as a hex mask. Don't run irqbalance as well, as it moves them back. |

### Energy {#group-energy}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `eee` | one of yes, no, driver | `driver` | flap | Energy-efficient Ethernet: the link idles at low power between bursts. driver leaves the driver's choice. Renegotiates the link. |
| `eee-advertise` | list of one of 10M-baseT-half, 10M-baseT-full, 100M-baseT-half, 100M-baseT-full, 1G-baseT-half, 1G-baseT-full, 10G-baseT-full, 2.5G-baseX-full, 1G-baseKX-full, 10G-baseKX4-full, 10G-baseKR-full, 10G-baseR_FEC, 20G-baseMLD2-full, 20G-baseKR2-full, 40G-baseKR4-full, 40G-baseCR4-full, 40G-baseSR4-full, 40G-baseLR4-full, 56G-baseKR4-full, 56G-baseCR4-full, 56G-baseSR4-full, 56G-baseLR4-full, 25G-baseCR-full, no repeats, at most 32 |  | flap | Link modes to advertise EEE on, in the form 1G-baseT-full. The kernel takes only its first 32 modes for this. Unset leaves the driver's. |
| `eee-tx-lpi` | one of yes, no, driver | `driver` | flap | Whether this end enters low-power idle on transmit, when eee is yes. driver leaves the driver's choice. |
| `eee-tx-timer` | int, 0 to 4294967295 us |  | flap | Idle time before transmit enters low-power idle. Unset leaves the driver's. |
| `wol` | list of one of p, u, m, b, a, g, s, f, d, no repeats, at most 9 |  | live | Wake-on-LAN: p link, u unicast, m multicast, b broadcast, a ARP, g magic packet, s magic with a password, f filters, or d for none. Unset leaves the driver's. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `default-name` | text, up to 15 characters | The port's name when first seen, bound to its permanent address. |
| `orig-mac-address` | MAC address | The permanent address. |
| `status` | one of link-ok, no-link, unknown | Whether the port has a link. Can be used as a trigger condition. |
| `running` | yes or no | Up, with a carrier: what a list marks R. Can be used as a trigger condition. |
| `rate` | text, up to 128 characters | Negotiated speed. |
| `full-duplex` | yes or no | Negotiated duplex. |
| `auto-negotiation` | yes or no | Whether negotiation is on. |
| `supported` | list of text, up to 128 characters, at most 256 | Modes the port supports. |
| `advertising` | list of text, up to 128 characters, at most 256 | Modes advertised. |
| `link-partner-advertising` | list of text, up to 128 characters, at most 256 | Modes the far end advertises. |
| `rx-flow-control` | text, up to 128 characters | Pause frames received. |
| `tx-flow-control` | text, up to 128 characters | Pause frames sent. |
| `driver` | text, up to 128 characters | The driver, which selects driver-specific rules. |
| `driver-version` | text, up to 128 characters | The driver's version. |
| `firmware-version` | text, up to 128 characters | The firmware's version. |
| `bus-id` | text, up to 128 characters | PCI address. |
| `active-offloads` | list of text, up to 128 characters, at most 256 | Offloads the kernel has on, which may differ from what was asked. |
| `priv-flags` | list of text, up to 128 characters, at most 32 | The driver's private flags and their state, as name=on or name=off. Empty when the driver has none. |
| `rx-queue-stats` | list of text, up to 128 characters, at most 1024 | Per-queue receive counters, by the driver's names. |
| `tx-queue-stats` | list of text, up to 128 characters, at most 1024 | Per-queue transmit counters, by the driver's names. |
| `rx-fcs-error` | counter | Frames with a bad checksum. |
| `rx-length-error` | counter | Frames of a bad length. |
| `rx-overflow` | counter | Frames lost to overflow. |
| `rx-missed` | counter | Frames the rings had no room for. |
| `eee-active` | yes or no | Whether both ends negotiated energy-efficient Ethernet. |
| `fec-active` | text, up to 128 characters | The forward error correction in use, where the driver says. |
| `ring-current` | text, up to 128 characters | Receive and transmit descriptors in use. |
| `ring-max` | text, up to 128 characters | The most the driver takes. |
| `channels-current` | gauge | Combined queues in use. |
| `channels-max` | gauge | The most the driver takes. |
| `rss-table-source` | one of driver, written | Whose receive indirection table the port has: the driver's own, which follows the channel count, or one this box wrote, which the kernel keeps until rss-table=default. A table written by hand with ethtool isn't seen here. |
| `mdix` | text, up to 128 characters | Crossover in use, where the driver says. |
| `driver-unreported` | list of text, up to 128 characters, at most 64 | Status fields above that this driver can't report, so they are left out, each with the kernel's error or the reason: ring sizes, channel counts and the receive indirection table. |
| `driver-refuses` | list of text, up to 128 characters, at most 64 | Settings this row asks for that the driver can't do, each with the kernel's error. |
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

### `reset-counters` {#action-reset-counters}

Stores a baseline, see /interface.

### `reset-mac-address` {#action-reset-mac-address}

Goes back to the permanent address. Kills PPPoE sessions on the port.

### `blink` {#action-blink}

Blinks the port's LED for a few seconds, to identify it.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/interface/ethernet` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/interface/ethernet` | Stage a new row. |
| `GET` | `/rest/interface/ethernet/{selector}` | Read one row. |
| `PATCH` | `/rest/interface/ethernet/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/interface/ethernet/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/interface/ethernet/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/interface/ethernet/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/interface/ethernet/{selector}/action/monitor` | Run `monitor`. |
| `POST` | `/rest/interface/ethernet/{selector}/action/reset-counters` | Run `reset-counters`. |
| `POST` | `/rest/interface/ethernet/{selector}/action/reset-mac-address` | Run `reset-mac-address`. |
| `POST` | `/rest/interface/ethernet/{selector}/action/blink` | Run `blink`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/interface/ethernet/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `default-name`: `/rest/interface/ethernet/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/interface/ethernet` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "default-name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. These can be set when the row is created and not changed after: `default-name`.

### Changing a row

`PATCH /rest/interface/ethernet/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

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

#### `reset-counters` {#rest-action-reset-counters}

Takes no arguments: send no body, or `{}`.

#### `reset-mac-address` {#rest-action-reset-mac-address}

Takes no arguments: send no body, or `{}`.

#### `blink` {#rest-action-blink}

Takes no arguments: send no body, or `{}`.


# USB tethering as a WAN: design

Phone USB tethering, Android and iPhone, is usable as a WAN (A-3077). This note is the design, written before the build: the constraints the sealed image puts on it, the interface model, and how it is tested. Decisions A-3077 to A-3084 in [14-decisions.md](../spec/14-decisions.md) are what it settles.

## What a phone looks like to the kernel

| Phone | USB function | Kernel driver | Notes |
|---|---|---|---|
| Android, most | RNDIS, interface class `e0/01/03` (or `02/02/ff`, `ef/04/01`) | `rndis_host`, on `cdc_ether` and `usbnet` | The default on most Android versions. The phone runs a DHCPv4 server and sends router advertisements on the link. The MAC the phone gives is often new on every connection |
| Android, newer | CDC NCM, `02/0d/00` | `cdc_ncm`, on `cdc_ether` and `usbnet` | Offered by newer Android builds as the tethering function (unverified which builds choose it by default) |
| Some phones and modems | CDC ECM, `02/06/00` | `cdc_ether` | Older or vendor builds |
| iPhone | Apple's own, vendor interface `ff/fd/01`, in a configuration the kernel does not choose by itself | `ipheth` | The kernel picks the first configuration, which has no network function. A desktop's USB multiplexing daemon selects the configuration with the network function; the box does this itself (below). The phone serves DHCPv4 (a small private /28 on the phone's side, unverified) and router advertisements (unverified) |

All four make an Ethernet-type netdev (`ARPHRD_ETHER`, no `IFLA_INFO_KIND`), named `usb<n>` or `eth<n>` by the kernel in the order they appear. None of them is a stable name.

## Constraints

**The change of A-3077.** The first brief loaded the drivers only when a tether row existed, with a restart for a row added later. That was replaced: the drivers are always available, a phone plugged in shows up as a port with a cable plugged in does, and no restart is ever needed. What follows is the design as built.

### The seal

The image seals module loading once it is up (`kernel.modules_disabled=1`, from `fw-seal`), and only modules on `image/modules.allow` are in the image at all. So the drivers are on the allowlist marked `core` (A-3078), in load order (`usbnet`, `cdc_ether`, `rndis_host`, `cdc_ncm`, `ipheth`; `mii` comes with `usbnet`), and `fw-modules` loads them at every boot before the seal. Once loaded, a phone plugged in at any time binds and makes its netdev: no module load happens then, so the seal is no obstacle.

### Unconfigured is fail-closed

A phone no row matches (A-3079):

- **is never brought up by the box.** The kernel makes the netdev down, and nothing raises a link no row names. Down, it has no IPv6 link-local address and answers nothing.
- **gets no address, no DHCP or DHCPv6 client, no SLAAC,** as all of those are config rows naming an interface, and none names it.
- **is in no zone,** so if anything did raise it, the firewall's unzoned drop applies on both families.
- **is shown** in `/interface` as `dynamic`, owner `kernel`, type `usb-tether`, with its driver: that is how the operator finds it to configure. No alarm: a phone plugged in is not news, a configured one going away is.

### Physical access

USB network drivers parse descriptors and every frame from the device. RNDIS in particular trusts the device's message lengths and offsets, and has a poor record in the kernel: its maintainers proposed removing the RNDIS drivers in 2022 as unsafe against an untrusted device (unverified in a primary source here). With the drivers always loaded, **anyone with physical access to a USB port can reach these parsers by plugging in a device**, which the owner accepted (A-3080). What still holds: an unmatched device stays down, with no address and in no zone, so it reaches the driver's parsing but not the network; and the box's USB ports are part of its physical security, as its console port is.

## The interface model

### `/interface/usb-tether`

A collection keyed by `name`. Each row is one tether: which USB device it is, and the name the box gives it.

| Field | Type | Default | What it does |
|---|---|---|---|
| name | interface name | required | The name the matched device is given, which zones, the DHCP client, the IPv6 settings and routes name |
| protocol | `any`, `rndis`, `ncm`, `ecm`, `iphone` | `any` | Which kind of USB network function matches |
| vendor-id | 4 hex digits | unset | The device's USB vendor id. Unset matches any |
| product-id | 4 hex digits | unset | The device's USB product id. Unset matches any |
| serial | string | unset | The device's USB serial number string. Unset matches any |
| usb-port | USB port path, such as `1-2` or `3-1.4` | unset | The physical port, as the kernel names it. Unset matches any port |
| expect-present | yes, no | no | yes: the phone should always be there, and its absence is an alarm. no: a standby, whose absence is only status |
| usb-configuration | `auto` or 1-255 | `auto` | `auto` selects a configuration with a network function when the device's current one has none, as an iPhone needs; a number selects that configuration |
| mac-address | MAC | unset | A fixed address on the box's side. Unset keeps the device's, which an Android phone may change on every connection |
| mtu | 68-65535 or `auto` | `auto` | `auto` keeps the driver's, which for RNDIS comes from the phone |
| tx-queue-len | int | unset | `IFLA_TXQLEN` |
| arp, arp-timeout | as on a port | enabled, auto | |
| ncm-rx-max, ncm-tx-max | bytes | unset | `cdc_ncm` sysfs `rx_max`, `tx_max`: the largest NTB each way |
| ncm-tx-timer | microseconds | unset | `tx_timer_usecs`: how long the driver waits to fill an NTB |
| ncm-min-tx-packets | int | unset | `min_tx_pkt`: below this many frames an NTB is not padded to the full size |
| ncm-ndp-to-end | yes, no | unset | `ndp_to_end`: put the NDP at the end of the NTB, which some devices need |
| disabled, comment | | | As every interface |

With every match field unset and `protocol=any`, the row is "any phone": the first USB network device of the tether drivers.

### A standby backup WAN

A row can be made with no phone present (A-3077): its zone, its DHCP and DHCPv6 clients or SLAAC, and its place in the multi-WAN failover (a DHCP client's `default-route-distance` above the primary's) are all set in advance. In an outage the operator plugs a phone in; the next pass (the netdev's appearance is a link event, so at once) claims it, renames and raises it, the clients start and the backup default arrives. An absent standby is not an alarm.

### What a phone does with its MAC

| Device | MAC the box's side sees | Source |
|---|---|---|
| Android, RNDIS or NCM | Often new on each tethering session | Linux's gadget Ethernet function picks a random host address each time the function is made unless one is given, and Android makes it each time tethering is turned on (unverified on a real phone) |
| iPhone | The phone's answer to the MAC request | Whether it stays the same between sessions is unverified |
| The lab's emulation | Whatever the test gives each plug: the RNDIS tests give a new one on every plug, as Android may | `test/net/usbphone` |

So a row never matches by MAC.

### Matching, and following the device

**By USB identity, not by MAC** (A-3081): an Android phone's RNDIS function gives a new MAC on every connection, so a row matched by MAC would lose its phone at the next plug. The vendor, product and serial are the phone's own and stay; the port path lets two identical phones be told apart.

- A device is a netdev whose driver (`/sys/class/net/<n>/device/driver`) is one of the tether drivers. Its identity is read from sysfs: the USB device's `idVendor`, `idProduct`, `serial`, `manufacturer`, `product`, its port path (the device's sysfs name, such as `1-2`), `speed` and `bConfigurationValue`.
- Rows are tried in config order, and each row claims at most one device. **The device a row has keeps it:** one that already carries the row's name stays claimed while it still matches, so with an "any" row and a second phone plugged in, the first stays the tether and the second stays unconfigured (down, no address, no zone), listed in the row's `also-matching`. With nothing claimed yet, the lowest USB port path among the matching devices wins, which is deterministic within one pass; two phones plugged in at the same moment are told apart that way.
- The claimed netdev is renamed to the row's name and configured. Nothing about it is remembered by name, index or MAC: on every pass the match is made again, so a phone unplugged and plugged back in, appearing as `usb1` with a new MAC, is found by its USB identity, renamed and configured again, and its DHCP client, SLAAC, zones and routes follow the name.
- A tether's netdev is never an `/interface/ethernet` port: it is left out of the port names bound by permanent address, so an Android phone's new MAC on every connection doesn't grow that record.
- The row's kind is Ethernet for everything above the link: zones, `/ip/dhcp-client`, `/ipv6/dhcp-client`, `/ip/settings/interface` (SLAAC with `accept-ra`), `/ip/address`, routes with `check-gateway`, multi-WAN failover by distance, QoS. A tether used as a backup WAN is a DHCP client with a higher `default-route-distance`, as any other WAN.
- HA scope is `Node`: a phone is one box's.

### Missing, and the alarm

| Situation | Status `state` | Alarm |
|---|---|---|
| Matched, up | `running` (or `no-carrier`) | none |
| Row disabled | `disabled` | none |
| No device matches, `expect-present=no` (a standby, the default) | `no-device`, `present=no` | none |
| No device matches, `expect-present=yes` | `no-device`, `present=no` | `usb-tether-missing:<name>`, warning: the phone isn't connected |
| A phone no row matches | shown in `/interface` only | none |
| The name is taken by another interface | - | the commit is refused, as for a port |

A missing tether is a non-binding drift (`interface-missing`), as a missing port is, so a commit never fails because a phone is unplugged.

## How it is tested

The plan was the kernel's USB gadget stack (`dummy_hcd` and a configfs gadget). Alpine's `linux-lts` 6.18 is built without it (`# CONFIG_USB_GADGET is not set`), and Proxmox refuses QEMU's own `usb-net` device to anyone but root. It has `vhci_hcd` (USB/IP) as a module, so the phone is emulated in software: a test program speaks USB/IP to `vhci_hcd` over a socket and plays the device, with its frames on a TAP device in a "phone" namespace where `dnsmasq` serves DHCPv4 and router advertisements. Attaching and detaching the vhci port is plugging and unplugging. The program plays:

- an RNDIS device (`e0/01/03`, the RNDIS control messages, a new MAC on each plug, as Android does);
- a CDC NCM device (the NTB16 framing, the NTB parameters, the connection and speed notifications);
- an iPhone-style device: Apple's vendor id, a first configuration with no network function and a second with the `ff/fd/01` interface, the MAC and carrier requests, the legacy framing. That shows `usb-configuration=auto` switching it and `ipheth` binding. It is the kernel's view of the protocol, not a real iPhone: pairing and what iOS itself requires are not covered.

The net VM's box runs in a namespace, and a USB device's netdev is born in the root namespace, so the test moves each new netdev into the box's namespace as it appears (with a new kernel name each time). That is the box's view of a hotplug: a new interface with a new index. The root-namespace path, the image's `fw-modules` loading the drivers and the seal are the OS test's ([test 54](../../test/os/tests/54-usb-tether.sh)).

Controls: a phone plugged in with no row is down, has no address on either family and passes nothing (the box's ping to the phone's side fails on both families, and the phone's DHCP server sees no request), then configured, it works; a device of the wrong protocol or the wrong serial is not claimed; and the alarm is clear while the phone is there.

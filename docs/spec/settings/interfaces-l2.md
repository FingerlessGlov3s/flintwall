# Interfaces: layer 2

Settings for physical ports and the L2 objects stacked on them: `/interface` (combined view), `/interface/ethernet`, `/interface/vlan`, `/interface/bridge` with `/port` and `/vlan`, `/interface/bond`, `/interface/loopback`, `/interface/veth`, `/interface/usb-tether`.

Format, columns and tiers are defined in [README.md](README.md).

**Evidence.** Rows were checked against ip-link(8), bridge(8), ethtool(8), mstpctl(8), the kernel bonding, bridge, ethtool-netlink, scaling and ip-sysctl documentation, kernel source (`master` branch, read 2026-11-04), and the CLI references of established router platforms. Alpine `linux-lts` may trail `master`, so an attribute that is new in `master` may be missing at runtime. The control plane must treat an unsupported attribute as a commit-time error, not a crash. `(unverified)` means not confirmed in a primary source.

## The target box

A 6-port Intel 1GbE x86 box. MVP rows cover this box plus basic completeness of each object.

| Need | Settings | Result |
|---|---|---|
| WAN port carrying PPPoE, baby jumbo | ethernet `l2mtu=1508`, `mtu=1500` | Device MTU 1508. The kernel sets the PPPoE channel MTU to device MTU minus 8 (`dev->mtu - sizeof(struct pppoe_hdr) - 2`), so PPP can run at 1500. The PPP side is in [interfaces-vpn-ppp.md](interfaces-vpn-ppp.md). |
| One tagged trunk | ethernet `mtu`, vlan `vlan-id`, `parent`, `protocol`, `mtu` | The trunk port stays at 1500. The kernel allows a VLAN MTU equal to the parent MTU unless the parent reduces VLAN MTU, and igb reserves room for two tags in its frame size (`IGB_ETH_PKT_HDR_PAD`). |
| Optional LACP bond | bond `mode=802.3ad`, `slaves`, `miimon`, `lacp-rate`, `lacp-mode`, `xmit-hash-policy`, `min-links`, `mtu` | Marked MVP because it is part of the stated deployment, although it is enabled later. |

The reference box has Intel I211 ports on `igb`, which accepts MTU up to 9216, and its owner has already run a parent MTU of 1508 on this hardware under another install. Other NICs vary: `e1000e` takes its limit from the board, and an 82573 has no jumbo support (maximum MTU 1500) and would refuse 1508. The commit check reads `IFLA_MAX_MTU`, so this fails at commit and not at runtime.

## How to read `Live?`

`Live?` is the worst case across igb and e1000e, the two drivers read for this spec. Driver differences are in the table below. A driver that has not been read is treated as `flap` for every ethtool write and every MTU change.

### Knobs that need the link down

| Class | Knobs | Evidence |
|---|---|---|
| Kernel refuses while up, Flintwall must take the bond down | bond `lacp-rate`, `lacp-mode`, `ad-select`, `lacp-user-key`, `tlb-dynamic-lb`, `coupled-control` | `BOND_OPTFLAG_IFDOWN` in `bond_options.c` |
| Kernel refuses unless the bond is down and has no members | bond `mode` | `BOND_OPTFLAG_NOSLAVES` and `BOND_OPTFLAG_IFDOWN` |
| Kernel refuses unless the bond has no members | bond `fail-over-mac` | `BOND_OPTFLAG_NOSLAVES` |
| Kernel refuses while the member is up | adding a port to `slaves` | `bond_enslave` returns `-EPERM`, "Device can not be enslaved while up". The bond reopens the port itself. |
| Kernel refuses while up unless the driver opts in | MAC change on any driver using `eth_prepare_mac_addr_change` without `IFF_LIVE_ADDR_CHANGE` | Returns `-EBUSY`. dummy and veth opt in. igb and e1000e have their own handlers with no such check. |
| Kernel accepts, then the driver resets the NIC | ethernet `mtu`, `l2mtu`, `auto-negotiation`, `speed`, `duplex`, `advertise`, `mdix`, `rx-ring`, `tx-ring`, `channels`, and the cases in the driver table | `igb_down`/`igb_up`, `e1000e_down`/`e1000e_up`, `igb_reinit_locked`, `e1000e_reinit_locked` |
| Cannot be changed at all, object is recreated | vlan `vlan-id`, `protocol`, `parent` | `vlan_changelink` handles only flags and QoS maps |

A driver reset stops traffic while the NIC reinitialises. Whether carrier drops on each reset path, whether the far end sees link loss, and how long the outage lasts are (unverified). Measure them on the target box before quoting a figure in the preview.

### Driver evidence

| Knob | igb | e1000e |
|---|---|---|
| `mtu`, `l2mtu` | `igb_down`/`igb_up` if running. Range 68-9216. | `e1000e_down`/`e1000e_up` if running. Maximum is `max_hw_frame_size` minus 22, and jumbo needs `FLAG_HAS_JUMBO_FRAMES`. |
| `mac-address` | No reset visible: updates the address and calls `igb_set_default_mac_filter`, whose body was not read | No reset: writes the receive address register |
| `auto-negotiation`, `speed`, `duplex`, `advertise`, `mdix` | `igb_set_link_ksettings` always ends in down/up | `e1000_set_link_ksettings` always ends in down/up |
| `rx-flow-control`, `tx-flow-control` | Down/up when pause autoneg is on. Forced values apply without a full reset. | Same |
| `rx-ring`, `tx-ring` | `igb_down`/`igb_up` if running. 64-4096, default 256. | `e1000e_down`/`e1000e_up` if running |
| `channels` | `igb_reinit_queues`, combined only. Whether it closes the device was not confirmed in source, treated as `flap` (unverified). | Not supported |
| `rx-usecs`, `tx-usecs` | Live. Rejects 2 and values from 4 to 9. Maximum 10000. | Live. `rx-usecs` only. |
| `rx-vlan` | Live through `igb_vlan_mode`. `tx-vlan` is forced to match. | Reset through `e1000e_reinit_locked` |
| `tx-vlan`, `rx-checksum`, `rx-hash` | No reset | Reset through `e1000e_reinit_locked` |
| `gro`, `gso`, `tso`, `tx-checksum`, `sg` | No reset | No reset |
| `ntuple` | `igb_reinit_locked`, and turning it off erases all filters | Not in the driver's feature handling |
| `eee` | i350 or newer, copper only. Reinit only when the enable state changes. `tx-lpi` and the LPI timer are rejected. | Always `e1000e_reinit_locked` |
| `wol` | Live. Rejects `a`, `s` and `f`. | Live |
| `rx-flow-hash` | Live. TCP fixed to all four fields, UDP may add or drop L4 ports, AH/ESP/SCTP IP only. | Read-only |
| `rss-table` | Live | Not supported |

### Rules for the commit planner

1. **Skip no-op writes.** Compare the desired state with the current state before any ethtool write. Both drivers reset every time `set_link_ksettings` is called, whether or not a value changed. Whether the ethtool netlink core filters unchanged values first is (unverified), so an idempotent apply loop must not rely on it.
2. **Walk the stack.** `flap` on a lower device reaches everything above it. The preview must list VLANs, bridge memberships, bond membership and PPP sessions affected, not only the object edited.
3. **PPPoE dies on MTU and MAC changes.** `pppoe_device_event` kills every PPPoE socket on the device on `NETDEV_CHANGEADDR`, `NETDEV_CHANGEMTU`, `NETDEV_GOING_DOWN` and `NETDEV_DOWN`. A MAC change on the WAN port is `yes` for the port and still drops the PPP session. The preview must say so.
4. **Order MTU changes.** When raising, change the parent first, then children. When lowering, change children first. The kernel rejects a VLAN MTU above its parent (`-ERANGE`) and pulls an oversized VLAN down when the parent shrinks.
5. **Warn on the management path.** A `flap` or `restart` on any object carrying the session that issued the commit needs an explicit warning.

## /interface

Read-only view of every interface, whatever its type. Writes go to the type-specific path.

**Backend:** rtnetlink `RTM_GETLINK` with `RTM_NEWLINK` events, plus state kept by the control plane.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|

None. This view has no writable settings.

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| name | `IFLA_IFNAME` | name | MVP | |
| default-name | Control plane, captured when the port is first seen | default-name | MVP | Physical ports only |
| type | `IFLA_INFO_KIND`; plain Ethernet has no kind, so `ethernet` is derived | type | MVP | ethernet, vlan, bridge, bond, loopback, veth, and the types in interfaces-vpn-ppp.md |
| flags | Derived from the fields below | flags | MVP | `X` disabled, `R` running, `S` slave, `D` dynamic |
| disabled | Config, compared with `IFF_UP` | disabled | MVP | |
| running | `IFF_RUNNING`, `IFLA_OPERSTATE` | running | MVP | |
| slave | `IFLA_MASTER` is set | slave | MVP | True for a bond member or bridge port |
| dynamic | Control plane | dynamic | MVP | Created at runtime, such as a PPP interface |
| owner | Control plane | - | MVP | `static` for a config row's, `container/<name>` for a container's host end, which the containers component makes and owns and no row can change (A-406), `kernel` for a port or loopback no row names, `external` for anything else |
| mtu | `IFLA_MTU` | actual-mtu | MVP | The value the kernel is using |
| l2mtu | `IFLA_MTU`, see `/interface/ethernet` | l2mtu | MVP | Linux has one device MTU, so on Linux this equals `mtu` |
| max-l2mtu | `IFLA_MAX_MTU` | max-l2mtu | MVP | Also used by the commit check |
| min-mtu | `IFLA_MIN_MTU` | - | Later | |
| mac-address | `IFLA_ADDRESS` | mac-address | MVP | |
| rx-rate, tx-rate | Change in `rx_bytes`, `tx_bytes`, sampled each second | rx-bits-per-second, tx-bits-per-second | MVP | Bits per second. See [Live throughput](#live-throughput). Applies to every interface type, including VLAN, WireGuard and PPP |
| rx-packet-rate, tx-packet-rate | Change in `rx_packets`, `tx_packets` | rx-packets-per-second, tx-packets-per-second | MVP | |
| rx-error-rate, tx-error-rate, rx-drop-rate, tx-drop-rate | Change in the error and drop counters | - | MVP | A rising rate matters more than a total since boot |
| utilisation | `rx-rate` and `tx-rate`, divided by negotiated speed | - | MVP | Percent each way. Only for interfaces with a real speed, such as ethernet. A shaper's bandwidth is used where one is set |
| peak-rx-rate, peak-tx-rate | Control plane | - | MVP | Highest in the last 5 minutes |
| rate-history | In-memory ring | - | MVP | The last 5 minutes at one sample per second, for the small graph. A listing of more than eight rows leaves it out (A-4113): read a row on its own for it |
| rx-byte, tx-byte | `rtnl_link_stats64` `rx_bytes`, `tx_bytes` | rx-byte, tx-byte | MVP | 64-bit |
| rx-packet, tx-packet | `rtnl_link_stats64` `rx_packets`, `tx_packets` | rx-packet, tx-packet | MVP | |
| rx-error, tx-error | `rtnl_link_stats64` `rx_errors`, `tx_errors` | rx-error, tx-error | MVP | |
| rx-drop, tx-drop | `rtnl_link_stats64` `rx_dropped`, `tx_dropped` | rx-drop, tx-drop | MVP | |
| tx-queue-drop | qdisc drop counter from `tc -s qdisc` (unverified) | tx-queue-drop | Later | Devices with `IFF_NO_QUEUE` report nothing |
| rx-multicast | `rtnl_link_stats64` `multicast` | rx-multicast | Later | |
| rx-no-handler | `rtnl_link_stats64` `rx_nohandler` | - | Later | Frames no protocol wanted, useful for VLAN mistakes |
| rx-otherhost-drop | `rtnl_link_stats64` `rx_otherhost_dropped` | - | Later | |
| link-downs | `IFLA_CARRIER_DOWN_COUNT` | link-downs | MVP | |
| link-ups | `IFLA_CARRIER_UP_COUNT` | - | Later | |
| last-link-up-time | Control plane, timestamped on an `RTM_NEWLINK` carrier transition | last-link-up-time | MVP | The kernel exposes counts, not timestamps. Persist across control-plane restarts. |
| last-link-down-time | Control plane, same mechanism | last-link-down-time | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| reset-counters | Stores a per-interface baseline and shows counters relative to it. `if_link.h` has no counter-reset attribute. Raw values stay available to SNMP. | MVP |
| monitor-traffic | Polls `rtnl_link_stats64` and shows rates | MVP |

### Live throughput

Every interface shows current throughput and a small graph, wherever it's looked at. The design is in [06-webui.md](../06-webui.md).

- **Always sampled.** The control plane samples every interface once a second into a small in-memory ring, whether or not anyone is watching. So the graph already has 5 minutes of history when you open it.
- **Counter resets aren't spikes.** A PPP interface comes back with new counters on each reconnect, and `reset-counters` moves the baseline. A drop in a counter gives no rate for that sample, not a huge one.
- **Longer history** comes from the metrics store: 48 hours at one minute, and 30 days at five minutes ([10-observability.md](../10-observability.md)), read at `/rest/metrics/traffic` (A-4320, A-4321).
- **Cost:** one netlink dump a second. Measured in M3, and it has to stay well under 1% of a core on the reference box.

### Validation
The view is read-only. Every interface object shares these name rules, checked on the whole config:

- Error: an interface name is `all` or `default`, which are the kernel's own names for every interface and for new ones (the type refuses it), or `lo`, the kernel's own loopback, or a tunnel module's fallback device such as `gre0` (E-IF-RESERVED).
- Error: a row's `name` is `fwp` and a number. Those are the names a port with no row is bound under, and moved to, when its kernel name is another port's (E-IF-RESERVED, A-3400): a row reaches such a port with that name as `default-name`.
- Error: stacked interfaces form a ring: a VLAN's `parent`, or the `interface` a GRE, IPIP, SIT or VXLAN row is bound to, or a PPPoE client's `interface` or an L2TP client's `underlay-interface`, leads back to the row itself, directly or through others (E-IF-LOOP). WireGuard has no field that names an interface, so it adds no edge; a test fails on any such field that the check's table does not list. Each row on the ring is named. Until it is broken the rules that need an underlay's MTU say they cannot tell.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| fp-rx-byte, fp-tx-byte, fp-rx-packet, fp-tx-packet, fp-rps-drop | Router platform fast-path counters | Linux has no equivalent per-interface counter set. Flow offload statistics belong in firewall.md. |
| vrf | Router platform field | No VRF object in the agreed path tree |
| name, mtu, l2mtu writes | Router platforms allow edits from the combined menu | The README defines this path as read-only |

## /interface/ethernet

A physical port. Entries exist because the hardware exists, and every port shows in `/interface` whether or not it has a row. A row is how a port gets configured: adding one configures that port, and removing one lets it go, back to its own name, MTU and address, and to the admin state, ARP flag, queue lengths, link modes, flow control, offloads and driver knobs it had before the row first touched it (A-28, A-1210). A commit that removes a port's row and adds another for the same port, as a restore of an export from another install does (its rows carry that install's ids), does not let the port go: the new row takes it over as it is, and what removing the new row later puts back is still the port as it was before any row touched it (A-5735, A-5737). Config for a missing port is kept until it returns.

**Backend:** rtnetlink for name, MTU, MAC and state. ethtool netlink (`ETHTOOL_MSG_*`) or the `ethtool` command for everything else. As built: rings, channels, coalescing, offloads, RSS and EEE are written over ethtool netlink with extended acknowledgements, so a refusal carries the kernel's own reason, such as `setting channels: invalid argument: requested channel counts are too low for existing indirection table (1)` (A-2723). Reads, link modes, pause, crossover, Wake-on-LAN, FEC and `rx-flow-hash` use the ethtool ioctl, which reads the same values; their refusals carry the errno alone.

Driver-owned settings default to `driver`, meaning Flintwall writes nothing and the driver's value stays. That avoids a needless reset at boot.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| default-name | string, 1-15 chars | required | default-name | Control plane, bound to `IFLA_PERM_ADDRESS` when the port is first seen | MVP | recreate | Which port this row configures. It's how a row finds its port after a rename (A-28). A row can't change it. A port whose kernel name was another port's when first seen, or that was moved aside for a row's name, is bound as `fwp` and its interface index: a row with that `default-name` configures it, and Verify says so on every pass for a port bound so that has no row (A-4110) |
| name | string, 1-15 chars | same as default-name | name | `IFLA_IFNAME` | MVP | yes | Current kernels allow a rename while up. The commit that allowed it dates from November 2022, its release number is (unverified). The control plane regenerates anything that references the name. |
| comment | string | empty | comment | Control plane, mirrored to `ip link set alias` | MVP | yes | |
| disabled | yes, no | no | disabled | `IFF_UP`, `ip link set up` and `down` | MVP | flap | Takes down everything stacked on the port |
| mtu | int, `IFLA_MIN_MTU` to `IFLA_MAX_MTU` | 1500 | mtu | `IFLA_MTU`, set to the larger of `mtu` and `l2mtu` | MVP | flap | Excludes the Ethernet header and FCS. Resets the NIC on igb and e1000e. Kills PPPoE sessions on the port. |
| l2mtu | `auto`, or int up to `IFLA_MAX_MTU` | auto | l2mtu | `IFLA_MTU`, set to the larger of `mtu` and `l2mtu` | MVP | flap | Linux has no separate L2 MTU. This is a Flintwall design choice: `l2mtu` declares the room children need, and the single device MTU becomes the larger of the two. `auto` means equal to `mtu`. The WAN port uses 1508. |
| mac-address | MAC, unicast | `IFLA_PERM_ADDRESS` | mac-address | `IFLA_ADDRESS` | MVP | yes | No reset seen on igb or e1000e, other drivers may return `-EBUSY`. Kills PPPoE sessions on the port. |
| auto-negotiation | yes, no | yes | auto-negotiation | `ETHTOOL_A_LINKMODES_AUTONEG`, `ethtool -s autoneg` | MVP | flap | |
| advertise | list of link modes | driver | advertise | `ETHTOOL_A_LINKMODES_OURS`, `ethtool -s advertise` | MVP | flap | Only applies with auto-negotiation on. Mode names follow the form `1G-baseT-full` and are the kernel's whole list for 6.18, 108 speed modes from `10M-baseT-half` to `800G-baseVR4-full`, such as `25G-baseCR-full`, `100G-baseSR4-full` and `400G-baseDR4-full`; a name that is none of them is refused at validation. Pause, connector and error-correction bits are not modes and are left as the port has them. A mode a newer kernel adds, advertised by the port, shows as `unknown-mode-bit-N` and counts as a difference, and the row clears it. |
| speed | driver, 10M, 100M, 1G, 2.5G, 5G, 10G, 20G, 25G, 40G, 50G, 56G, 100G, 200G, 400G, 800G | driver | speed | `ETHTOOL_A_LINKMODES_SPEED`, `ethtool -s speed` | MVP | flap | Only applies with auto-negotiation off |
| duplex | half, full | full | full-duplex | `ETHTOOL_A_LINKMODES_DUPLEX`, `ethtool -s duplex` | MVP | flap | Only applies with auto-negotiation off |
| rx-flow-control | yes, no, auto, driver | driver | rx-flow-control | `ETHTOOL_A_PAUSE_RX`, `ETHTOOL_A_PAUSE_AUTONEG`, `ethtool -A rx` | MVP | flap | `auto` needs auto-negotiation on. Forced values skip the full reset on igb and e1000e. |
| tx-flow-control | yes, no, auto, driver | driver | tx-flow-control | `ETHTOOL_A_PAUSE_TX`, `ETHTOOL_A_PAUSE_AUTONEG`, `ethtool -A tx` | MVP | flap | As above |
| gro | yes, no, driver | driver | - | `ethtool -K gro` | MVP | yes | Software feature |
| gso | yes, no, driver | driver | - | `ethtool -K gso` | MVP | yes | Software feature |
| tso | yes, no, driver | driver | - | `ethtool -K tso` | MVP | yes | The kernel may refuse it if dependencies are off. Show the active value. |
| lro | yes, no, driver | driver | - | `ethtool -K lro` | MVP | yes | The kernel calls `dev_disable_lro` when IPv4 forwarding is on, so it stays off on a forwarding box |
| rx-checksum | yes, no, driver | driver | - | `ethtool -K rx` | MVP | flap | Live on igb, reset on e1000e |
| tx-checksum | yes, no, driver | driver | - | `ethtool -K tx` | MVP | yes | |
| rx-vlan | yes, no, driver | driver | - | `ethtool -K rxvlan` | MVP | flap | Live on igb, reset on e1000e. VLANs keep working with it off, in software. |
| tx-vlan | yes, no, driver | driver | - | `ethtool -K txvlan` | MVP | flap | Reset on e1000e. igb and e1000e tie it to `rx-vlan` (`(measured)` on e1000e), so it goes off only with `rx-vlan` off: asked alone, the driver keeps it, and the commit is refused naming it. |
| sg | yes, no, driver | driver | - | `ethtool -K sg` | MVP | yes | |
| rx-hash | yes, no, driver | driver | - | `ethtool -K rxhash` | MVP | flap | Reset on e1000e |
| ntuple | yes, no, driver | driver | - | `ethtool -K ntuple` | MVP | flap | Reset on igb, and off erases all filters |
| rx-ring | int, driver maximum from `ETHTOOL_A_RINGS_RX_MAX` | driver | - | `ETHTOOL_A_RINGS_RX`, `ethtool -G rx` | MVP | flap | igb 64-4096, default 256 |
| tx-ring | int, driver maximum from `ETHTOOL_A_RINGS_TX_MAX` | driver | - | `ETHTOOL_A_RINGS_TX`, `ethtool -G tx` | MVP | flap | igb 64-4096, default 256 |
| channels | int, driver maximum from `ETHTOOL_A_CHANNELS_COMBINED_MAX` | driver | - | `ETHTOOL_A_CHANNELS_COMBINED_COUNT`, `ethtool -L combined` | MVP | flap | igb takes combined only, up to 8. e1000e has no channel ops. |
| rx-channels, tx-channels | int | driver | - | `ETHTOOL_A_CHANNELS_RX_COUNT`, `ETHTOOL_A_CHANNELS_TX_COUNT`, `ethtool -L rx`, `tx` | Later | flap | For drivers with separate queues. igb rejects them. |
| rx-usecs | int, driver range | driver | - | `ETHTOOL_A_COALESCE_RX_USECS`, `ethtool -C rx-usecs` | MVP | yes | igb default is dynamic (`IGB_DEFAULT_ITR` 3) |
| tx-usecs | int, driver range | driver | - | `ETHTOOL_A_COALESCE_TX_USECS`, `ethtool -C tx-usecs` | MVP | yes | igb rejects a non-zero value in queue-pair mode. e1000e does not support it. |
| rx-frames, tx-frames | int | driver | - | `ETHTOOL_A_COALESCE_RX_MAX_FRAMES`, `ETHTOOL_A_COALESCE_TX_MAX_FRAMES`, `ethtool -C` | Later | yes | Not supported on igb or e1000e |
| adaptive-rx, adaptive-tx | on, off | driver | - | `ETHTOOL_A_COALESCE_USE_ADAPTIVE_RX`, `ETHTOOL_A_COALESCE_USE_ADAPTIVE_TX`, `ethtool -C` | Later | yes | Not supported on igb or e1000e |
| rx-flow-hash | per flow type (tcp4, udp4, ah4, esp4, sctp4, and v6 forms), list of fields m, v, t, s, d, f, n, e, l | driver | - | `ETHTOOL_A_RSS_FLOW_HASH`, `ethtool -N rx-flow-hash` | MVP | yes | See the driver table. `e` is the GTP tunnel id (`RXH_GTP_TEID`) and `l` the IPv6 flow label (`RXH_IP6_FL`). The `r` (discard) field is left out on purpose, dropping traffic belongs in the firewall. igb logs a warning about out-of-order fragments when UDP L4 hashing is on. |
| rss-table | `default`, `equal N` or list of weights | driver | - | `ETHTOOL_A_RSS_INDIR` (`ETHTOOL_MSG_RSS_SET`), `ethtool -X`, `ethtool -X default` | MVP | yes | Existing flows may move between queues. A table written here is the user's to the kernel, which then refuses fewer channels than it uses. `default` hands it back to the driver (an empty `ETHTOOL_A_RSS_INDIR`), which spreads it over the channels it has from then on; status `rss-table-source` says whose it is, and a `default` row is satisfied by the driver's own table whatever it holds (A-2722). Unset leaves the table as it is. Releasing a port gives the table back to the driver if it was the driver's when first touched |
| rss-key | hex key | driver | - | `ETHTOOL_A_RSS_HKEY`, `ethtool -X hkey` | MVP | yes | As above |
| priv-flags | list of `name=on` or `name=off`, the names the driver gives | unset | - | `ETHTOOL_GPFLAGS`, `ETHTOOL_SPFLAGS` with the names of `ETH_SS_PRIV_FLAGS`, `ethtool --set-priv-flags` | MVP | flap | The driver's own switches, such as `disable-fw-lldp` on `i40e`, which stops the card's firmware answering LLDP frames before the kernel sees them (the LLDP service cannot work properly on a port while it is on), `link-down-on-close` and `legacy-rx` on `i40e` and `ixgbe`, and the queue flags of `mlx5`. The names are read from the driver, so a name it lacks is refused at commit (E-ETH-PRIVFLAG-DRIVER). A flag the row does not name keeps its state, and the flags that change go in one call, before the other driver settings, as one can change what the others take. A change can reset the NIC, so it is `flap`. The port's baseline holds each flag, so releasing the port puts back a flag the row changed. Measured on 6.18.60: the lab's `e1000e` has one flag, `s0ix-enabled`, which the emulated device refuses to turn on ("invalid argument"), and `virtio_net`, `e1000` and `8139cp` have none. A flag that is accepted, and `disable-fw-lldp` on a real card, are unproven here |
| eee | yes, no, driver | driver | - | `ETHTOOL_A_EEE_ENABLED`, `ethtool --set-eee eee` | MVP | flap | See the driver table |
| eee-advertise | list of link modes | driver | - | `ETHTOOL_A_EEE_MODES_OURS`, `ethtool --set-eee advertise` | MVP | flap | Any link mode the kernel lists, read and written through ethtool netlink (`ETHTOOL_MSG_EEE_GET`, `ETHTOOL_MSG_EEE_SET`), so 2.5G and 5G count; a mode the port can't advertise EEE on is refused at commit. Only the settings that changed are sent. igb accepts 100baseT and 1000baseT full duplex only |
| eee-tx-lpi | yes, no, driver | driver | - | `ETHTOOL_A_EEE_TX_LPI_ENABLED`, `ethtool --set-eee tx-lpi` | MVP | flap | igb rejects it |
| eee-tx-timer | int, microseconds (unverified) | driver | - | `ETHTOOL_A_EEE_TX_LPI_TIMER`, `ethtool --set-eee tx-timer` | MVP | flap | igb rejects it |
| wol | list of p, u, m, b, a, g, s, f, or d for disabled | driver | - | `ETHTOOL_A_WOL_MODES`, `ethtool -s wol` | MVP | yes | Sending wake packets is `/tool/wol` |
| mdix | auto, yes, no | driver | mdix-enable | `ETHTOOL_A_LINKINFO_TP_MDIX_CTRL`, `ethtool -s mdix` | MVP | flap | Copper only. igb needs auto-negotiation on to force a state. |
| fec-mode | auto, none, rs, baser, llrs | driver | fec-mode | `ETHTOOL_A_FEC_MODES`, `ETHTOOL_A_FEC_AUTO`, `ethtool --set-fec` | MVP | flap | Not relevant to 1GbE. Live behaviour is (unverified), so treated as `flap`. A driver may report several modes (`ETHTOOL_FEC_*` is a mask): `auto` matches when the auto bit is set, any other mode when its bit is set and auto is not, so a port that has the mode is not written again. A driver that reports only `NONE` has no FEC setting, and a row asking for one is refused. |
| tx-queue-len | int | driver | - | `IFLA_TXQLEN`, `ip link set txqueuelen` | MVP | yes | |
| gso-max-size | bytes | driver | - | `IFLA_GSO_MAX_SIZE`, `ip link set gso_max_size` | MVP | yes | |
| gro-max-size | bytes | driver | - | `IFLA_GRO_MAX_SIZE`, `ip link set gro_max_size` | MVP | yes | |
| rps-cpus | CPU mask, written to every rx queue | 0 (off) | - | `/sys/class/net/<dev>/queues/rx-<n>/rps_cpus` | MVP | yes | Useful if PPPoE traffic lands on one queue because the NIC cannot hash inside PPPoE, which is (unverified) for these chips |
| rps-flow-count | int, per rx queue | 0 | - | `/sys/class/net/<dev>/queues/rx-<n>/rps_flow_cnt` | MVP | yes | Needs `net.core.rps_sock_flow_entries` set as well |
| xps-cpus | CPU mask, written to every tx queue | driver | - | `/sys/class/net/<dev>/queues/tx-<n>/xps_cpus` | MVP | yes | |
| irq-affinity | `kernel`, or CPU mask, written to every IRQ of the port | kernel | - | `/proc/irq/<n>/smp_affinity` | MVP | yes | irqbalance can override it, so do not run both Put back to auto, it is not written: the kernel keeps the old value until the interface is next made again (W-IF-AUTO). |
| arp | no, yes, proxy-arp, local-proxy-arp | yes | arp | `ip link set arp`, `net.ipv4.conf.<if>.proxy_arp`, `net.ipv4.conf.<if>.proxy_arp_pvlan` | MVP | yes | The sysctls are owned by `/ip/settings`. `local-proxy-arp` is `proxy_arp` and `proxy_arp_pvlan` both on, which answers for hosts on the same port, and T-APPLY-4 reads both back. |
| arp-timeout | `auto` or duration | auto | arp-timeout | `net.ipv4.neigh.<if>.base_reachable_time_ms`, and the IPv6 one | MVP | yes | Semantics may not match exactly |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| default-name | Control plane | default-name | MVP | Bound to `IFLA_PERM_ADDRESS`, since a bond rewrites the live MAC |
| orig-mac-address | `IFLA_PERM_ADDRESS` | orig-mac-address | MVP | |
| status | `ETHTOOL_A_LINKSTATE_LINK`, `IFLA_CARRIER` | status | MVP | link-ok, no-link, unknown |
| running | `IFLA_OPERSTATE`, `IFLA_CARRIER` | running | MVP | Up, with a carrier. The core always had it; the port's status now lists it, so a list can mark the row running |
| rate | `ETHTOOL_A_LINKMODES_SPEED` | rate | MVP | Negotiated speed |
| full-duplex | `ETHTOOL_A_LINKMODES_DUPLEX` | full-duplex | MVP | Negotiated duplex |
| auto-negotiation | `ETHTOOL_A_LINKMODES_AUTONEG` | auto-negotiation | MVP | Linux reports on or off. Done, failed and incomplete are not exposed as such. |
| supported | `ETHTOOL_A_LINKMODES_OURS` mask | supported | MVP | |
| advertising | `ETHTOOL_A_LINKMODES_OURS` value | advertising | MVP | |
| link-partner-advertising | `ETHTOOL_A_LINKMODES_PEER` | link-partner-advertising | MVP | |
| rx-flow-control, tx-flow-control | `ETHTOOL_A_PAUSE_RX`, `ETHTOOL_A_PAUSE_TX` | rx-flow-control, tx-flow-control | MVP | |
| driver | `ethtool -i` | - | MVP | Selects driver-specific rules in the preview |
| driver-version, firmware-version | `ethtool -i` (field names not listed in ethtool(8), unverified) | - | MVP | |
| bus-id | `IFLA_PARENT_DEV_NAME`, `IFLA_PARENT_DEV_BUS_NAME` | - | MVP | PCI address |
| active-offloads | `ETHTOOL_A_FEATURES_ACTIVE` | - | MVP | May differ from what was requested |
| fixed-offloads | `ETHTOOL_A_FEATURES_NOCHANGE` | - | Later | Tells the operator a toggle cannot work |
| rx-queue-stats, tx-queue-stats | `ethtool -S`, driver-defined strings | tx-queueN-packet, tx-queueN-byte | MVP | Names vary by driver, so read them from the driver and do not hard-code them |
| rx-fcs-error | `rtnl_link_stats64` `rx_crc_errors` | rx-fcs-error | MVP | |
| rx-length-error | `rtnl_link_stats64` `rx_length_errors` | rx-length-error | MVP | |
| rx-align-error | `rtnl_link_stats64` `rx_frame_errors` | rx-align-error | Later | |
| rx-overflow | `rtnl_link_stats64` `rx_over_errors`, `rx_fifo_errors` | rx-overflow | MVP | |
| rx-missed | `rtnl_link_stats64` `rx_missed_errors` | - | MVP | First sign that rings are too small |
| tx-collision | `rtnl_link_stats64` `collisions` | tx-collision | Later | Non-zero suggests a duplex mismatch |
| tx-carrier-sense-error | `rtnl_link_stats64` `tx_carrier_errors` | tx-carrier-sense-error | Later | |
| rx-pause, tx-pause | `ETHTOOL_A_PAUSE_STATS` | rx-pause, tx-pause | Later | |
| rx-64 to rx-1519-max, tx-64 to tx-1519-max | `ethtool -S --groups rmon` | rx-64, tx-64 and siblings | Later | Driver support varies |
| link-down-reason | `ETHTOOL_A_LINKSTATE_EXT_STATE`, `ETHTOOL_A_LINKSTATE_EXT_SUBSTATE` | - | Later | |
| eee-active | `ETHTOOL_A_EEE_ACTIVE` | - | MVP | |
| fec-active | `ETHTOOL_A_FEC_ACTIVE` | - | MVP | Read with the ethtool ioctl's `active_fec`. A driver may report more than one mode |
| priv-flags | `ETH_SS_PRIV_FLAGS` names and `ETHTOOL_GPFLAGS` | - | MVP | Every private flag the driver has, as `name=on` or `name=off`, in the driver's order. Empty when it has none |
| ring-current, ring-max | `ETHTOOL_A_RINGS_RX`, `ETHTOOL_A_RINGS_TX`, `ETHTOOL_A_RINGS_RX_MAX`, `ETHTOOL_A_RINGS_TX_MAX` | - | MVP | Read with the ethtool ioctl, which carries the same values |
| channels-current, channels-max | `ETHTOOL_A_CHANNELS_COMBINED_COUNT`, `ETHTOOL_A_CHANNELS_COMBINED_MAX` | - | MVP | |
| rss-table-source | Control plane: the boot and interface index of each table write | - | MVP | `driver` or `written`. The kernel keeps whose the table is (`IFF_RXFH_CONFIGURED`) and reports it nowhere, so this is the record of what this box wrote in this boot to this port: a table written by hand with ethtool isn't seen, and a reboot or a port probed again (a new index) is the driver's again, as the kernel's is (A-2722) |
| mdix | `ETHTOOL_A_LINKINFO_TP_MDIX` | - | MVP | |
| driver-unreported | The driver's answer to reading ring sizes, channel counts and the receive indirection table | - | MVP | The status fields the driver can't report are left out, never invented, and this lists each with the kernel's own words, such as `rss-table-source: the driver has no indirection table` on a virtio port. Empty when the driver reports them all |
| driver-refuses | The driver's answer to reading each setting the row asks for | - | MVP | A setting the driver can't do, with the kernel's own error, such as `channels: operation not supported` on e1000e. A commit asking for one is refused with the same words |
| sfp-module-present | `ETHTOOL_MSG_MODULE_EEPROM_GET` succeeds | sfp-module-present | Later | Where the hardware has a module cage. Copper ports have none. |
| sfp-type, sfp-connector-type | Decoded `ethtool -m` | sfp-type, sfp-connector-type | Later | |
| sfp-vendor-name, sfp-vendor-part-number, sfp-vendor-revision, sfp-vendor-serial | Decoded `ethtool -m` | same names | Later | |
| sfp-wavelength, sfp-link-length | Decoded `ethtool -m` | sfp-wavelength, sfp-link-length-* | Later | |
| sfp-temperature, sfp-supply-voltage, sfp-tx-bias-current, sfp-tx-power, sfp-rx-power | Decoded `ethtool -m` optical diagnostics | same names | Later | Only where the module and driver support it |

### Actions
| Action | What it does | Tier |
|---|---|---|
| monitor | Live view of the status fields | MVP |
| reset-counters | Stores a baseline, see `/interface` | MVP |
| reset-mac-address | Sets `IFLA_ADDRESS` to `IFLA_PERM_ADDRESS`. Kills PPPoE sessions on the port. | MVP |
| blink | `ethtool -p`, blinks the port LED to identify it | MVP |
| renegotiate | `ethtool -r`, restarts auto-negotiation. Disruptive. | Later |
| cable-test | `ethtool --cable-test`. Support on igb and e1000e is (unverified). | Later |
| self-test | `ethtool -t online`. `offline` and `external_lb` are excluded because they are disruptive. | Later |

### Validation
- **W-IF-VMAC:** an interface row's name is `fwv<n>-4` or `fwv<n>-6`, the name keepalived gives a VRRP instance's virtual-MAC macvlan. A warning, so a stored config with the name still commits; the firewall never takes the row for a macvlan, and an instance with `use-vmac` and that id can't make its macvlan (A-3178). `fwv1-4 is the name a VRRP instance's virtual MAC gets (fwv<virtual-router-id>-4 or -6): with use-vmac on such an instance it can't be made. Pick another name`
- **Put back to `driver`:** an offload, a flow-control, advertised-modes or driver setting, `tx-queue-len`, `gso-max-size` or `gro-max-size` that the row had set and now leaves to `driver` is written back to the value the port had before the row first set it, in the same pass; it is not left on the row's value. Where that original was not captured (the driver could not report it then, or the record is older than baselines) it is left and Verify says the original was not captured (A-4119).
- **W-IF-AUTO:** `irq-affinity` is put back to `kernel` (or unset) after it had a value. Nothing is written for it, so the kernel keeps the old value until the interface is next made again. `irq-affinity is back to kernel, and the kernel keeps the old value until the interface is next made again. Disable and enable it to do that now, which drops its traffic for a moment`
- Error: `mtu` or `l2mtu` above `IFLA_MAX_MTU` or below `IFLA_MIN_MTU`. This catches a chip with no baby jumbo support at commit.
- Error: a PPPoE client whose PPP MTU plus 8 is above this port's effective MTU. A PPP MTU of 1500 needs `l2mtu` of at least 1508.
- Warning: `l2mtu` above `mtu` while the port has an IP address of its own. Linux has one device MTU, so IP on the port uses the larger value. The VLAN or PPP child is the intended place for L3.
- Warning: a new VLAN inherits the parent's MTU if none is given, so Flintwall always writes the VLAN `mtu` explicitly. A trunk with `l2mtu=1508` must not silently produce 1508 byte VLANs.
- Error: `speed` or `duplex` set with `auto-negotiation=yes`, or `advertise` set with `auto-negotiation=no`.
- Warning: `speed=1G` with `auto-negotiation=no`. 1000BASE-T needs negotiation, and driver handling is (unverified).
- Warning: forced speed or duplex. The far end must be forced to match, or a duplex mismatch follows.
- Error: `mdix` forced with `auto-negotiation=no` on igb.
- Error: `mac-address` is multicast or all zeroes.
- Error: a setting the driver reports as unsupported, such as `channels` on e1000e, `eee-tx-timer` on igb, or an offload listed in `ETHTOOL_A_FEATURES_NOCHANGE`.
- Warning: `lro=yes` on a forwarding box. The kernel turns it off again.
- Error: `tso` or `gso` on with `sg` off, or `tso` on with `tx-checksum` off. The kernel's `netdev_fix_features` turns them off while what they need is off, so the row could never be what the kernel holds, and verify would revert it (E-OFFLOAD-NEEDS, A-202). The same goes for a veth.
- Error: `wol` with `d` and any other letter, as `d` means no wake-up at all (E-ETH-WOL).
- Error at commit: a `wol` letter the driver doesn't list as supported, naming the letters it does (A-196). One it lists can still be refused when written: e1000 in a VM lists `umbg` and takes none, as the device can't wake.
- Error: one flow type twice in `rx-flow-hash` (E-ETH-FLOWHASH).
- Error: one private flag twice in `priv-flags`, with the same state or both (E-ETH-PRIVFLAG).
- Error at commit: a `priv-flags` name the driver does not have, naming the flags it does have, or saying it has none (E-ETH-PRIVFLAG-DRIVER). A flag the driver has and then refuses when written fails the commit with the driver's error, and the commit reverts.
- Warning: `rps-flow-count` above 0 with `rps-cpus` 0, which steers nothing (W-ETH-RFS).
- Error at commit: a setting the driver can't read, or an offload it has fixed, refused with the kernel's own error, which `driver-refuses` also shows. A setting the driver reads and then refuses fails the commit with its error, and the commit reverts.
- Warning: a bond member or bridge port with its own IP address.
- Warning: `disabled=yes` on the port carrying the commit's management session.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| loop-protect, loop-protect-send-interval, loop-protect-disable-time, loop-protect-status | Router platforms | No Linux backend. It would need a custom probe daemon. On a port-limited routed box, `bpdu-guard` and STP cover the bridged case. |
| poe-out, poe-priority, poe-voltage, power-cycle-ping-*, power-cycle-interval | Router platforms | Target hardware has no PoE, and no generic Linux control was found for these properties |
| sfp-rate-select, sfp-ignore-rx-los, sfp-shutdown-temperature | Router platforms | No generic Linux knob found |
| combo-mode | Router platforms | Specific to combo-port hardware. No generic Linux knob found. |
| cable-settings | Router platforms | Applies to one legacy PHY family |
| passthrough-interface | Router platforms | Specific to one PCIe card |
| bandwidth | Router platforms | Switch-chip rate limit. Shaping is in qos.md. |
| disable-running-check | Router platforms | Linux carrier state is reliable on the target drivers, and the source lists it for UEFI systems only |
| arp `reply-only` | Router platforms | No single Linux knob. `IFF_NOARP` stops replies as well. Static neighbours and `arp_ignore` in `/ip/settings` get close. |
| promisc, allmulticast | `ip link set` | Kernel manages these for bridges and bonds. `/tool/capture` sets promiscuous mode for its own lifetime. |
| multicast | `ip link set` | No use on a firewall appliance |
| protodown | `ip link set` | For multi-chassis setups, not planned |
| group | `ip link set` | Grouping is done by firewall zones |
| netns | `ip link set` | No namespace feature in the agreed path tree |
| xdp, xdpgeneric, xdpdrv, xdpoffload | `ip link set` | Flintwall loads no XDP programs. It would need its own design. |
| gso-max-segs, numtxqueues, numrxqueues | `ip link add` | Set at device creation, and physical ports are not created |
| phyad, xcvr, port | `ethtool -s` | Legacy or board-level. Wrong values lose the link. |
| lanes | `ethtool -s` | Multi-lane high-speed ports only |
| ETHTOOL coalesce set beyond usecs, frames and adaptive (irq variants, low and high rate, cqe, aggregation) | `ethtool -C` | Not supported by igb or e1000e. Add per driver when hardware needs it. |
| rx-mini, rx-jumbo, rx-buf-len, tcp-data-split, hds-thresh, cqe-size, tx-push, rx-push, tx-push-buf-len | `ethtool -G` | igb rejects mini and jumbo. The rest apply to other NIC classes. |
| ufo | `ethtool -K` | Obsolete feature |
| rx-fcs, rx-all | ethtool features, names (unverified) | Diagnostic only. e1000e resets the NIC on change. |
| Remaining kernel feature flags | `ethtool -K` | Driver and kernel defined. Shown read-only through `active-offloads`. |
| flow rules | `ethtool -U`, `-N` classification | Hardware steering is not planned, and igb only matches a few fields |
| RSS contexts, hfunc, xfrm | `ethtool -X` | igb accepts only its one hash function, and contexts are for other NIC classes |
| phy tunables, tunables | `ethtool --set-phy-tunable`, `--set-tunable` | Driver and PHY specific |
| module power mode | `ETHTOOL_MSG_MODULE_SET` | High-power optical modules only |
| flash, eeprom writes, register dumps | `ethtool` | Can damage the NIC. Not a configuration concern. |
| master-slave | `ethtool -s master-slave`, `ETHTOOL_A_LINKMODES_MASTER_SLAVE_CFG` | Measured on 6.18.60 with ethtool 7.0: virtio_net, e1000, e1000e and 8139cp all refuse it, "master/slave configuration not supported by device". The kernel only takes it from a driver whose link settings report a master-slave state, which only PHY-library drivers for BASE-T1 and multi-gig copper do, and igb's don't either. The old ioctl can't set it at all (A-190) |
| wol-password | `ETHTOOL_A_WOL_SOPASS`, `ethtool -s sopass` | It only works with `wol` `s`, and nothing here takes `s`. Measured on 6.18.60 with ethtool 7.0: virtio_net has no Wake-on-LAN at all, "Not supported", and e1000, e1000e and 8139cp refuse it, "cannot enable unsupported WoL mode". igb's own Wake-on-LAN has no `s` either. A `wol` with `s` is refused at commit on such a port with the driver's error, as any letter it lacks is (A-196) |

## /interface/vlan

An 802.1Q or 802.1ad sub-interface on an Ethernet, bond or bridge parent.

**Backend:** kernel `8021q`, rtnetlink `type vlan`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, 1-15 chars | required | name | `IFLA_IFNAME` | MVP | yes | |
| comment | string | empty | comment | Control plane, mirrored to `ip link set alias` | MVP | yes | |
| disabled | yes, no | no | disabled | `IFF_UP` | MVP | flap | Affects this VLAN and what is stacked on it |
| vlan-id | int, 1-4094 | required | vlan-id | `IFLA_VLAN_ID`, `ip link add type vlan id` | MVP | recreate | `vlan_changelink` cannot change it. The kernel also accepts 0. Flintwall does not, as VID 0 means priority-tagged. |
| protocol | 802.1Q, 802.1ad | 802.1Q | use-service-tag | `IFLA_VLAN_PROTOCOL`, `ip link add type vlan protocol` | MVP | recreate | Set at creation only. Known-as form is a yes or no flag, where yes means 802.1ad. |
| parent | interface name | required | interface | `IFLA_LINK` | MVP | recreate | Fixed at creation. Must be Ethernet-type. Must have a row that brings it up: a port needs an `/interface/ethernet` row, or a bond, bridge or VLAN row stands for it. With none the commit is refused, E-VLAN-NOROW, for 802.1Q and 802.1ad alike, as the kernel won't raise a VLAN over a link that is down (A-3892). |
| mtu | int, 68 to parent MTU | 1500 | mtu | `IFLA_MTU` | MVP | yes | Does not touch the parent. Over-limit returns `-ERANGE`. Always written explicitly, because the kernel otherwise inherits the parent's MTU. |
| loose-binding | yes, no | no | - | `IFLA_VLAN_FLAGS` `VLAN_FLAG_LOOSE_BINDING`, `ip link add type vlan loose_binding` | MVP | yes | With yes, the VLAN state is not bound to the parent state |
| reorder-hdr | yes, no | yes | - | `IFLA_VLAN_FLAGS` `VLAN_FLAG_REORDER_HDR`, `ip link add type vlan reorder_hdr` | MVP | yes | Kernel default is on. With on, the tag is inserted only just before the physical device. |
| mac-address | MAC, unicast | parent's MAC | - | `IFLA_ADDRESS` | MVP | yes | Adds a unicast filter on the parent while up. No parent reset. |
| mvrp | yes, no | no | mvrp | `IFLA_VLAN_FLAGS` `VLAN_FLAG_MVRP`, `ip link add type vlan mvrp` | MVP | yes | Join or leave is sent at once if running. Alpine builds `CONFIG_VLAN_8021Q_MVRP=y`, and T-SET-1 captures the joins, on 802.1Q only |
| bridge-binding | yes, no | no | - | `IFLA_VLAN_FLAGS` `VLAN_FLAG_BRIDGE_BINDING`, `ip link add type vlan bridge_binding` | MVP | yes | VLAN on a bridge: link state tracks the bridge ports in that VLAN |
| ingress-qos-map | list of `FROM:TO`, PCP 0-7 to internal priority | empty | - | `IFLA_VLAN_INGRESS_QOS`, `ip link add type vlan ingress-qos-map` | MVP | yes | |
| egress-qos-map | list of `FROM:TO`, internal priority to PCP 0-7 | empty | - | `IFLA_VLAN_EGRESS_QOS`, `ip link add type vlan egress-qos-map` | MVP | yes | |
| arp | no, yes, proxy-arp, local-proxy-arp | yes | arp | `ip link set arp`, `net.ipv4.conf.<if>.proxy_arp`, `net.ipv4.conf.<if>.proxy_arp_pvlan` | MVP | yes | As on ethernet, and `local-proxy-arp` is read back the same way |
| arp-timeout | `auto` or duration | auto | arp-timeout | `net.ipv4.neigh.<if>.base_reachable_time_ms`, and the IPv6 one | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| running | `IFF_RUNNING`, `IFLA_OPERSTATE` | running | MVP | Follows the parent through `vlan_device_event`, unless bridge-binding applies |
| actual-mtu | `IFLA_MTU` | mtu | MVP | The kernel lowers it if the parent shrinks below it |
| l2mtu | `IFLA_MTU` | l2mtu | MVP | Same as `mtu` on Linux |
| mac-address | `IFLA_ADDRESS` | mac-address | MVP | |
| held-down | the parent's row | - | MVP | Why an enabled VLAN is down: the interface it is stacked on is disabled, and the kernel does not raise a VLAN over a down link. Empty when not held, and always empty with `loose-binding` |
| counters | `rtnl_link_stats64` | see `/interface` | MVP | |
| egress and ingress map state | `ip -d link show` | - | Later | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| reset-counters | Stores a baseline, see `/interface` | MVP |

### Validation
- Error: `mtu` above the parent's effective MTU.
- Error: duplicate `protocol` and `vlan-id` on one parent. The kernel returns `-EEXIST`.
- Error: `vlan-id` outside 1-4094.
- Error: `parent` that is a bond member. Stack the VLAN on the bond.
- Error: `parent` that is not Ethernet-type or is VLAN-challenged. The kernel returns `-EOPNOTSUPP`.
- Warning: changing `vlan-id`, `protocol` or `parent` recreates the interface. The preview must list its addresses, routes, sessions and rules, and identity is restored by name.
- Warning: `mvrp` with `protocol=802.1ad`, which has no effect: the kernel only registers 802.1Q VLANs, and T-SET-1 shows no join is sent (W-VLAN-MVRP).
- Warning: VLAN 1 or an ID the peer treats as native, where tagging may not behave as intended.
- Warning: an enabled VLAN whose parent, or a VLAN the parent is stacked on, is disabled, without `loose-binding`. The kernel does not raise a VLAN over a down link, so the VLAN is left down, the commit stands, and status `held-down` says why (W-VLAN-PARENT-DOWN, A-3946). Disabling a trunk port needs no VLAN disabled first.
- Error E-VLAN-NOROW is not raised for a VLAN that is itself disabled, and when an Ethernet row has that `default-name` under another `name` it says so ("the port is called X here").

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| l3-hw-offloading | Router platforms | Switch-chip feature, and target hardware has no switch chip |
| loop-protect, loop-protect-send-interval, loop-protect-disable-time, loop-protect-status | Router platforms | No Linux backend, as on ethernet |
| arp `reply-only` | Router platforms | No single Linux knob, as on ethernet |
| gvrp | `IFLA_VLAN_FLAGS` `VLAN_FLAG_GVRP`, `ip link add type vlan gvrp` | Alpine's kernel is built without `CONFIG_VLAN_8021Q_GVRP`. Measured on 6.18.60: it takes the flag and shows it, and sends nothing, where MVRP on the same VLAN sends its joins at once. GVRP is the older protocol, which MVRP replaced (A-191) |

## /interface/bridge

A software bridge. Layer 2 forwarding only, with VLAN filtering available.

**Backend:** kernel `bridge`, rtnetlink `type bridge` (`IFLA_BR_*`). `protocol-mode=stp` uses the kernel's own STP. `rstp` and `mstp` need a userspace daemon, see below.

### Spanning tree backends

The kernel's built-in spanning tree is treated as plain STP, since the kernel bridge doc points to a userspace daemon for MSTP and does not state RSTP support directly (unverified). On `stp_state` on, it calls a helper (`/sbin/bridge-stp` per the kernel bridge doc) so a daemon such as mstpd can take over, and if the helper fails it falls back to kernel STP. RSTP and MSTP therefore need mstpd. Its package was not found for Alpine edge in a package search (2026-11-04), and the platform daemon list in the README does not include it. `rstp` and `mstp` stay `Later` until someone decides to package it.

`IFLA_BR_STP_MODE` is in `master` but may not be in the Alpine kernel. Rely on the helper unless the kernel is confirmed newer.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, 1-15 chars | required | name | `IFLA_IFNAME` | MVP | yes | |
| comment | string | empty | comment | Control plane, mirrored to `ip link set alias` | MVP | yes | |
| disabled | yes, no | no | disabled | `IFF_UP` | MVP | flap | Stops forwarding on all ports |
| mtu | `auto` or int, 68-65535 (upper limit unverified) | auto | mtu | `IFLA_MTU` | MVP | yes | `auto` tracks the smallest port. Setting a value stops the tracking (`BROPT_MTU_SET_BY_USER`), and ports are not changed. Put back to auto, it is not written: the kernel keeps the old value until the interface is next made again (W-IF-AUTO). |
| auto-mac | yes, no | yes | auto-mac | Control plane | MVP | yes | Left alone, the kernel may change the bridge MAC as ports come and go. To keep identity stable, a Flintwall design choice: with yes, an address is generated once from the row's permanent id, written at creation and kept (A-29). |
| admin-mac | MAC, unicast | none | admin-mac | `IFLA_ADDRESS` | MVP | yes | Used when `auto-mac=no`. No down check was found, the live claim is (unverified). |
| protocol-mode | none, stp, rstp, mstp | none | protocol-mode | `IFLA_BR_STP_STATE`, `mstpctl setforcevers` | MVP | recreate | MVP covers none and stp. rstp and mstp are Later. Ports re-enter listening and learning, so forwarding stops for up to twice the forward delay. |
| forward-delay | duration, 2s-30s | 15s | forward-delay | `IFLA_BR_FORWARD_DELAY`, `mstpctl setfdelay` | MVP | yes | The kernel only enforces the range with STP on. It clamps on STP start. |
| hello-time | duration, 1s-10s | 2s | - | `IFLA_BR_HELLO_TIME`, `mstpctl sethello` | MVP | yes | |
| max-message-age | duration, 6s-40s | 20s | max-message-age | `IFLA_BR_MAX_AGE`, `mstpctl setmaxage` | MVP | yes | |
| priority | int, 0-65535 | 32768 | priority | `IFLA_BR_PRIORITY`, `mstpctl settreeprio` | MVP | flap | Roles are re-evaluated at once when STP is on, otherwise no effect. Default value is from the STP section of the kernel doc, which calls it standard. |
| ageing-time | duration, 0 or more | 5m | ageing-time | `IFLA_BR_AGEING_TIME`, `mstpctl setageing` | MVP | yes | 0 means entries never age. A value that shortens ageing triggers GC at once. |
| vlan-filtering | yes, no | no | vlan-filtering | `IFLA_BR_VLAN_FILTERING` | MVP | flap | Forwarding starts to depend on VLAN membership at once. Apply the VLAN table first. |
| pvid | int, 1-4094 | 1 | pvid | `bridge vlan add dev <br> vid <n> pvid untagged self` | MVP | yes | VLAN of the bridge's own CPU-facing port. Flintwall sets `IFLA_BR_VLAN_DEFAULT_PVID=0` so no port joins a VLAN implicitly, and programs every port explicitly. |
| igmp-snooping | yes, no | no | igmp-snooping | `IFLA_BR_MCAST_SNOOPING` | MVP | yes | Kernel default is on. Flintwall writes off, because snooping without a querier can stop multicast after the membership timeout. |
| frame-types | admit-all, admit-only-vlan-tagged | admit-all | frame-types | Presence or absence of a PVID on the bridge device | MVP | yes | Mapping is a design choice. See Omitted for the third value. |
| ether-type | 0x8100, 0x88a8 | 0x8100 | ether-type | `IFLA_BR_VLAN_PROTOCOL` | MVP | flap | Frames of the old type stop matching at once |
| group-fwd-mask | int, 0-65535, a bitmask | 0 | forward-reserved-addresses | `IFLA_BR_GROUP_FWD_MASK` | MVP | yes | The kernel rejects STP, pause and LACP bits (`BR_GROUPFWD_RESTRICTED`) |
| no-linklocal-learn | yes, no | no | - | `IFLA_BR_MULTI_BOOLOPT` `BR_BOOLOPT_NO_LL_LEARN`, `ip link add type bridge no_linklocal_learn` | MVP | yes | |
| max-learned-entries | `unlimited` or int | unlimited | max-learned-entries | `IFLA_BR_FDB_MAX_LEARNED` | MVP | yes | Kernel 0 is unlimited. In 6.18, as T-SET-1 measured |
| multicast-querier | yes, no | no | multicast-querier | `IFLA_BR_MCAST_QUERIER` | MVP | yes | |
| querier-uses-bridge-address | yes, no | no | querier-uses-bridge-address | `IFLA_BR_MCAST_QUERY_USE_IFADDR` | MVP | yes | |
| multicast-router | no, temporary-query, permanent | temporary-query | multicast-router | `IFLA_BR_MCAST_ROUTER` | MVP | yes | Kernel values 0, 1, 2 |
| igmp-version | 2, 3 | 2 | igmp-version | `IFLA_BR_MCAST_IGMP_VERSION` | MVP | yes | |
| mld-version | 1, 2 | 1 | mld-version | `IFLA_BR_MCAST_MLD_VERSION` | MVP | yes | |
| last-member-query-count | int | 2 | last-member-query-count | `IFLA_BR_MCAST_LAST_MEMBER_CNT` | MVP | yes | |
| last-member-interval | duration | 1s | last-member-interval | `IFLA_BR_MCAST_LAST_MEMBER_INTVL` | MVP | yes | |
| membership-interval | duration | 4m20s | membership-interval | `IFLA_BR_MCAST_MEMBERSHIP_INTVL` | MVP | yes | |
| querier-interval | duration | 4m15s | querier-interval | `IFLA_BR_MCAST_QUERIER_INTVL` | MVP | yes | |
| query-interval | duration, 1s or more | 2m5s | query-interval | `IFLA_BR_MCAST_QUERY_INTVL` | MVP | yes | |
| query-response-interval | duration | 10s | query-response-interval | `IFLA_BR_MCAST_QUERY_RESPONSE_INTVL` | MVP | yes | |
| startup-query-count | int | 2 | startup-query-count | `IFLA_BR_MCAST_STARTUP_QUERY_CNT` | MVP | yes | |
| startup-query-interval | duration, 1s or more | 31s250ms | startup-query-interval | `IFLA_BR_MCAST_STARTUP_QUERY_INTVL` | MVP | yes | |
| mcast-hash-max | int | 4096 | - | `IFLA_BR_MCAST_HASH_MAX` | MVP | yes | A limit on groups, not a table size, since the table resizes itself: 6.18.60 takes 1000, as T-SET-1 measured, so there's no power of 2 to check (A-191) |
| mcast-vlan-snooping | yes, no | no | - | `IFLA_BR_MULTI_BOOLOPT` `BR_BOOLOPT_MCAST_VLAN_SNOOPING`, `ip link add type bridge mcast_vlan_snooping` | MVP | yes | Per-VLAN snooping, see `/interface/bridge/vlan` |
| vlan-stats | yes, no | no | - | `IFLA_BR_VLAN_STATS_ENABLED` | MVP | yes | |
| vlan-stats-per-port | yes, no | no | - | `IFLA_BR_VLAN_STATS_PER_PORT` | MVP | yes | The kernel takes it only while no port has a VLAN, and says resource busy otherwise, as measured on 6.18.60 |
| mcast-stats | yes, no | no | - | `IFLA_BR_MCAST_STATS_ENABLED` | MVP | yes | |
| transmit-hold-count | int, 1-10 | 6 | transmit-hold-count | `mstpctl settxholdcount` | Later | yes | Needs the RSTP daemon. The kernel has no such knob. |
| max-hops | int, 6-40 | 20 | max-hops | `mstpctl setmaxhops` | Later | yes | MSTP only |
| region-name | string | empty | region-name | Not found in mstpctl(8), backend (unverified) | Later | restart | MSTP only |
| region-revision | int, 0-65535 | 0 | region-revision | Not found in mstpctl(8), backend (unverified) | Later | restart | MSTP only |
| arp | no, yes, proxy-arp, local-proxy-arp | yes | arp | `ip link set arp`, `net.ipv4.conf.<if>.proxy_arp`, `net.ipv4.conf.<if>.proxy_arp_pvlan` | MVP | yes | As on ethernet, and `local-proxy-arp` is read back the same way |
| arp-timeout | `auto` or duration | auto | arp-timeout | `net.ipv4.neigh.<if>.base_reachable_time_ms`, and the IPv6 one | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| running | `IFF_RUNNING`, `IFLA_OPERSTATE` | running | MVP | |
| actual-mtu | `IFLA_MTU` | actual-mtu | MVP | |
| l2mtu | `IFLA_MTU` | l2mtu | MVP | Same as `mtu` on Linux |
| mac-address | `IFLA_ADDRESS` | mac-address | MVP | |
| bridge-id | `IFLA_BR_BRIDGE_ID` | bridge-id | MVP | |
| root-bridge-id | `IFLA_BR_ROOT_ID` | root-bridge-id | MVP | |
| root-bridge | Derived, bridge-id equals root-bridge-id | root-bridge | MVP | |
| root-port | `IFLA_BR_ROOT_PORT` | root-port | MVP | |
| root-path-cost | `IFLA_BR_ROOT_PATH_COST` | root-path-cost | MVP | |
| topology-change | `IFLA_BR_TOPOLOGY_CHANGE`, `IFLA_BR_TOPOLOGY_CHANGE_DETECTED` | - | MVP | |
| port-count | Count of ports with `IFLA_MASTER` set to this bridge | port-count | MVP | |
| igmp-querier | `IFLA_BR_MCAST_QUERIER_STATE` | igmp-querier, mld-querier | Later | |
| learned-entries | `IFLA_BR_FDB_N_LEARNED` | - | Later | New in recent kernels |
| regional-root-bridge-id, mst-config-digest | mstpd | regional-root-bridge-id, mst-config-digest | Later | MSTP only, field source (unverified) |

### Actions
| Action | What it does | Tier |
|---|---|---|
| monitor | Live view of the status fields | MVP |
| fdb-flush | `IFLA_BR_FDB_FLUSH`, clears learned entries and causes brief flooding | Later |

### Validation
- **W-IF-AUTO:** `mtu` is put back to `auto` (or unset) after it had a value. Nothing is written for it, so the kernel keeps the old value until the interface is next made again. `mtu is back to auto, and the kernel keeps the old value until the interface is next made again. Disable and enable it to do that now, which drops its traffic for a moment`
- Warning: `protocol-mode=none` with two or more ports, since a cabling loop will not be caught.
- Error: `forward-delay`, `hello-time` or `max-message-age` out of range while STP is on.
- Error: `2 x (forward-delay - 1s) < max-message-age`, or `max-message-age < 2 x (hello-time + 1s)`. This is the standard STP timer relation, and is (unverified) as a kernel check, so Flintwall enforces it itself.
- Warning: `protocol-mode=stp` with a value of `priority` that is not a multiple of 4096, which standard peers may not accept.
- Error: `protocol-mode` of `rstp` or `mstp` while no daemon is packaged.
- Error: `transmit-hold-count`, `max-hops` or a region setting used with a mode that does not read it.
- Error: `vlan-filtering=yes` with a port that has no VLAN entry and no `pvid`. It would silently carry nothing.
- Warning: `igmp-snooping=yes` with no querier on the segment and `multicast-querier=no`.
- Warning: bridge `mtu` above the smallest port MTU, since larger frames are dropped at the port.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| ether-type `0x9100` | Router platforms | The kernel only accepts `eth_type_vlan` values, 0x8100 and 0x88a8 |
| ingress-filtering | Router platforms | With VLAN filtering on, Linux forwards on MAC and VLAN together. No separate off switch was found. The always-on behaviour is (unverified). |
| frame-types `admit-only-untagged-and-priority-tagged` | Router platforms | No bridge knob. It would need a drop rule in the bridge firewall path. Revisit with firewall.md. |
| fast-forward, allow-fast-path, bridge-fast-path-*, bridge-fast-forward-* | Router platforms | Internal fast path. Linux has no equivalent setting, and flow offload is in firewall.md. |
| port-cost-mode | Router platforms | The kernel uses one cost table by link speed, with a maximum of 65535 |
| dhcp-snooping, dhcpv6-snooping, add-dhcp-option82, dhcp-agent-*, dhcpv6-agent-* | Router platforms | No kernel bridge support. Not a firewall-appliance need. |
| ra-guard | Router platforms | No kernel bridge support. An nftables rule does the same job. |
| mvrp, msrp | Router platforms | No kernel bridge implementation |
| mlag-peer-port, mlag-priority, mlag-heartbeat | Router platforms | Multi-chassis, needs switch hardware and a peer protocol |
| use-ip-firewall, use-ip-firewall-for-vlan, use-ip-firewall-for-pppoe | Router platforms | Map to `br_netfilter`, which the kernel doc calls legacy and scheduled for removal, and advises nftables instead |
| nf-call-iptables, nf-call-ip6tables, nf-call-arptables | `IFLA_BR_NF_CALL_*` | Same reason. Flintwall uses nftables. |
| group-address | `IFLA_BR_GROUP_ADDR` | Non-standard STP group address |
| mcast-hash-elasticity | `IFLA_BR_MCAST_HASH_ELASTICITY` | Deprecated, the kernel only logs a warning |
| mst-enable, per-VLAN MST instances | `BR_BOOLOPT_MST_ENABLE`, `msti` | Needs a daemon and more design. Follows `mstp`. |
| /interface/bridge/msti | Router platforms | Same reason |
| /interface/bridge/host, /interface/bridge/mdb, static FDB and MDB entries | Router platforms, `bridge fdb`, `bridge mdb` | Not in the agreed path tree. Listed under Open questions, as an operator will want to read the FDB. |
| /interface/bridge/filter, /interface/bridge/nat | Router platforms | Bridge filtering belongs in firewall.md, if anywhere |
| /interface/bridge/calea | Router platforms | Lawful intercept is out of scope |
| FDB VXLAN fields (`src_vni`, `dst`, `vni`, `via`, `nhid`) | `bridge fdb` | VXLAN-specific, belongs to interfaces-vpn-ppp.md if needed |
| hwmode | `bridge link set` | NIC embedded switch mode, target NICs have none in use |

## /interface/bridge/port

Membership of one interface in a bridge. An entry sets the port's `IFLA_MASTER`.

**Backend:** rtnetlink `IFLA_MASTER` and `IFLA_BRPORT_*`, the `bridge link set` command, and mstpctl for RSTP-only fields.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| interface | interface name | required | interface | `IFLA_MASTER` on the port | MVP | flap | No admin-down needed for a bridge (`br_add_if` has no such check). An IP address on the port stops working. With STP on, the port waits out the forward delay. |
| bridge | bridge name | required | bridge | `IFLA_MASTER` on the port | MVP | flap | |
| comment | string | empty | comment | Control plane | MVP | yes | |
| disabled | yes, no | no | disabled | Clears `IFLA_MASTER` | MVP | flap | |
| pvid | int, 1-4094 | 1 | pvid | `bridge vlan add dev <port> vid <n> pvid untagged`, `BRIDGE_VLAN_INFO_PVID` | MVP | yes | Only used with `vlan-filtering=yes` |
| frame-types | admit-all, admit-only-vlan-tagged | admit-all | frame-types | Presence or absence of `BRIDGE_VLAN_INFO_PVID` | MVP | yes | Mapping is a design choice. Without a PVID, untagged frames have no VLAN. |
| path-cost | `auto` or int, 1-65535 | auto | path-cost | `IFLA_BRPORT_COST`, `bridge link set cost`, `mstpctl setportpathcost` | MVP | flap | Roles are re-evaluated at once with STP on, otherwise no effect. `auto` uses the kernel table by speed (`port_cost`). Put back to auto, it is not written: the kernel keeps the old value until the interface is next made again (W-IF-AUTO). |
| priority | int, 0-240, step 16 | 128 | priority | `IFLA_BRPORT_PRIORITY` set to value divided by 4, `mstpctl settreeportprio` | MVP | flap | ip-link(8) gives 0-63 and the kernel limit is `0xffff >> BR_PORT_BITS`. bridge(8) and the kernel doc say 0-255. Mapping 128 to the kernel default of 32 is a design choice, read back from a running kernel in T-APPLY-4. |
| learn | yes, no | yes | learn | `IFLA_BRPORT_LEARNING`, `bridge link set learning` | MVP | yes | |
| unknown-unicast-flood | yes, no | yes | unknown-unicast-flood | `IFLA_BRPORT_UNICAST_FLOOD`, `bridge link set flood` | MVP | yes | |
| unknown-multicast-flood | yes, no | yes | unknown-multicast-flood | `IFLA_BRPORT_MCAST_FLOOD`, `bridge link set mcast_flood` | MVP | yes | |
| broadcast-flood | yes, no | yes | broadcast-flood | `IFLA_BRPORT_BCAST_FLOOD`, `bridge link set bcast_flood` | MVP | yes | |
| hairpin | yes, no | no (unverified) | - | `IFLA_BRPORT_MODE`, `bridge link set hairpin` | MVP | yes | |
| bpdu-guard | yes, no | no | bpdu-guard | `IFLA_BRPORT_GUARD`, `bridge link set guard`, `mstpctl setbpduguard` | MVP | yes | A received BPDU disables the port |
| edge | auto, yes, no | auto | edge | `mstpctl setportadminedge`, `mstpctl setportautoedge` | Later | flap | RSTP daemon only. Kernel STP has no edge port. The values `yes-discover` and `no-discover` have no separate backend. |
| point-to-point | auto, yes, no | auto | point-to-point | `mstpctl setportp2p` | Later | flap | RSTP daemon only |
| restricted-role | yes, no | no | restricted-role | `IFLA_BRPORT_PROTECT`, `bridge link set root_block`, `mstpctl setportrestrrole` | Later | flap | |
| restricted-tcn | yes, no | no | restricted-tcn | `mstpctl setportrestrtcn` | Later | flap | RSTP daemon only |
| bpdu-filter | yes, no | no | - | `mstpctl setportbpdufilter` | Later | flap | RSTP daemon only |
| network-port | yes, no | no | - | `mstpctl setportnetwork` | Later | flap | RSTP daemon only |
| fast-leave | yes, no | no | fast-leave | `IFLA_BRPORT_FAST_LEAVE`, `bridge link set fastleave` | MVP | yes | |
| multicast-router | no, temporary-query, permanent | temporary-query | multicast-router | `IFLA_BRPORT_MULTICAST_ROUTER`, `bridge link set mcast_router` | MVP | yes | Kernel values 0-2 |
| mcast-to-unicast | yes, no | no | - | `IFLA_BRPORT_MCAST_TO_UCAST`, `bridge link set mcast_to_unicast` | MVP | yes | |
| mcast-max-groups | int, 0 means no limit | 0 | - | `IFLA_BRPORT_MCAST_MAX_GROUPS`, `bridge link set mcast_max_groups` | MVP | yes | |
| isolated | yes, no | no | - | `IFLA_BRPORT_ISOLATED`, `bridge link set isolated` | MVP | yes | Isolated ports can only reach non-isolated ports |
| proxy-arp | yes, no | no | - | `IFLA_BRPORT_PROXYARP`, `ip link set type bridge_slave proxy_arp` | MVP | yes | ip-link(8) says `flood` needs proxy ARP off |
| neigh-suppress | yes, no | no | - | `IFLA_BRPORT_NEIGH_SUPPRESS`, `bridge link set neigh_suppress` | MVP | yes | |
| locked | yes, no | no | - | `IFLA_BRPORT_LOCKED`, `bridge link set locked` | MVP | yes | Used with 802.1X |
| mab | yes, no | no | - | `IFLA_BRPORT_MAB`, `bridge link set mab` | MVP | yes | The kernel requires `locked` and `learning` on |
| backup-port | interface name | none | - | `IFLA_BRPORT_BACKUP_PORT`, `bridge link set backup_port` | MVP | yes | |
| group-fwd-mask | int, 0-65535, a bitmask | 0 | - | `IFLA_BRPORT_GROUP_FWD_MASK`, `ip link set type bridge_slave group_fwd_mask` | MVP | yes | The kernel rejects the pause bit |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| status | `IFLA_MASTER` and port operstate | status | MVP | inactive, in-bridge |
| state | `IFLA_BRPORT_STATE` | forwarding, learning | MVP | disabled, listening, learning, forwarding, blocking |
| port-id | `IFLA_BRPORT_ID` | port-id | MVP | |
| port-number | `IFLA_BRPORT_NO` | - | Later | |
| actual-path-cost | `IFLA_BRPORT_COST` | actual-path-cost | MVP | |
| designated-bridge-id | `IFLA_BRPORT_BRIDGE_ID` | designated-bridge-id | Later | |
| designated-cost | `IFLA_BRPORT_DESIGNATED_COST` | designated-cost | Later | |
| designated-port-id | `IFLA_BRPORT_DESIGNATED_PORT` | designated-port-id | Later | |
| role | mstpd for RSTP. Kernel exposes state only, so a role is derived for STP. | role | Later | |
| rx-bpdu, tx-bpdu | `bridge_stp_xstats` `rx_bpdu`, `tx_bpdu`, `BRIDGE_XSTATS_STP` | rx-bpdu, tx-bpdu | Later | |
| rx-tcn, tx-tcn | `bridge_stp_xstats` `rx_tcn`, `tx_tcn` | rx-tc, tx-tc | Later | |
| forward-transitions, discard-transitions | `bridge_stp_xstats` `transition_fwd`, `transition_blk` | forward-transitions, discard-transitions | Later | Field mapping is a close match, not an exact one |
| edge-port, point-to-point-port, sending-rstp | mstpd | edge-port, point-to-point-port, sending-rstp | Later | Source field names (unverified) |
| multicast-router-active | `IFLA_BRPORT_MULTICAST_ROUTER` | multicast-router | Later | |
| mcast-groups | `IFLA_BRPORT_MCAST_N_GROUPS` | - | Later | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| monitor | Live view of the status fields | MVP |
| fdb-flush | `IFLA_BRPORT_FLUSH`, clears learned entries on this port | Later |

### Validation
- **W-IF-AUTO:** `path-cost` is put back to `auto` (or unset) after it had a value. Nothing is written for it, so the kernel keeps the old value until the interface is next made again. `path-cost is back to auto, and the kernel keeps the old value until the interface is next made again. Disable and enable it to do that now, which drops its traffic for a moment`
- Error: the interface is a bridge. The kernel returns `-ELOOP`.
- Error: the interface is a loopback device, is not Ethernet-type, or lacks a valid MAC. The kernel returns `-EINVAL`.
- Error: the interface already has a master, such as a bond member. The kernel returns `-EBUSY`.
- Warning: the interface has an IP address, which stops working once it is a port. Move the address to the bridge.
- Warning: the port carries the commit's management session.
- Error: `priority` that is not a multiple of 16.
- Error: `path-cost` above 65535. The longer cost range is not available on the kernel bridge.
- Error: `mab=yes` without `locked=yes` and `learn=yes`.
- Error: `edge`, `point-to-point`, `restricted-tcn`, `bpdu-filter` or `network-port` set away from default without an RSTP daemon.
- Warning: `proxy-arp=yes` with `unknown-unicast-flood=yes`, per ip-link(8).
- Warning: `unknown-unicast-flood=no` on the only path to a host, which can blackhole that host until it is learned.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| hw, auto-isolate | Router platforms | Switch-chip offload. Target hardware has no switch chip. |
| horizon | Router platforms | Split-horizon groups with no direct kernel equivalent. `isolated` covers the simple case. |
| tag-stacking | Router platforms | No kernel bridge knob |
| ingress-filtering | Router platforms | As on the bridge, no separate off switch found |
| frame-types `admit-only-untagged-and-priority-tagged` | Router platforms | No kernel knob, as on the bridge |
| trusted, trusted-dhcpv6, trusted-ra | Router platforms | Depend on DHCP snooping and RA guard, which are omitted |
| mvrp-registrar-state, mvrp-applicant-state | Router platforms | No kernel bridge MVRP |
| internal-path-cost, per-instance priority | Router platforms, `mstpctl settreeportprio` | Belong with MSTP, and follow `mstp` |
| learn `auto` | Router platforms | Linux learning is on or off |
| state write | `bridge link set state` | Port state belongs to the STP engine. The kernel returns `-EBUSY` with kernel STP on. |
| learning_sync | `bridge link set` | For devices with a hardware FDB |
| proxy_arp_wifi | `ip link set type bridge_slave` | Wireless is omitted |
| vlan_tunnel, neigh_vlan_suppress, neigh_forward_grat, backup_nhid, nobackup_port | `bridge link set` | For VXLAN and EVPN fabrics, not in scope for this appliance |
| mcast_eht_hosts_limit | `IFLA_BRPORT_MCAST_EHT_HOSTS_LIMIT` | IGMPv3 tuning with no requirement yet |
| mrp_ring_open, mrp_in_open | `IFLA_BRPORT_MRP_*` | Industrial ring protocol, out of scope |

## /interface/bridge/vlan

VLAN table of a VLAN-filtering bridge: which ports carry which VLANs, tagged or untagged.

**Backend:** `bridge vlan add`, rtnetlink `IFLA_AF_SPEC` with `BRIDGE_VLAN_INFO_*` flags. The bridge device itself needs `self`.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| bridge | bridge name | required | bridge | `bridge vlan add dev` | MVP | yes | |
| vlan-ids | list or ranges, 1-4094 | required | vlan-ids | `bridge vlan add vid` | MVP | yes | Adding is harmless. Removing a VID ends that VLAN's traffic on its ports. |
| tagged | list of ports, may include the bridge | empty | tagged | `bridge vlan add dev <port> vid <n>`, `self` for the bridge | MVP | yes | |
| untagged | list of ports, may include the bridge | empty | untagged | `bridge vlan add dev <port> vid <n> untagged`, `BRIDGE_VLAN_INFO_UNTAGGED` | MVP | yes | |
| comment | string | empty | comment | Control plane | MVP | yes | |
| disabled | yes, no | no | disabled | Removes the entries | MVP | yes | Ends that VLAN's traffic on its ports |
| msti | int | none | - | `bridge vlan global set msti` | Later | yes | Needs MST mode |
| mcast-snooping | yes, no | no | - | `bridge vlan global set mcast_snooping`, `BRIDGE_VLANDB_GOPTS_MCAST_SNOOPING` | MVP | yes | Needs `mcast-vlan-snooping`. Kernel default is on. Flintwall writes off, as on the bridge. |
| mcast-querier | yes, no | no | - | `bridge vlan global set mcast_querier`, `BRIDGE_VLANDB_GOPTS_MCAST_QUERIER` | MVP | yes | Needs `mcast-vlan-snooping` |
| mcast-igmp-version | 2, 3 | 2 | - | `bridge vlan global set mcast_igmp_version` | MVP | yes | |
| mcast-mld-version | 1, 2 | 1 | - | `bridge vlan global set mcast_mld_version` | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| current-tagged | `bridge vlan show` | current-tagged | MVP | Membership as the kernel holds it |
| current-untagged | `bridge vlan show`, `BRIDGE_VLAN_INFO_UNTAGGED` | current-untagged | MVP | |
| pvid-ports | `bridge vlan show`, `BRIDGE_VLAN_INFO_PVID` | - | MVP | |
| vlan-counters | `BRIDGE_XSTATS_VLAN` | - | Later | Needs `vlan-stats` |

### Actions
| Action | What it does | Tier |
|---|---|---|
| None | | |

### Validation
- Error: a port is both `tagged` and `untagged` for one VID.
- Error: a port in `tagged` or `untagged` is not a port of this bridge, and is not the bridge itself.
- Warning: a port is `untagged` in more than one VID. The kernel allows it, but it is usually a mistake.
- Warning: a port's `pvid` has no matching `untagged` entry here. Flintwall creates it, and the preview shows that it did.
- Warning: the table is set while `vlan-filtering=no`, so it has no effect until enabled.
- Warning: removing the VLAN that carries the commit's management session.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| mvrp-forbidden | Router platforms | No kernel bridge MVRP |
| tunnel_info | `bridge vlan add` | VXLAN-specific |
| Remaining per-VLAN multicast timers | `bridge vlan global set` | Add with a real requirement for per-VLAN tuning |

## /interface/bond

A bond of Ethernet-type ports, in any of the kernel's modes: 802.3ad (LACP), active-backup, balance-xor, balance-rr, broadcast, balance-tlb and balance-alb. All of them are first-release, with both link monitoring methods.

**Backend:** kernel `bonding`, rtnetlink `type bond` (`IFLA_BOND_*`). Create devices explicitly rather than through the `max_bonds` module parameter. `/proc/net/bonding/<bond>` is the human-readable status.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, 1-15 chars | required | name | `IFLA_IFNAME` | MVP | yes | |
| comment | string | empty | comment | Control plane, mirrored to `ip link set alias` | MVP | yes | |
| disabled | yes, no | no | disabled | `IFF_UP` | MVP | flap | Closes the bond and takes down everything stacked on it. Members stay in it |
| mode | balance-rr, active-backup, balance-xor, broadcast, 802.3ad, balance-tlb, balance-alb | required | mode | `IFLA_BOND_MODE` | MVP | recreate | Kernel needs the bond down and with no members. All members are released and re-added, and what the down deletes is put back by the same commit (see the preview text below). Kernel default is balance-rr, which Flintwall does not assume. |
| slaves | list of Ethernet-type interfaces, 1 or more | required | slaves | `IFLA_MASTER` on each member | MVP | flap | Each added port must be down first (`-EPERM`), so it flaps. The kernel sets its MTU and MAC to the bond's, then opens it. Removal restores them. Other members keep running. |
| mtu | int, 68 to the smallest member maximum | 1500 | mtu | `IFLA_MTU` | MVP | flap | `bond_change_mtu` calls `dev_set_mtu` on every member in turn, and each resets on igb and e1000e. Rolls back on failure. |
| mac-address | MAC, unicast | first member's MAC | forced-mac-address | `IFLA_ADDRESS` | MVP | flap | Applied to every member with no down check. No-op with `fail-over-mac` in active-backup. Whether a partner renegotiates LACP is (unverified), so treated as `flap`. Kills PPPoE sessions on the bond. |
| miimon | duration, ms, 0 is off | 100ms | mii-interval | `IFLA_BOND_MIIMON` | MVP | yes | Mutually exclusive with `arp-interval` |
| link-monitoring | mii, arp, none | mii | link-monitoring | Selects which of `IFLA_BOND_MIIMON` and `IFLA_BOND_ARP_INTERVAL` is non-zero | MVP | yes | |
| up-delay | duration, ms, multiple of miimon | 0 | up-delay | `IFLA_BOND_UPDELAY` | MVP | yes | Rounded down by the kernel. Needs `miimon`. |
| down-delay | duration, ms, multiple of miimon | 0 | down-delay | `IFLA_BOND_DOWNDELAY` | MVP | yes | As above |
| lacp-rate | slow, fast | slow | lacp-rate | `IFLA_BOND_AD_LACP_RATE` | MVP | flap | **Needs the bond down** (`BOND_OPTFLAG_IFDOWN`), so the whole trunk stops. 802.3ad only. slow is 30s, fast is 1s. |
| lacp-mode | active, passive | active | lacp-mode | `IFLA_BOND_AD_LACP_ACTIVE` | MVP | flap | **Needs the bond down.** 802.3ad only. |
| xmit-hash-policy | layer2, layer2+3, layer3+4, encap2+3, encap3+4, vlan+srcmac | layer2 | transmit-hash-policy | `IFLA_BOND_XMIT_HASH_POLICY` | MVP | yes | No down needed. Flows may move between links, so brief reordering is possible. A router talking to one peer MAC puts nearly everything on one link with layer2, so set layer2+3 or layer3+4 on a routed trunk. |
| min-links | int, 0 or more | 0 | min-links | `IFLA_BOND_MIN_LINKS` | MVP | yes | Carrier stays off below this. Kernel doc describes it for 802.3ad. |
| primary | member interface | none | primary | `IFLA_BOND_PRIMARY` | MVP | yes | active-backup, balance-tlb and balance-alb only. May cause a failover. |
| primary-reselect | always, better, failure | always | - | `IFLA_BOND_PRIMARY_RESELECT` | MVP | yes | |
| arp-interval | duration, ms, 0 is off | 0 | arp-interval | `IFLA_BOND_ARP_INTERVAL` | MVP | yes | Not in 802.3ad, balance-tlb or balance-alb. Enabling it disables miimon. |
| arp-ip-targets | list of up to 16 IPv4 addresses | empty | arp-ip-targets | `IFLA_BOND_ARP_IP_TARGET` | MVP | yes | Example: 192.0.2.1 |
| ns-ip6-targets | list of up to 16 IPv6 addresses | empty | - | `IFLA_BOND_NS_IP6_TARGET` | MVP | yes | Example: 2001:db8::1 |
| arp-validate | none, active, backup, all, filter, filter_active, filter_backup | none | - | `IFLA_BOND_ARP_VALIDATE` | MVP | yes | Not in 802.3ad, balance-tlb or balance-alb |
| arp-all-targets | any, all | any | - | `IFLA_BOND_ARP_ALL_TARGETS` | MVP | yes | |
| arp-missed-max | int, 1-255 | 2 | - | `IFLA_BOND_MISSED_MAX` | MVP | yes | Not in 802.3ad, balance-tlb or balance-alb |
| ad-select | stable, bandwidth, count, actor_port_prio | stable | - | `IFLA_BOND_AD_SELECT` | MVP | flap | **Needs the bond down.** `actor_port_prio` is new, Alpine support is (unverified). |
| lacp-user-key | int, 0-1023 | 0 | lacp-user-key | `IFLA_BOND_AD_USER_PORT_KEY` | MVP | flap | **Needs the bond down** |
| lacp-system-id | MAC, unicast | bond MAC | lacp-system-id | `IFLA_BOND_AD_ACTOR_SYSTEM` | MVP | flap | No down flag in the kernel. Partner renegotiation is (unverified), so treated as `flap`. |
| lacp-system-priority | int, 1-65535 | 65535 | lacp-system-priority | `IFLA_BOND_AD_ACTOR_SYS_PRIO` | MVP | flap | As above |
| fail-over-mac | none, active, follow | none | - | `IFLA_BOND_FAIL_OVER_MAC` | MVP | recreate | Bond must have no members, so all are released and re-added |
| all-slaves-active | yes, no | no | - | `IFLA_BOND_ALL_SLAVES_ACTIVE` | MVP | yes | |
| peer-notifications | int, 0-255 | 1 | - | `IFLA_BOND_NUM_PEER_NOTIF` | MVP | yes | Kernel options `num_grat_arp` and `num_unsol_na` |
| peer-notif-delay | duration, ms, 0-300000 | 0 | - | `IFLA_BOND_PEER_NOTIF_DELAY` | MVP | yes | The kernel refuses it without miimon, with `-EPERM`, as it does up-delay and down-delay |
| resend-igmp | int, 0-255 | 1 | - | `IFLA_BOND_RESEND_IGMP` | MVP | yes | |
| lp-interval | int, seconds, 1 or more | 1 | - | `IFLA_BOND_LP_INTERVAL` | MVP | yes | balance-tlb and balance-alb |
| packets-per-slave | int, 0-65535 | 1 | - | `IFLA_BOND_PACKETS_PER_SLAVE` | MVP | yes | balance-rr only. 0 picks randomly. |
| tlb-dynamic-lb | yes, no | yes | - | `IFLA_BOND_TLB_DYNAMIC_LB` | MVP | flap | **Needs the bond down.** balance-tlb and balance-alb only. |
| coupled-control | yes, no | yes | - | `IFLA_BOND_COUPLED_CONTROL` | MVP | flap | **Needs the bond down.** 802.3ad only. In 6.18, as T-SET-1 measured. |
| lacp-strict | yes, no | no | - | `IFLA_BOND_LACP_STRICT` | MVP | yes | 802.3ad only. In `master`. It isn't in `if_link.h` on `linux-lts` 6.18, read on the box, so setting it is refused at commit until a kernel has it (A-31). |
| broadcast-neighbor | yes, no | no | - | `IFLA_BOND_BROADCAST_NEIGH` | MVP | yes | 802.3ad only. In 6.18, as T-SET-1 measured. |
| member-queue-id | list of member=int, one per member | empty, which leaves each at 0 | - | `IFLA_BOND_SLAVE_QUEUE_ID`, `ip link set type bond_slave queue_id` | MVP | yes | |
| member-prio | list of member=int, per member | empty | - | `IFLA_BOND_SLAVE_PRIO`, `ip link set type bond_slave prio` | MVP | yes | active-backup, balance-tlb and balance-alb only |
| member-actor-port-prio | list of member=int, per member | empty | - | `IFLA_BOND_SLAVE_ACTOR_PORT_PRIO` | MVP | yes | 802.3ad only. New, Alpine support is (unverified). |
| arp | no, yes, proxy-arp, local-proxy-arp | yes | arp | `ip link set arp`, `net.ipv4.conf.<if>.proxy_arp`, `net.ipv4.conf.<if>.proxy_arp_pvlan` | MVP | yes | As on ethernet, and `local-proxy-arp` is read back the same way |
| arp-timeout | `auto` or duration | auto | arp-timeout | `net.ipv4.neigh.<if>.base_reachable_time_ms`, and the IPv6 one | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| running | `IFF_RUNNING`, `IFLA_OPERSTATE` | running | MVP | |
| mode | `IFLA_BOND_MODE` | mode | MVP | |
| active-ports | `IFLA_BOND_SLAVE_STATE` per member | active-ports | MVP | |
| inactive-ports | `IFLA_BOND_SLAVE_STATE` per member | inactive-ports | MVP | |
| active-slave | `IFLA_BOND_ACTIVE_SLAVE` | - | MVP | active-backup and similar modes |
| member-link | `IFLA_BOND_SLAVE_MII_STATUS` | - | MVP | |
| member-link-failures | `IFLA_BOND_SLAVE_LINK_FAILURE_COUNT` | - | MVP | |
| member-perm-mac | `IFLA_BOND_SLAVE_PERM_HWADDR` | - | MVP | |
| lacp-aggregator | `IFLA_BOND_AD_INFO_AGGREGATOR`, `IFLA_BOND_AD_INFO_NUM_PORTS` | - | MVP | |
| lacp-actor-key | `IFLA_BOND_AD_INFO_ACTOR_KEY` | key | MVP | |
| lacp-partner-key | `IFLA_BOND_AD_INFO_PARTNER_KEY` | partner-key | MVP | |
| lacp-partner-system-id | `IFLA_BOND_AD_INFO_PARTNER_MAC` | lacp-partner-system-id, partner-sys-id | MVP | All zeroes means no partner, the most common LACP fault |
| member-aggregator | `IFLA_BOND_SLAVE_AD_AGGREGATOR_ID` | - | MVP | A member on a different aggregator is not carrying traffic with the rest |
| member-actor-state | `IFLA_BOND_SLAVE_AD_ACTOR_OPER_PORT_STATE` | flags | MVP | |
| member-partner-state | `IFLA_BOND_SLAVE_AD_PARTNER_OPER_PORT_STATE` | partner-flags | MVP | |
| member-churn-state | `/proc/net/bonding/<bond>`, each member's actor and partner churn state (netlink has no attribute for them) | - | MVP | Read from the member blocks of the file (A-3400) |
| partner-sys-priority | `/proc/net/bonding/<bond>`, the `system priority` line in the partner block of a member of the active aggregator | lacp-system-priority, partner-sys-priority | MVP | Not the bond's own line, which is this box's (A-3400) |

### Actions
| Action | What it does | Tier |
|---|---|---|
| monitor | Live view of bond status | MVP |
| monitor-slaves | Live view of per-member LACP state | MVP |
| set-active-slave | `IFLA_BOND_ACTIVE_SLAVE`, active-backup, balance-tlb and balance-alb only. Fails over at once. | MVP |
| reset-counters | Stores a baseline, see `/interface` | MVP |

### Validation
- Error: a bond member in a firewall zone. The bond is the interface that belongs in a zone, as members carry no IP traffic of their own.
- Error: LACP settings (`lacp-rate`, `lacp-mode`, `ad-select`, `lacp-user-key`, `lacp-system-id`, `lacp-system-priority`, `coupled-control`, `lacp-strict`, `broadcast-neighbor`) with a mode other than 802.3ad.
- Error: `primary` with a mode other than active-backup, balance-tlb or balance-alb, or a `primary` that is not in `slaves`.
- Error: `packets-per-slave` outside balance-rr.
- Error: `tlb-dynamic-lb` outside balance-tlb and balance-alb.
- Error: ARP monitoring settings with 802.3ad, balance-tlb or balance-alb.
- Error: `arp-interval` non-zero with no target, or more than 16 targets.
- Error: `miimon` and `arp-interval` both non-zero. The kernel disables one, so reject this and do not let it happen silently.
- Error: a member that already has a master, belongs to a bridge or another bond, or has VLAN children.
- Error: `mtu` above the `IFLA_MAX_MTU` of any member.
- Error: `min-links` above the member count.
- Warning: a member with its own IP address, or a non-default `mtu` or `mac-address`, as the bond overrides those.
- Warning: `up-delay` or `down-delay` that is not a multiple of `miimon`, since the kernel rounds it down.
- Warning: `up-delay` or `down-delay` with `link-monitoring=arp`, since they need miimon.
- Error: `peer-notif-delay` with `link-monitoring` other than `mii`. The kernel refuses it.
- Warning (W-BOND-MON): `link-monitoring=mii` with `miimon` 0, since nothing watches the links and a dead member stays in use.
- Error (E-BOND-DELAY): `miimon`, `up-delay` or `down-delay` set above 0 with `link-monitoring=none`, since the backend writes miimon 0 and the value would be ignored.
- Error: `mac-address` with `fail-over-mac` on, in active-backup. The kernel does nothing with it.
- Warning: `mode=balance-rr`, which reorders packets across links.
- Warning: `mode=802.3ad` with `xmit-hash-policy=layer2` on a routed trunk.
- Warning: `mode=802.3ad` with members of differing speed or duplex, since they will not aggregate (unverified).
- Warning: `mode=802.3ad` with a single member. It works, but gives no redundancy.
- Preview text: a change to `lacp-rate`, `lacp-mode`, `ad-select`, `lacp-user-key`, `tlb-dynamic-lb` or `coupled-control` takes the whole bond down. A change to `mode` or `fail-over-mac` also releases every member.
- Put back by the same commit: the brief down of any of these changes deletes the routes, nexthops and static neighbours on the bond and on the VLANs stacked on it (6.18.60), and, with `keep-addr-on-down` off, its IPv6 addresses; the kernel also raises those VLANs again, disabled ones too. The commit's plan lists each as made again because of the change, writes them once the bond is up and leaves each VLAN as it was (A-5754).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| mlag-id | Router platforms | Multi-chassis link aggregation, needs a peer protocol and switch hardware |
| use-carrier | Kernel bonding option | Obsolete. The kernel accepts only the value 1. |
| max-bonds, tx-queues module parameters | Kernel bonding module | Devices are created through rtnetlink, not at module load |
| arp `reply-only` | Router platforms | No single Linux knob, as on ethernet |
| disable-running-check | Router platforms | Not a kernel bond option, and carrier comes from the members |

## /interface/loopback

A dummy interface for addresses that must stay up regardless of physical links, such as router IDs and management addresses. Not the kernel's `lo`, which is always present and not managed here.

**Backend:** kernel `dummy`, rtnetlink `type dummy`. Load the module with `numdummies=0`, as its default of 1 creates an unmanaged `dummy0`.

**As a route's source.** An IPv4 address, a GUA and a ULA on one, as /32 and /128, each work as `pref-src` on a route out another interface. The driver sets `IFF_NOARP`, so an IPv6 address skips duplicate address detection and is usable at once, with no `no-dad`. Measured on 6.18.60 in namespaces, from `ip route get` and the source seen on a capture at the far end, with a route without `pref-src` taking the link's own address as the control. A `pref-src` that isn't on the box is refused by the kernel, so the route waits for it, as `/ip/route` or `/ipv6/route` says. A ULA as the source only suits destinations that can route back to it, such as tunnels and other sites.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, 1-15 chars | required | name | `IFLA_IFNAME` | MVP | yes | |
| comment | string | empty | comment | Control plane, mirrored to `ip link set alias` | MVP | yes | |
| disabled | yes, no | no | disabled | `IFF_UP` | MVP | flap | Removes its addresses from service |
| mtu | int, 68-65535 | 1500 | mtu | `IFLA_MTU` | MVP | yes | The driver sets no MTU limits of its own (`min_mtu` and `max_mtu` are 0). Flintwall enforces this range. |
| mac-address | MAC, unicast | generated once, then persisted | mac-address | `IFLA_ADDRESS` | MVP | yes | The driver picks a random MAC on each boot and sets `IFF_LIVE_ADDR_CHANGE`. Flintwall persists it so identity is stable. |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| running | `IFF_RUNNING`, `IFLA_OPERSTATE` | running | MVP | |
| actual-mtu | `IFLA_MTU` | actual-mtu | MVP | |
| mac-address | `IFLA_ADDRESS` | mac-address | MVP | |
| tx-packet, tx-byte | `rtnl_link_stats64` | tx-packet, tx-byte | MVP | The driver reports TX only, and frees every packet it receives |

### Actions
| Action | What it does | Tier |
|---|---|---|
| reset-counters | Stores a baseline, see `/interface` | MVP |

### Validation
- Error: `name` is `lo`.
- Warning: a route that sends traffic out this interface, because the driver discards it.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Kernel `lo` | Linux | Always present, no useful settings for this path |
| numdummies | `dummy` module parameter | Devices are created through rtnetlink |
| arp | Linux | Driver sets `IFF_NOARP`, and it has no peers |
| ethtool settings | Linux | The driver implements `get_ts_info` only |

## /interface/veth

A virtual Ethernet pair. Whatever enters one end leaves the other.

**Backend:** kernel `veth`, rtnetlink `type veth` with `VETH_INFO_PEER`. Both ends are created together, and each appears in `/interface`. What a row sets, other than the names and addresses, goes on both ends, as it's one cable (A-202). Deleting either end deletes both, so the pair is made and removed as one, and with the other end gone from the namespace, as when a shell moves it elsewhere, the pair is made again on the next pass, as it can't be made alone.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, 1-15 chars | required | name | `IFLA_IFNAME` | MVP | yes | |
| peer-name | string, 1-15 chars | required | - | `IFLA_IFNAME` inside `VETH_INFO_PEER` | MVP | yes | Set on creation. Later changes are an ordinary rename of the peer, found by its ifindex on record, so a rename never makes the pair again |
| comment | string | empty | comment | Control plane, mirrored to `ip link set alias` on both ends | MVP | yes | |
| disabled | yes, no | no | disabled | `IFF_UP` on both ends | MVP | flap | `veth_close` turns off carrier on both ends |
| mtu | int, 68-65535 | 1500 | mtu | `IFLA_MTU` on both ends | MVP | yes | No driver reset (`veth` has no `ndo_change_mtu`). Written to both ends. Limits drop if XDP is attached, and XDP is not used. |
| mac-address | MAC, unicast | made from the row's id | mac-address | `IFLA_ADDRESS` | MVP | yes | `IFF_LIVE_ADDR_CHANGE` set. The kernel otherwise picks random MACs at creation, so with none set an address is made once from the row's permanent id, as a loopback's is, the same on every boot with nothing stored |
| peer-mac-address | MAC, unicast | made from the row's id | - | `IFLA_ADDRESS` on the peer | MVP | yes | Made from the row's id and the peer, so it differs from the other end's |
| gro | yes, no, driver | driver | - | `ethtool -K` `rx-gro`, both ends | MVP | yes | `driver` is the kernel's, which is off. Turning it on sets up per-queue NAPI |
| gro-list | yes, no, driver | driver | - | `ethtool -K` `rx-gro-list`, both ends | MVP | yes | UDP coalesced into fraglist packets, which forwarding splits again cheaply. The kernel's is off |
| udp-gro-forwarding | yes, no, driver | driver | - | `ethtool -K` `rx-udp-gro-forwarding`, both ends | MVP | yes | Receive offload for UDP that's forwarded, not only what's for this box. The kernel's is off |
| gso | yes, no, driver | driver | - | `ethtool -K` `tx-generic-segmentation`, both ends | MVP | yes | The kernel's is on |
| tso | yes, no, driver | driver | - | `ethtool -K` the TCP segmentation features, both ends | MVP | yes | The kernel's is on |
| sg | yes, no, driver | driver | - | `ethtool -K` `tx-scatter-gather`, both ends | MVP | yes | The kernel's is on |
| rx-checksum | yes, no, driver | driver | - | `ethtool -K` `rx-checksum`, both ends | MVP | yes | The kernel's is on |
| tx-checksum | yes, no, driver | driver | - | `ethtool -K` the transmit checksum features, both ends | MVP | yes | The kernel's is on |
| rx-vlan | yes, no, driver | driver | - | `ethtool -K` `rx-vlan-hw-parse`, both ends | MVP | yes | The kernel's is on |
| tx-vlan | yes, no, driver | driver | - | `ethtool -K` `tx-vlan-hw-insert`, both ends | MVP | yes | The kernel's is on |
| rx-channels | int, 1 to the queues made | unset | - | `ethtool -L rx`, driver `set_channels`, both ends | MVP | yes | Unset leaves the kernel's 1. The kernel makes one queue per possible CPU with the pair, measured on 6.18.60 as 8 on 8 vCPUs, and refuses more, which fails the commit with its error. A veth has separate receive and transmit channels, and no combined ones |
| tx-channels | int, 1 to the queues made | unset | - | `ethtool -L tx`, both ends | MVP | yes | As `rx-channels` |
| tx-queue-len | int | unset | - | `IFLA_TXQLEN`, both ends | MVP | yes | Unset leaves the kernel's 1000 |
| gso-max-size | int, bytes | unset | - | `IFLA_GSO_MAX_SIZE`, both ends | MVP | yes | Unset leaves the kernel's |
| gro-max-size | int, bytes | unset | - | `IFLA_GRO_MAX_SIZE`, both ends | MVP | yes | Unset leaves the kernel's |
| arp | no, yes, proxy-arp, local-proxy-arp | yes | arp | `IFF_NOARP` and the proxy ARP sysctls, both ends | MVP | yes | As on a VLAN |
| arp-timeout | duration, or auto | auto | arp-timeout | `base_reachable_time_ms`, both ends, both families | MVP | yes | As on a VLAN |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| running | `IFF_RUNNING`, `IFLA_OPERSTATE` | running | MVP | Both ends must be up for carrier |
| actual-mtu | `IFLA_MTU` | actual-mtu | MVP | |
| mac-address | `IFLA_ADDRESS` | mac-address | MVP | |
| peer | `IFLA_LINK` | - | MVP | The other end's name, from the kernel's link, not the row |
| peer-mac-address | `IFLA_ADDRESS` of the peer | - | MVP | |
| peer-running | `IFF_RUNNING` of the peer | - | MVP | |
| rate | `ethtool` | - | Later | Fixed report of 10 Gb/s full duplex, not a real limit |
| counters | `rtnl_link_stats64`, `ethtool -S` | see `/interface` | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| reset-counters | Stores a baseline, see `/interface` | MVP |

### Validation
- Error: `name` equals `peer-name` (E-VETH-PEER), or either is already in use (E-IF-NAME).
- Warning: `disabled=yes` also removes carrier from the peer (W-VETH-DOWN).
- Warning: both ends in the same bridge, which creates a loop (W-VETH-LOOP).
- Error: an offload on with one it needs off, as on a port (E-OFFLOAD-NEEDS).

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| address, gateway, gateway6, dhcp, dhcp-address, container-mac-address | Router platforms, for container networking | Container networking is in [containers.md](containers.md). Addresses live in `/ip/address`. |
| peer netns | `ip link add type veth peer netns` | Flintwall makes no namespaces of its own. Container veths are made and owned by the container manager at M13 and shown as dynamic read-only rows (A-406), and a peer in any other namespace is outside what Flintwall reads and writes, so nothing about it could be shown or kept |
| peer-mtu | `ip link add type veth peer mtu` | `veth_xmit` drops a frame larger than the receiving end's MTU, so two MTUs on one cable only make a black hole one way |
| A different offload, queue or ARP setting on each end | `ethtool` on each end | A pair is one cable, and nothing here needs its ends to differ. Each end's own IP settings are rows of their own in `/ip/settings/interface` |
| numtxqueues, numrxqueues at creation | `ip link add` | The kernel makes one per possible CPU, which `rx-channels` and `tx-channels` can use |
| xdp | `ip link set` | Flintwall loads no XDP programs |

## /interface/usb-tether

A phone's USB tethering, as a WAN or any other interface (A-3077, A-3081). The row matches a USB network device and gives it its own name, every time the device appears, whatever name and address the kernel gives it.

**Backend:** the kernel's USB network drivers, `rndis_host`, `cdc_ncm` and `cdc_ether` on `usbnet`, and `ipheth`, all `core` modules loaded at every boot before the seal, so a phone plugged in at any time makes its netdev and no restart is ever needed (A-3077, A-3078). The netdev is an Ethernet-type link (`ARPHRD_ETHER`, no `IFLA_INFO_KIND`), found by its driver (`/sys/class/net/<n>/device/driver`) and matched by the USB device's sysfs attributes, never by MAC, as an Android phone may give a new MAC on every connection. It is renamed to `name` (`IFLA_IFNAME`) and configured like a port. Every pass matches again, so a phone that comes back under a new name and a new MAC is renamed and configured again, and what names the row (zones, the DHCP and DHCPv6 clients, `/ip/settings/interface`, routes) follows it. A row can be made before any phone is there, as a standby backup WAN: a phone plugged in during an outage comes up with everything already set. A phone no row matches is never brought up, has no address and is in no zone, so the unzoned drop applies; `/interface` shows it as `dynamic`, type `usb-tether` (A-3079). That holds for a phone a row let go of too: when a row is edited so it no longer matches the phone it holds, or removed, the phone is taken down, its addresses of both families and its routes are removed, its DHCP and DHCPv6 clients stop, and it is named back to the kernel's `usbN`, which no row, zone or client names, with no restart; edited back to match, it is renamed and configured again (A-3115). A tether's netdev is never an `/interface/ethernet` port. An iPhone's network function is in a configuration the kernel doesn't choose: `usb-configuration=auto` selects it through `bConfigurationValue` (A-3082), at the first pass after it is plugged in (the periodic pass, 30 s by default).

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, 1-15 chars | required | name | `IFLA_IFNAME` | MVP | yes | The name the matched device is given |
| comment | string | empty | comment | Control plane, mirrored to `ip link set alias` | MVP | yes | |
| disabled | yes, no | no | disabled | `IFF_UP` | MVP | flap | A disabled row still claims its device, which is kept down |
| protocol | any, rndis, ncm, ecm, iphone | any | - | The driver bound: `rndis_host`, `cdc_ncm`, `cdc_ether`, `ipheth` | MVP | flap | Which function matches |
| expect-present | yes, no | no | - | Control plane: the `usb-tether-missing` alarm | MVP | yes | `yes`: the phone should always be there, and an enabled row with no device is an alarm. `no`: a standby, whose absence is only status (A-3083) |
| vendor-id | string, 4 hex digits | unset | - | USB `idVendor` | MVP | flap | Unset matches any |
| product-id | string, 4 hex digits | unset | - | USB `idProduct` | MVP | flap | Unset matches any |
| serial | string, up to 126 chars | unset | - | USB `serial` | MVP | flap | Unset matches any |
| usb-port | string, USB port path | unset | - | The USB device's sysfs name, such as `1-2` or `3-1.4` | MVP | flap | Unset matches any port. Rows are tried in config order and a row claims one device. The device it has keeps it while it still matches, so a second phone never takes the row over; with none yet, the lowest port path wins, and the others stay unconfigured and are listed in `also-matching` |
| usb-configuration | int, 1-255, or auto | auto | - | USB `bConfigurationValue` | MVP | flap | `auto` selects a configuration with a network function (an interface of class `e0/01/03`, `02/02/ff`, `ef/04/01`, `02/0d/00`, `02/06/00` or `ff/fd/01`) when the current one has none, read from the device's `descriptors`; a number selects that one. Only a device the row's other match fields fit is changed |
| mac-address | MAC, unicast | unset | mac-address | `IFLA_ADDRESS` | MVP | flap | Unset keeps the device's. `usbnet` refuses a new address while up, so it is written with the link briefly down. An Android phone may give a new address on every connection |
| mtu | int, 68-65535, or auto | auto | mtu | `IFLA_MTU` | MVP | yes | `auto` keeps the driver's: 1500, or less from an RNDIS phone's transfer size. The driver refuses more than its hard MTU, which the commit's check reads as `IFLA_MAX_MTU` |
| tx-queue-len | int, 0-4294967295 | unset | - | `IFLA_TXQLEN` | MVP | yes | Unset leaves the kernel's |
| ncm-rx-max | int, 2048-65536 | unset | - | `cdc_ncm` sysfs `rx_max` | MVP | flap | The driver unlinks its receive buffers to change it. Refused at the check above the device's `dwNtbInMaxSize` |
| ncm-tx-max | int, 2048-65536 | unset | - | `cdc_ncm` sysfs `tx_max` | MVP | flap | Refused at the check above the device's `dwNtbOutMaxSize` |
| ncm-tx-timer | int, 0-4294967 | unset | - | `cdc_ncm` sysfs `tx_timer_usecs` | MVP | yes | 0, or 5 and up, microseconds |
| ncm-min-tx-packets | int, 0-65535 | unset | - | `cdc_ncm` sysfs `min_tx_pkt` | MVP | yes | |
| ncm-ndp-to-end | yes, no | unset | - | `cdc_ncm` sysfs `ndp_to_end` | MVP | yes | |
| arp | no, yes, proxy-arp, local-proxy-arp | yes | arp | `IFF_NOARP` and the proxy ARP sysctls | MVP | yes | As on a port |
| arp-timeout | duration, or auto | auto | arp-timeout | `base_reachable_time_ms`, both families | MVP | yes | As on a port |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | the match, `IFF_UP`, carrier | - | MVP | `running`, `no-carrier`, `disabled`, `no-device` |
| present | the match | - | MVP | |
| running | `IFF_RUNNING`, `IFLA_OPERSTATE` | running | MVP | |
| actual-mtu | `IFLA_MTU` | actual-mtu | MVP | |
| mac-address | `IFLA_ADDRESS` | mac-address | MVP | |
| orig-mac-address | `IFLA_PERM_ADDRESS` | orig-mac-address | MVP | The address the device gave on this connection |
| driver | `device/driver` | driver | MVP | |
| usb-vendor-id, usb-product-id, usb-serial, usb-manufacturer, usb-product | USB sysfs `idVendor`, `idProduct`, `serial`, `manufacturer`, `product` | - | MVP | What to copy into the match fields |
| usb-port | the USB device's sysfs name | - | MVP | |
| usb-speed | USB sysfs `speed` | - | MVP | Mb/s |
| usb-configuration | USB sysfs `bConfigurationValue` | - | MVP | |
| also-matching | the match | - | MVP | Devices this row matches and doesn't use |
| iphone-pairing | `idevicepair validate` through `usbmuxd`, kept from the last check | - | MVP | For an iPhone only (`ipheth`, vendor `05ac`): `paired`, `not-paired`, `locked`, `trust-waiting`, `denied`, `no-device`, `error`, `unknown` or `unavailable` (the image has no pairing tools). An iPhone has no carrier until it trusts the box. `paired` is also what a phone with a carrier reports |
| iphone-message | the same | - | MVP | What to do about it, in words |
| ncm | `cdc_ncm` sysfs, all of it | - | MVP | Including the device's offers (`dwNtbInMaxSize` and the rest) |
| missing-reason | the match | - | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| reset-counters | Stores a baseline, see `/interface` | MVP |
| pair | `idevicepair pair`, then the check, through `usbmuxd` run only for the length of the action. The iPhone this row has, with Personal Hotspot on, unlocked, and the owner taps Trust when it asks; waits up to a minute for the tap. Errors, each naming what to do: no device matches the row, the device is not an iPhone, the phone is locked, nobody tapped Trust in time, Trust was refused, or the image has no pairing tools. The record is kept under `/var/lib/flintwall` and survives reboots and updates | MVP |

### Validation
- Error: an `ncm-*` setting with a `protocol` that never matches an NCM device, or `ncm-tx-timer` from 1 to 4 (E-TETHER-NCM).
- Error: `name` in use by another interface (E-IF-NAME).
- Check: `mtu` above the driver's `IFLA_MAX_MTU`, or `ncm-rx-max` and `ncm-tx-max` above what the device offers, is refused before anything changes.

With `expect-present=yes`, an enabled row with no device raises `usb-tether-missing:<name>`, a warning; a standby row (`no`) raises nothing. Either way its drift is `interface-missing`, which never fails a commit (A-3083).

An enabled row whose iPhone is plugged in, has no carrier and was found not to trust the box (`not-paired`, or `denied`) raises `iphone-not-paired:<name>`, a warning, which clears when it is paired; a locked phone or one waiting for a tap raises nothing, as it passes when the owner acts (A-3306).

**iPhone pairing (A-3302 to A-3310).** An iPhone's network function has no carrier until the host holds a pairing record the phone trusts. The image carries `usbmuxd` and `idevicepair`; the core runs `usbmuxd` as the unprivileged `usbmux` account only while a phone a row has needs it: at each connect and each pass while the phone has no carrier it starts a fresh `usbmuxd`, runs `idevicepair validate`, and stops the daemon once the phone has a carrier (the link stays up without it). A phone that is not paired is not asked again until it is plugged in anew or the pair action is run. The record is in `/var/lib/flintwall/lockdown`, on the state dataset (`/var/lib/lockdown` is a link to it). Not on the v3.23 test branch, which only exists to test an upgrade: there the status says `unavailable`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Offloads, rings, channels, coalescing, link modes | `ethtool` | `usbnet` has none of them in hardware; generic receive offload is the stack's own |
| `usbnet` message level | `ethtool -s msglvl` | A debugging switch for the driver's log |
| A cellular modem's own control (`qmi_wwan`, `cdc_mbim`) | Linux `wwan` | A modem is not a phone's tethering; see the row below |

## Other interface types left out

| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Wireless interfaces, including 60 GHz | Router platforms, Linux `cfg80211` | Target hardware has no radio, and a firewall appliance has no need for one |
| Centralised wireless controller | Router platforms | Follows from omitting wireless |
| Wireless mesh | Router platforms | Follows from omitting wireless |
| LTE and cellular modems | Router platforms, Linux `wwan` | Target hardware has no modem. Revisit if WAN failover needs one. |
| Switch-chip features: hardware bridge offload, port mirroring, VLAN tables, rate limits, L3 offload | Router platforms, Linux switchdev | Target hardware has plain NICs and no switch chip |
| Proprietary L2 remote-management transport | Router platforms | Single-vendor protocol. Management runs over SSH and the API, see system.md. |
| Powerline | Router platforms | No such hardware |
| Power over Ethernet | Router platforms | No such hardware |
| 802.1X | Router platforms, `IFLA_BRPORT_LOCKED` | No authenticator daemon in the platform list. The `locked` and `mab` knobs are kept on bridge ports for later. |
| MACsec | Router platforms, Linux `macsec` | Not planned. Needs its own object. |
| macvlan, ipvlan | Router platforms, Linux | Not planned. VLANs and bridges meet the deployment need. |
| VRRP | Router platforms | Not an interface here. See [ha.md](ha.md). |
| Vendor Ethernet-over-IP tunnels and VPLS | Router platforms | Single-vendor or service-provider features |
| Interface lists | Router platforms | Firewall zones cover grouping |
| Interface reachability detection | Router platforms | `/routing/check` covers the need |

## Open questions

1. **Does Flintwall's path carry a full 1500?** The hardware is known to handle a 1508 parent. T-PPP-1 proves Flintwall sets it up correctly.
2. **How long does a reset last?** Not measured. The preview would be better with a real figure from the target box.
3. **Is mstpd worth packaging?** It decides whether `rstp` and `mstp` happen at all, as the kernel only does plain STP.
4. **Should the FDB be visible?** `/interface/bridge/host` and `/mdb` are not in the agreed path tree, and an operator debugging a bridge will want them.
5. **Should the bond stay MVP?** It is marked MVP because it is in the stated deployment, but it is described as optional and later. Demoting it would not affect the other objects.

## Codes with no section of their own

Codes the checks raise that no object section above describes, in order. Each says what it is about; the object or setting is in the message the operator sees.

| Code | Kind | What it says |
|---|---|---|
| E-BOND-ARP | error | ARP link monitoring is wrong for this bond: it does not work in 802.3ad, balance-tlb or balance-alb, and it needs an arp-interval and a target. |
| E-BOND-LACP | error | A setting that only applies in bond mode 802.3ad is set on a bond in another mode. |
| E-BOND-MAC | error | A mac-address is set on a bond with fail-over-mac on, so the kernel does nothing with it. |
| E-BOND-MEMBER | error | A bond member is not usable: it is already in another bond, has VLAN children of its own, or is not an Ethernet port. |
| E-BOND-MIN | error | The setting min-links is above the number of members, so the bond could never come up. |
| E-BOND-MON | error | The settings miimon and arp-interval are both on, or arp-interval is set without arp monitoring, but the kernel allows only one monitor. |
| E-BOND-PPS | error | The setting packets-per-slave is set on a bond, but it only applies in balance-rr mode. |
| E-BOND-PRIMARY | error | The setting primary is set in a mode that does not use it (only active-backup, balance-tlb and balance-alb do), or is not one of the members. |
| E-BOND-PRIO | error | A bond's priority list names an interface that is not a member of this bond. |
| E-BOND-TLB | error | A setting that only applies in balance-tlb and balance-alb mode is set on a bond in another mode. |
| E-BR-EMPTY | error | With vlan-filtering on, a bridge port has no VLAN entry and no pvid, so it would silently carry no traffic. |
| E-BR-FWDMASK | error | The setting group-fwd-mask includes bits 0 to 2, but the kernel will not forward STP, pause or LACP frames. |
| E-BR-MAC | error | A bridge with auto-mac off has no admin-mac to use as its address. |
| E-BR-QUERY | error | A bridge's query-response-interval is not shorter than its query-interval, which multicast snooping needs. |
| E-BR-RSTP | error | A bridge asks for rstp or mstp, but no daemon for them is packaged and the kernel only does plain STP. |
| E-BR-TIMERS | error | A bridge's STP timers are inconsistent: forward-delay and max-message-age must satisfy the limits the protocol sets. |
| E-BR-VLANSNOOP | error | The setting mcast-vlan-snooping is on but vlan-filtering is off, and per-VLAN snooping needs VLAN filtering. |
| E-BRV-BOTH | error | A bridge VLAN entry lists the same port as both tagged and untagged. |
| E-BRV-PORT | error | A bridge VLAN entry names a port that is not on this bridge and is not the bridge itself. |
| E-BRV-RANGE | error | A bridge VLAN entry's vlan-ids list is not a valid list or range of VLAN ids. |
| E-BRV-SNOOP | error | A per-VLAN multicast snooping setting is used, but mcast-vlan-snooping is off on the bridge, so it would never be written. |
| E-ETH-ADV | error | The advertise setting only applies with auto-negotiation on, so remove it or turn auto-negotiation on. |
| E-ETH-DUPLEX | error | The duplex setting only applies with auto-negotiation off, so remove it or turn auto-negotiation off. |
| E-ETH-PAUSE | error | Pause setting auto needs auto-negotiation turned on. |
| E-ETH-SPEED | error | The speed setting only applies with auto-negotiation off, so remove it or turn auto-negotiation off. |
| E-GRE-DUP | error | Two GRE tunnels have the same local address, remote address and key, so the kernel could not tell their packets apart. |
| E-GRE-V6 | error | This GRE setting only applies when the outer header is IPv4, and the tunnel's remote address is IPv6. |
| E-IF-LO | error | The loopback interface lo belongs to the kernel and is not managed here, so no interface row may use that name. |
| E-IF-REF | error | An interface that another setting refers to would no longer exist after this change, so change the reference first or in the same commit. |
| E-KERNEL | error | The setting asks for a kernel option that the kernel in this image does not have, so it cannot be honoured. |
| E-PORT-BACKUP | error | A bridge port's backup-port is itself or is not a port of the same bridge. |
| E-PORT-BRIDGE | error | A bridge cannot be a port of another bridge. |
| E-PORT-FWDMASK | error | The group-fwd-mask has bit 1 set, but the kernel will not forward pause frames, so that bit is not allowed. |
| E-PORT-LO | error | A loopback device cannot be a bridge port. |
| E-PORT-MAB | error | The setting mab (MAC authentication bypass) needs both locked and learn turned on for the port. |
| E-PORT-MASTER | error | The interface is already a member of a bond, so it cannot also be a bridge port. |
| E-PORT-PRIO | error | A bridge port's priority must be a multiple of 16. |
| E-PORT-TYPE | error | A bridge port has to be an Ethernet-type interface with a MAC address, and this one is not. |
| E-TUN-DF | error | A tunnel's dont-fragment or ignore-df setting conflicts: the kernel refuses dont-fragment off with a fixed ttl, and ignore-df with path MTU discovery on. |
| E-TUN-FAMILY | error | A GRE tunnel's local and remote addresses are of different families. |
| E-VLAN-DUP | error | The parent interface already has a VLAN with this id, on the VLAN interface the message names. |
| E-VLAN-MEMBER | error | The VLAN's parent is a member of a bond, so stack the VLAN on the bond instead. |
| E-VLAN-MTU | error | The VLAN's mtu is above the effective MTU of its parent interface. |
| E-VLAN-NOROW | error | No interface row brings the VLAN's parent up, so the VLAN cannot come up; add the parent's interface row first. |
| E-VLAN-PARENT | error | The VLAN's parent has to be an Ethernet-type interface. |
| E-VX-DUP | error | Another VXLAN tunnel has the same vni, port and local address, so the kernel could not tell them apart. |
| E-VX-FAMILY | error | The vtep addresses must be of the same address family as local-address. |
| E-VX-GROUP | error | A VXLAN segment's group and vtep cannot both be set, and a group needs an interface and must be a multicast address. |
| E-VX-PORTS | error | The source port range is written backwards: the lowest port must come first. |
| E-VX-V6 | error | A setting that only applies to an IPv6 outer header was set on a VXLAN segment whose outer header is IPv4. |
| E-WG-ALLOWED | error | An allowed-address is on another peer of the same tunnel, and the kernel would silently move it to whichever peer was written last. |
| E-WG-DUP | error | Another peer on this tunnel already has this public-key. |
| E-WG-EP | error | A peer's endpoint-address needs an endpoint-port as well. |
| E-WG-PORT | error | Another WireGuard tunnel already uses this listen-port. |
| W-BOND-ADDR | warning | A member of the bond has an address of its own, which it should not have while it is a bond member. |
| W-BOND-DELAY | warning | The settings up-delay and down-delay need miimon, and a value that is not a multiple of miimon is rounded down by the kernel. |
| W-BOND-HASH | warning | A router talking to one peer MAC puts nearly everything on one link with the layer2 hash; use layer2+3 or layer3+4 on a routed trunk. |
| W-BOND-ONE | warning | The bond has a single member, which works but gives no redundancy. |
| W-BOND-RR | warning | With balance-rr mode, packets are reordered across the links, which can slow TCP connections. |
| W-BR-LOOP | warning | With no spanning tree, a cabling loop between the bridge's ports will not be caught. |
| W-BR-MTU | warning | The bridge's mtu is above the MTU of one of its ports, so larger frames are dropped there. |
| W-BR-PRIO | warning | The bridge priority is not a multiple of 4096, which standard spanning tree peers may not accept. |
| W-BR-SNOOP | warning | IGMP snooping is on, and with no querier on the segment, multicast stops after the membership timeout. |
| W-BRV-OFF | warning | With vlan-filtering off on the bridge this table is for, the table has no effect until filtering is turned on. |
| W-ETH-1G | warning | A forced 1000 Mbit/s speed is set, but 1000BASE-T needs negotiation and some drivers will not take it forced. |
| W-ETH-FORCED | warning | With a forced speed or duplex, the far end must be forced to match, or a duplex mismatch follows. |
| W-ETH-L2MTU | warning | With l2mtu set on a port that has an address, Linux has only one device MTU, so IP on this port uses the larger value. |
| W-ETH-LRO | warning | With lro on, the kernel turns it off again on a forwarding box. |
| W-PORT-ADDR | warning | The interface being made a bridge port has an address, which stops working once it is a port; move it to the bridge. |
| W-PORT-FLOOD | warning | The setting unknown-unicast-flood is off, so on the only path to a host this can blackhole it until the bridge learns it. |
| W-TUN-LOCAL | warning | A tunnel local-address is not one of the addresses configured on this box. |
| W-VLAN-1 | warning | VLAN 1 is often a peer native VLAN, where tagging may not behave as intended. |
| W-VLAN-BINDING | warning | The setting bridge-binding is set on a VLAN whose parent is not a bridge, where it does nothing. |
| W-VLAN-QINQ | warning | A VLAN stacked on another VLAN needs room for both tags on the parent, so the parent MTU must allow it. |
| W-VX-ALONE | warning | The VXLAN has no group, no vtep and no learning, so this interface cannot reach anyone. |
| W-VX-MTU | warning | The VXLAN mtu plus its overhead does not fit the underlay MTU. |
| W-WG-EMPTY | warning | The peer has no allowed-address, which is valid, but it cannot carry any traffic. |
| W-WG-OVERLAP | warning | A peer allowed-address nests with another peer prefix; the kernel uses longest match, but it is often a mistake. |
| W-WG-RESP | warning | A responder peer endpoint is stored but not programmed, so it has no effect. |
| W-WG-STALE | warning | The setting endpoint-stale-after is under the rekey time, so a working tunnel can look stale and a roamed endpoint could be overwritten by what DNS says. |
| W-VLAN-PARENT-DOWN | warning | The VLAN's parent interface is disabled, so the VLAN is left down. |

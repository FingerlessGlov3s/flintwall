# VPN and PPP interfaces

Settings for `/interface/wireguard`, `/interface/wireguard/peer`, `/interface/pppoe-client`, `/interface/l2tp-client`, `/interface/gre`, `/interface/ipip`, `/interface/sit` and `/interface/vxlan`. The format is defined in [README.md](README.md).

## What the deployment needs

These are why the MVP rows below are MVP.

| Need | Where it is met |
|---|---|
| PPPoE at PPP MTU 1500 on a 1508-byte port | `max-mtu`, `max-mru` and validation on `/interface/pppoe-client` |
| L2TP as an egress, and as a BGP-speaking backup over an LTE path, MTU about 1340-1462 | `/interface/l2tp-client`, in particular the `underlay-*` settings |
| L2TP needing only a server address, username and password, with adjustable MTU, MRU and MRRU | `connect-to`, `user`, `password`, `max-mtu`, `max-mru`, `mrru` |
| IPv6 over the L2TP session, with a /48 by DHCPv6 prefix delegation | `/ipv6/dhcp-client` on the L2TP interface, feeding `/ipv6/pool`. See [services.md](services.md) |
| Seven WireGuard tunnels at MTU 1380-1420 | `mtu` on `/interface/wireguard` |
| One unnumbered tunnel with a preferred source on its routes | No address required on the tunnel. `gateway` and `pref-src` on `/ip/route` or `/ipv6/route` |
| One tunnel whose peer and address an addon changes at runtime | The addon's own config row grants it the tunnel; `managed-by` shows it, and `dynamic` on the peer |

## Rules shared by this file

**Routes are Flintwall's.** Flintwall always passes `nodefaultroute` to pppd and never uses `defaultroute`, `defaultroute6` or `replacedefaultroute`, because those options cannot set a table or a preferred source. All routes in this file are installed over netlink (`RTA_TABLE`, `RTA_PRIORITY`, `RTA_PREFSRC`, `RTA_OIF`) and appear in `/ip/route` or `/ipv6/route` as dynamic entries, with the owning object named as their source.

**Secrets are write-only.** `private-key`, `preshared-key`, `password`, `tunnel-secret` and `ipsec-secret` can be set and replaced. They never appear in status, `print`, exports, backups in clear text, logs or commit diffs. A diff shows `changed`, not the value. Status offers a boolean such as `has-preshared-key` instead.

**Interface names are stable.** A PPP interface vanishes on every disconnect, and its index changes. Configuration, firewall rules and routes refer to it by name, so all of them survive that.

### How pppd reports to the control plane

pppd 2.5.3, from Alpine 3.24's `ppp-daemon`, has no status socket. Its plugins are in `/usr/lib/pppd/2.5.3/`. Each instance is started with these fixed flags, none of them user settings:

`nodetach ifname <name> ipparam <object-id> nodefaultroute noauth noipdefault usepeerdns noresolvconf refuse-eap hide-password debug logfile <run-dir>/<name>.log lcp-rtt-file <run-dir>/<name>.rtt set FLINTWALL_HOOK_KIND=pppd set FLINTWALL_HOOK_OWNER=<object-id> set FLINTWALL_HOOK_SOCKET=<socket> ip-pre-up-script <run-dir>/hooks/ip-pre-up ip-up-script <run-dir>/hooks/ip-up ip-down-script <run-dir>/hooks/ip-down ipv6-up-script <run-dir>/hooks/ipv6-up ipv6-down-script <run-dir>/hooks/ipv6-down plugin passwordfd.so passwordfd <fd>`

Each hook is a link to the one helper, `flintwall-hook`, named for its event, as pppd runs every script with the same arguments and the helper can only tell them apart by the name it was run as.

Four channels carry the data:

1. **Hook environment.** The helper forwards its arguments and environment to the control plane over a Unix socket only root can reach. pppd provides `IFNAME`, `IPLOCAL`, `IPREMOTE`, `DNS1`, `DNS2`, `LLLOCAL`, `LLREMOTE`, `PEERNAME`, `CONNECT_TIME`, `BYTES_SENT`, `BYTES_RCVD`, and on PPPoE `ACNAME` and `MACREMOTE`. `set` puts the helper's own three variables in every script's environment, so it knows where to send and for which object. `usepeerdns` is always on so the offered DNS servers can be displayed; `use-peer-dns` decides only whether they get used, and `noresolvconf` keeps pppd out of the resolver files.
2. **Log file.** `debug` with `logfile` writes lines such as `sent [LCP ConfReq ...]`, `rcvd [LCP ConfAck ...]`, `LCP terminated by peer (...)` and `No response to N echo-requests` to a file in the run directory, on tmpfs, readable by root alone. The control plane follows it for LCP, IPCP and IPv6CP state, negotiated options, the authentication method and why a session ended. These lines include CHAP responses, so raw lines are not forwarded to `/system/logging`. `hide-password` keeps PAP passwords out of them. It's a file rather than a pipe so that a session outlives a restart of the core: a core that starts with pppd already running takes it over by its pid and its command line, reads the file from the top, and follows it on (A-228). The file is cut back to nothing when it passes 1 MiB, which pppd's appending writes don't notice.
3. **Exit status.** Because of `nodetach`, the supervisor sees the pppd(8) exit status directly when it started pppd itself: 10 negotiation failed, 15 peer not responding to echoes, 16 hangup, 19 failed to authenticate to the peer, and so on. Of a pppd taken over after a restart, the status can't be read, and the history says so.
4. **LCP round trips.** `lcp-rtt-file` makes pppd put a stamp in each LCP echo and write each reply's round trip to a ring buffer in a file, measured on 6.18.60 with pppd 2.5.3: a 16-byte header of the magic `0x19450425`, a status word, the word offset of the newest element and the echo interval in seconds, then 8-byte elements of a 32-bit time in seconds and a 32-bit word whose top byte counts echoes lost since the last reply and whose low 24 bits are the round trip in microseconds, all in network order. Status shows the last, the average and the worst over 5 minutes.

The password reaches pppd through a pipe using the `passwordfd` plugin (Alpine package `ppp-passwordfd`), written without a trailing newline, as the plugin takes every byte up to end of file. It's never in argv or in a secrets file.

A small C plugin could replace the log parsing. pppd 2.5 exports `ppp_add_notify(NF_PHASE_CHANGE, ...)`, `lcp_fsm[0].state`, `lcp_gotoptions`, `lcp_hisoptions`, `ppp_get_session_number()` and `ppp_get_link_stats()`. This is Later: plugins install under a path that carries the exact pppd version (`/usr/lib/pppd/2.5.3/`), so the plugin must be rebuilt with every ppp upgrade.

**IPv6 on a PPP interface.** The kernel owns router advertisements on it, as on every other interface: as soon as the interface appears, which pppd logs as `Using interface <name>` before LCP opens, the supervisor sets its `accept_ra` to 2, as forwarding is on, and `accept_ra_defrtr` and `autoconf` as the row says, so the kernel's first router solicitation after IPv6CP isn't missed. A `/ipv6/dhcp-client` on the interface does DHCPv6 only, with no router solicitation of its own (services.md).

## /interface/wireguard

A WireGuard tunnel: one kernel interface with a key, a listen port and any number of peers, including none.

**Backend:** kernel wireguard. Link attributes through rtnetlink, device and peer attributes through generic netlink (wgctrl).

Addresses live in `/ip/address`. A tunnel with no address is valid and is how the unnumbered case works.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, interface name | required | name | netlink IFLA_IFNAME | MVP | flap | The kernel renames only a down interface |
| comment | string | empty | comment | stored by the control plane | MVP | yes | |
| disabled | bool | no | disabled | netlink ifi_flags IFF_UP | MVP | flap | Sets the link down. Keeps the interface and its peers |
| mtu | int, 1280-65456 | 1420 | mtu | netlink IFLA_MTU | MVP | yes | Changing it must not recreate the interface or reset any peer. Overhead is 80 bytes in the worst case, which is the figure wg-quick subtracts |
| allow-from | list of zones | empty | - | Visible `wireguard-listen` row in `<zone> -> self`: `udp dport <listen-port> accept` | MVP | yes | Opens the listen port from these zones. Empty means no accept, and W-FW lint warns. An explicit rule works too |
| mss-clamp | none, pmtu, or int 536-65495 | none | - | Visible row in `/firewall/mangle`, chain `mangle_fwd`, both directions, SYN and SYN-ACK | MVP | yes | Shorthand for the mangle rule, which appears in the list as owned by this interface |
| listen-port | int, 1-65535, or auto | auto | listen-port | wgctrl Config.ListenPort (WGDEVICE_A_LISTEN_PORT) | MVP | yes | `auto` takes the next number from 51820 once, at creation, from the identity allocator, so it survives reboots and a rollback gets the same one. A number isn't reused while its tunnel could return (A-32). The kernel rebinds the socket and keeps peers, but peers that send to the old port stop reaching us until they update |
| private-key | base64 key, or auto; secret | auto | private-key | wgctrl Config.PrivateKey (WGDEVICE_A_PRIVATE_KEY) | MVP | flap | Write-only. `auto` generates at creation. Writing the same key is a no-op. A new key expires the current keypairs of every peer on this tunnel, so all of them must handshake again |
| fwmark | uint32, or none | none | fwmark | wgctrl Config.FirewallMark (WGDEVICE_A_FWMARK) | MVP | yes | Marks this tunnel's encrypted UDP packets so a `/routing/rule` can keep them out of the tunnel. Clears each peer's cached endpoint source, keeps peers and sessions |


### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| public-key | wgctrl Device.PublicKey | public-key | MVP | Derived from the private key |
| listen-port | wgctrl Device.ListenPort | listen-port | MVP | The port in use, which `auto` makes worth showing |
| running | rtnetlink ifi_flags IFF_UP and IFF_RUNNING | running | MVP | Also false when the interface has no private key. WireGuard has no carrier, so `running` says nothing about peers. Peer health is `last-handshake` |
| mtu | rtnetlink IFLA_MTU | actual-mtu | MVP | |
| fwmark | wgctrl Device.FirewallMark | - | MVP | |
| peer-count | wgctrl len(Device.Peers) | - | MVP | Kernel count, so disabled peers are not included |
| rx-bytes, tx-bytes | rtnetlink IFLA_STATS64 | rx-byte, tx-byte | MVP | Tunnel totals. Per-peer counters are on the peer |
| managed-by | managed store | - | MVP | Who holds a managed value on the tunnel or published a row on it, such as `addon:vpn-manager`. Read-only: the grant is the addon's own config row, such as `/addon/vpn-manager/tunnel interface=vpn0`, so one way grants a tunnel (M9 audit, wrong item 2) |

The kernel returns the private key through wgctrl. The control plane must drop `Device.PrivateKey` straight after reading and must never call `wg show dump` or `wg showconf`, which print keys.

### Actions
| Action | What it does | Tier |
|---|---|---|
| monitor | Streams tunnel and peer status | MVP |
| rotate-private-key | Generates a new private key, shows the new public key and warns that peers need updating | Later |
| wg-import | Creates a tunnel and peers from a wg-quick config. `Address`, `MTU`, `Table` and `DNS` are mapped to their Flintwall objects, and hook lines are refused | Later |
| wg-export | Prints a wg-quick-format config with keys replaced by a placeholder | Later |

### Validation
- **Error:** private key is not 32 bytes of base64.
- **Error:** `listen-port` is already in use by another tunnel.
- **Error:** the local public key is also a peer's `public-key` on this tunnel. The kernel silently ignores such a peer.
- **Error:** an addon's config row grants a tunnel it names, and a row naming an addon that isn't installed refuses the commit (A-665).
- **Warning:** `fwmark` is set and no `/routing/rule` refers to it.
- **Warning:** `mtu` plus 80 exceeds the MTU of the route towards any peer's endpoint.
- **Not an error:** a tunnel with no address. A tunnel with no peers.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| vrf | Common tunnel property; binds the UDP socket to a VRF | `/routing` has no VRF object in the agreed paths. `fwmark` with `/routing/rule` gives the separation needed |
| Address | wg-quick | Lives in `/ip/address` |
| DNS | wg-quick | Lives in `/ip/dns` |
| Table | wg-quick | Routes are never created from a tunnel. They're added in `/ip/route` or `/ipv6/route` |
| PreUp, PostUp, PreDown, PostDown | wg-quick | Arbitrary shell from a config is not acceptable on an appliance. Addons use the API |
| SaveConfig | wg-quick | Config has one source of truth, and the commit is it |

## /interface/wireguard/peer

One remote peer on a tunnel, identified by its public key.

**Backend:** kernel wireguard through wgctrl. **Allowed addresses never affect routing.** See below.

Each peer change is one `wgctrl.Config` with `ReplacePeers=false`, naming only the changed peer. `WGDEVICE_F_REPLACE_PEERS` must never be used, because it removes every peer. Only changed fields are sent: writing an unchanged `Endpoint` would overwrite a roamed address, so it stays nil unless the setting changed. `ReplaceAllowedIPs` is set only when `allowed-address` changed.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| interface | reference to a tunnel | required | interface | wgctrl target device | MVP | flap | Moving a peer is remove and add. Other peers aren't touched |
| public-key | base64 key | required | public-key | wgctrl PeerConfig.PublicKey | MVP | flap | Identifies the peer. Changing it is remove and add for this peer only |
| name | string | empty | name | stored by the control plane | MVP | yes | Used in logs and status |
| comment | string | empty | comment | stored by the control plane | MVP | yes | |
| disabled | bool | no | disabled | wgctrl PeerConfig.Remove | MVP | flap | Removes this peer from the kernel, and adding it back resets its kernel counters. Routes through the tunnel stay, and traffic with no peer to go to is dropped. Other peers aren't touched |
| endpoint-address | IPv4, IPv6 or hostname | empty | endpoint-address | wgctrl PeerConfig.Endpoint (WGPEER_A_ENDPOINT) | MVP | yes | Empty means the peer is learned from its first valid packet. The kernel takes only addresses, so the control plane resolves hostnames |
| endpoint-port | int, 1-65535 | empty | endpoint-port | wgctrl PeerConfig.Endpoint | MVP | yes | Required when `endpoint-address` is set |
| endpoint-refresh | stale, always, no | stale | - | control plane resolver, then PeerConfig.Endpoint | MVP | yes | Hostname endpoints only, for a far end on a dynamic IP with DDNS. The kernel never re-resolves. `stale` only resolves while the handshake is older than `endpoint-stale-after`, so a working tunnel is left alone. A new address is written only when the DNS answer differs from the endpoint in use, and only this peer is touched. `off` means never look again once the kernel has an endpoint for the peer, not never look: a peer with none is looked up about every 10 seconds, and is shown as drift (not programmed) until the name answers. Names are looked up once when a commit is prepared, and applying only reads that answer |
| endpoint-refresh-interval | duration, 10s-1h | 1m | - | control plane resolver | MVP | yes | How often to resolve while a refresh is due. Resolved through the local unbound |
| endpoint-stale-after | duration, 30s-1h | 3m | - | Compared with last-handshake | MVP | yes | WireGuard renews a key about every 2 minutes on a tunnel carrying traffic. An idle tunnel with no keepalive also looks stale, which is harmless, since nothing is written unless DNS changed. Use `persistent-keepalive` for a tunnel that must stay up |
| allowed-address | list of IPv4 and IPv6 prefixes | empty | allowed-address, AllowedIPs | wgctrl PeerConfig.AllowedIPs with ReplaceAllowedIPs (WGPEER_A_ALLOWEDIPS) | MVP | yes | Cryptokey routing only: which addresses this peer may send from, and which peer gets a packet already in the tunnel. It installs no routes, on any setting, and needn't lie in any interface subnet. Changes one peer's list, in place |
| preshared-key | base64 key, none, or auto; secret | none | preshared-key | wgctrl PeerConfig.PresharedKey (WGPEER_A_PRESHARED_KEY) | MVP | yes | Write-only. Takes effect at the next handshake (unverified) |
| persistent-keepalive | int, seconds, 0-65535, 0 is off | 0 | persistent-keepalive | wgctrl PeerConfig.PersistentKeepaliveInterval | MVP | yes | |
| responder | bool | no | responder | control plane; `endpoint-address` not programmed | MVP | yes | Answers handshakes without initiating them. The kernel has no such flag, so Flintwall programs no endpoint for this peer. Once the peer has been heard from, the kernel knows a roamed endpoint and can initiate again when it has data to send, so this is an approximation (unverified against other implementations) |
| client-address | list of prefixes | empty | client-address | used only by `show-client-config` | MVP | yes | Address for the far end's generated config. Doesn't affect this router |
| client-dns | list of addresses | empty | client-dns | used only by `show-client-config` | MVP | yes | |
| client-endpoint | address or hostname, with port | empty | client-endpoint | used only by `show-client-config` | MVP | yes | This router's address as the far end should dial it |
| client-keepalive | int, seconds, 0-65535 | 0 | client-keepalive | used only by `show-client-config` | MVP | yes | |
| client-listen-port | int, 1-65535 | empty | client-listen-port | used only by `show-client-config` | MVP | yes | |
| client-allowed-address | list of prefixes | 0.0.0.0/0, ::/0 | client-allowed-address | used only by `show-client-config` | MVP | yes | Default follows the usual platform default. Flintwall emits it unchanged |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| last-handshake | wgctrl Peer.LastHandshakeTime | last-handshake | MVP | A time, in UTC. Empty means never |
| last-handshake-age | wgctrl Peer.LastHandshakeTime | last-handshake | MVP | Seconds since it, as a number a trigger compares, `last-handshake-age above=3m`. A peer with no handshake yet counts from when the core first saw it in the kernel, so a tunnel that never comes up crosses the line as one that went quiet does. Watchable |
| rx-rate, tx-rate, rate-history | Change in wgctrl Peer.ReceiveBytes and TransmitBytes | - | MVP | Per peer, as on `/interface`, so you can see which peer is using a tunnel |
| rx | wgctrl Peer.ReceiveBytes | rx | MVP | Bytes. Kernel counters reset if the peer is removed and re-added |
| tx | wgctrl Peer.TransmitBytes | tx | MVP | |
| current-endpoint-address | wgctrl Peer.Endpoint | current-endpoint-address | MVP | The source of the latest authenticated packet, so it shows roaming |
| current-endpoint-port | wgctrl Peer.Endpoint | current-endpoint-port | MVP | |
| endpoint-roamed | current endpoint compared with the configured one | - | MVP | True when they differ |
| endpoint-resolved | control plane resolver | - | MVP | Address in use for a hostname, plus the last DNS error |
| endpoint-last-resolve, endpoint-last-change | control plane resolver | - | MVP | When DNS was last asked, and when the answer last moved the endpoint |
| allowed-address | wgctrl Peer.AllowedIPs | allowed-address | MVP | Kernel state, so drift is visible |
| persistent-keepalive | wgctrl Peer.PersistentKeepaliveInterval | persistent-keepalive | MVP | |
| has-preshared-key | wgctrl Peer.PresharedKey compared with the zero key | - | MVP | The key itself is dropped right after this comparison |
| protocol-version | wgctrl Peer.ProtocolVersion | - | Later | |
| dynamic | control plane | dynamic | MVP | True for peers an addon published |

### Actions
| Action | What it does | Tier |
|---|---|---|
| resolve-endpoint | Re-resolves a hostname endpoint now | MVP |
| reset-handshake | Removes and re-adds this peer to force a new handshake. Other peers aren't touched, but this peer's kernel counters reset | Later |
| show-client-config | Prints a far-end config from the `client-*` settings, with `PrivateKey` as a placeholder and no preshared key | MVP |

### Validation
- **Error, duplicate:** the same prefix in `allowed-address` on two peers of one tunnel. The kernel would silently move the prefix to whichever peer was written last.
- **Warning, overlap:** nested prefixes across peers of one tunnel. The kernel accepts these and uses longest match, but they're often a mistake.
- **Error:** duplicate `public-key` on one tunnel.
- **Error:** `endpoint-address` is set without `endpoint-port`.
- **Warning:** `responder=yes` with `endpoint-address` set. The endpoint is stored but not programmed.
- **Warning:** peer with an empty `allowed-address`. Valid, but it can't carry any traffic.
- **Warning:** `endpoint-stale-after` under about 135 seconds. A handshake only renews about every 2 minutes, so a working tunnel can look stale, and a roamed endpoint could be overwritten. Found by test.
- **Error:** an addon writes to a tunnel no config row of its grants it, or anyone statically edits a `dynamic` peer.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| private-key on the peer | Common peer property, used to generate far-end configs | Storing a peer's private key breaks the write-only rule and the point of the key. The far end generates its own |
| show-client-config with a QR code | Common action | The QR form is only useful with a private key inside, which Flintwall doesn't hold. The text form is kept as Later |

### Routing through a tunnel

**A peer's allowed addresses never create, change or remove a route.** To send traffic through a tunnel, add a route, like any other:

```text
/interface/wireguard/peer add interface=wg0 name=site-b allowed-address=198.51.100.0/24 public-key=...
/ip/route add dst-address=198.51.100.0/24 gateway=wg0 pref-src=192.0.2.1
```

So a `0.0.0.0/0` peer can't capture the box, a peer whose endpoint sits inside its own allowed range causes no loop by itself, and every route is in one place, with its own distance, table and `pref-src`. Commit checks that the two agree:

- **Error, routing loop:** a route through this tunnel covers the peer's own endpoint, and no more specific route gets the endpoint out another way. Encrypted packets would be sent back into the tunnel. Add a /32 for the endpoint via the WAN.
- **The same check at runtime:** a hostname endpoint can resolve, or an endpoint can roam, into such a route. The route stays as configured, since it's yours, and a health alarm says what happened.
- **Warning:** a route through this tunnel to a destination no enabled peer allows, counting the peers an addon publishes on the tunnel as well as the configured ones (A-5343). The kernel drops those packets, reporting `Required key not available`.
- A peer's allowed prefix with no route is fine, and raises nothing. It's normal for a peer that only sends to you, or uses `0.0.0.0/0`.

## /interface/pppoe-client

A PPPoE client on one Ethernet-like interface. Discovery is run by the pppd plugin, and the session is carried by the kernel.

**Backend:** pppd with `plugin pppoe.so` (Alpine packages `ppp-daemon` and `ppp-pppoe`), one process per object. The data path is always in the kernel: the plugin opens an `AF_PPPOX`/`PX_PROTO_OE` session socket, so kernel-mode PPPoE needs no setting and has no user-mode fallback.

**Baby-jumbo (RFC 4638).** The deployment runs PPP MTU 1500 on a parent with MTU 1508. Requirements and behaviour, read from the plugin source and measured with pppd 2.5.3:

- The parent must have MTU 1508 or more, set in `/interface/ethernet`. The plugin clamps MTU and MRU to parent MTU minus 8.
- pppd must be given `mtu 1500 mru 1500`. The plugin sends the `PPP-Max-Payload` tag (0x0120) in PADI and PADR when `min(mtu, mru)` is above 1492. There's no separate option for the tag. The tag's value is `min(mtu, mru)`.
- If the concentrator doesn't echo the tag, the plugin falls back to 1492 as RFC 4638 requires. Status must show this, because the only symptom otherwise is a smaller MTU.
- The plugin caps both values at 1500 (`MAX_PPPOE_MTU`), whatever the parent MTU.
- pppd sets the interface MTU to `min(peer MRU, our MRU, configured mtu)`, so `max-mru` also limits the MTU. Both values must be raised together.
- RFC 4638 recommends testing the path with MRU-sized LCP echoes after the session opens. No pppd 2.5.3 option does this. Flintwall offers it as the `test-mtu` action.

**Reading AC-Name and AC-MAC.** pppd does expose these, and a capture isn't needed:

1. **Hook environment, MVP.** The plugin calls `ppp_script_setenv("ACNAME", ...)` and `ppp_script_setenv("MACREMOTE", ...)` in `PPPOEConnectDevice`, so both reach every later hook. This is in pppd 2.5.2 and later. `MACREMOTE` is uppercase and colon-separated, and is normalised for display.
2. **`/proc/net/pppoe`, MVP.** This gives session id, peer MAC and device for each session, as a cross-check and the source of the session id. The id is a big-endian value printed raw with `%08X`, so on x86_64 its bytes must be swapped before display: session 1 prints as `00000100`, measured.
3. **`pppoe-verbose 1` in the log, MVP.** This adds `Access-Concentrator:`, `Service-Name:`, `AC-Ethernet-Address:` and `Cookie:` lines for each PADO, and the PADS's tags for the accepted service. `PPP session is N` and `Max-Payload: N` are logged regardless.
4. **`AF_PACKET` capture of ethertype 0x8863 on the parent, Later.** The above gives only the accepted concentrator. A passive capture adds every PADO offered, relay ids, error tags and PADT timing, for diagnosing a failed discovery. It isn't the primary source because it needs a raw socket on the WAN and can't tell by itself which offer was accepted.

**A priority on PPPoE frames.** Some ISPs drop PPPoE, or its LCP echoes, without a VLAN priority. Discovery frames leave by an `AF_PACKET` socket and session frames from the kernel's PPPoE module, so neither passes through nft. `vlan-priority` puts a `clsact` egress filter on the parent for each of the two ethertypes, 0x8863 and 0x8864, with `skbedit priority <n>`, and the parent VLAN's `egress-qos-map` turns that priority into the frame's PCP. Both discovery and session frames, LCP echoes among them, then carry it, measured from a capture on the far side (A-228). The map is the VLAN's own setting, so it's an error at commit when it doesn't map the priority, naming the entry to add, rather than a second owner of it.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, interface name | required | name | pppd `ifname` | MVP | restart | |
| comment | string | empty | comment | stored by the control plane | MVP | yes | |
| disabled | bool | no | disabled | supervisor stops pppd | MVP | restart | Sends PADT on the way down |
| interface | reference to an Ethernet-like interface | required | interface | pppoe plugin device name, `nic-<name>` | MVP | restart | One parent. Bonding several parents with multilink is in Omitted |
| user | string | empty | user | pppd `user` | MVP | restart | |
| password | string; secret | empty | password | pppd plugin `passwordfd` | MVP | restart | Write-only. Never in argv or a file |
| service-name | string | empty | service-name | plugin `pppoe-service` | MVP | restart | Empty accepts any service |
| ac-name | string | empty | ac-name | plugin `pppoe-ac` | MVP | restart | Empty accepts any concentrator |
| ac-mac | MAC address | empty | - | plugin `pppoe-mac` | MVP | restart | Accept only this concentrator |
| host-uniq | hex string | process id | host-uniq | plugin `pppoe-host-uniq` | MVP | restart | The plugin uses the pid if unset |
| padi-timeout | int, seconds, 1 or more | 1 | - | plugin `pppoe-padi-timeout` | MVP | restart | Initial discovery timeout. Lower than pppd's own default of 5, so a concentrator that's back is found quickly |
| padi-attempts | int, 1 or more | 3 | - | plugin `pppoe-padi-attempts` | MVP | restart | |
| vlan-priority | int, 0-7, or none | none | - | `tc` `clsact` egress on the parent, `skbedit priority`, for 0x8863 and 0x8864 | MVP | restart | See above. Needs the parent to be a VLAN whose `egress-qos-map` maps the priority to itself |
| max-mtu | int, 576-1500, or auto | auto | max-mtu | pppd `mtu` | MVP | restart | `auto` is parent MTU minus 8, capped at 1500. A 1508 parent gives 1500, and a 1500 parent gives 1492 |
| mss-clamp | none, pmtu, or int 536-65495 | none | - | Visible row in `/firewall/mangle`, chain `mangle_fwd`, both directions, SYN and SYN-ACK | MVP | yes | Shorthand for the mangle rule, which appears in the list as owned by this interface |
| max-mru | int, 576-1500, or auto | auto | max-mru | pppd `mru` | MVP | restart | `auto` as above. It also limits the interface MTU, see the baby-jumbo notes |
| mrru | int, 1500-65535, or none | none | mrru | pppd `multilink mrru <n>` | MVP | restart | Multilink reassembly on a single link, for carrying full-size frames over a smaller path. Alpine's `linux-lts` has `CONFIG_PPP_MULTILINK=y` and its `ppp` is built with `--enable-multilink`. The peer must also agree, so status shows what was negotiated |
| mp-short-seq | bool | no | - | pppd `mpshortseq` | MVP | restart | 12-bit multilink sequence numbers. Only with `mrru` |
| mp-endpoint | string, pppd's form, or auto | auto | - | pppd `endpoint` | MVP | restart | The endpoint discriminator: `null`, `local:<hex>`, `IP:<address>`, `MAC:<address>`, `magic:<hex>` or `phone:<digits>`, as pppd(8) takes it. Some peers refuse a bundle without one. `auto` leaves pppd's choice. Only with `mrru` |
| keepalive-timeout | seconds, or none | 15 | keepalive-timeout | pppd `lcp-echo-interval 5`, `lcp-echo-failure <timeout/5 rounded up, less 1, at least 1>` | MVP | restart | How long an unresponsive session takes to be declared dead. A shorthand. On Flintwall, `disabled` stops echoes and doesn't affect MTU negotiation |
| lcp-echo-interval | int, seconds, 1 or more | unset | - | pppd `lcp-echo-interval` | MVP | restart | When set with `lcp-echo-failure`, overrides `keepalive-timeout` |
| lcp-echo-failure | int, 1 or more | unset | - | pppd `lcp-echo-failure` | MVP | restart | |
| lcp-echo-adaptive | bool | no | - | pppd `lcp-echo-adaptive` | MVP | restart | Echoes only when no traffic was received since the last one |
| lcp-restart | int, seconds, 1 or more | 1 | - | pppd `lcp-restart` | MVP | restart | Lower than pppd's default of 3. See [Reconnecting](#reconnecting) |
| lcp-max-configure | int, 1 or more | unset | - | pppd `lcp-max-configure` | MVP | restart | Unset leaves pppd's own |
| lcp-max-failure | int, 1 or more | unset | - | pppd `lcp-max-failure` | MVP | restart | Unset leaves pppd's own. pppd(8) says 10, and its `fsm.h` has 5 (unverified which 2.5.3 uses) |
| lcp-max-terminate | int | 1 | - | pppd `lcp-max-terminate` | MVP | restart | How often to retry a goodbye to a peer that's probably gone. Lower than pppd's own, which pppd(8) gives as 3 and its `fsm.h` as 2: measured on 2.5.3, 2 Terminate-Requests went to a dead peer with it unset (A-228) |
| ipcp-restart | int, seconds, 1 or more | unset | - | pppd `ipcp-restart` | MVP | restart | Unset leaves pppd's own, 3 |
| ipcp-max-configure | int, 1 or more | unset | - | pppd `ipcp-max-configure` | MVP | restart | Unset leaves pppd's own |
| ipcp-max-failure | int, 1 or more | unset | - | pppd `ipcp-max-failure` | MVP | restart | Unset leaves pppd's own |
| ipcp-max-terminate | int, 1 or more | unset | - | pppd `ipcp-max-terminate` | MVP | restart | Unset leaves pppd's own |
| ipv6cp-restart | int, seconds, 1 or more | unset | - | pppd `ipv6cp-restart` | MVP | restart | Unset leaves pppd's own, 3. A concentrator slow to answer IPv6CP leaves a session with no IPv6, and a shorter restart asks again sooner |
| ipv6cp-max-configure | int, 1 or more | unset | - | pppd `ipv6cp-max-configure` | MVP | restart | Unset leaves pppd's own |
| ipv6cp-max-failure | int, 1 or more | unset | - | pppd `ipv6cp-max-failure` | MVP | restart | Unset leaves pppd's own |
| ipv6cp-max-terminate | int, 1 or more | unset | - | pppd `ipv6cp-max-terminate` | MVP | restart | Unset leaves pppd's own |
| pap-restart | int, seconds, 1 or more | unset | - | pppd `pap-restart` | MVP | restart | How long to wait for an answer to a PAP request. Unset leaves pppd's own, 3 |
| pap-max-authreq | int, 1 or more | unset | - | pppd `pap-max-authreq` | MVP | restart | Unset leaves pppd's own, 10 |
| reconnect-delay | duration, 0-60s | 1s | - | supervisor retry timer | MVP | yes | Wait before the first redial. See [Reconnecting](#reconnecting) |
| reconnect-max-delay | duration, 1s-10m | 30s | - | supervisor retry timer | MVP | yes | The delay doubles on each failure, up to this |
| maxfail | int, 0 is no limit | 0 | - | supervisor retry count | MVP | yes | pppd's own default of 10 would leave the WAN down for good after an outage |
| reconnect-at | time of day, HH:MM, or none | none | - | supervisor timer | MVP | yes | Ends the session and dials again at this time each day, in `/system/clock`'s zone, so an ISP's forced reconnect after 24 h can be moved to a quiet hour. The history's `end-reason` is `scheduled` |
| max-session-time | duration, or unlimited | unlimited | session-timeout | pppd `maxconnect` | MVP | restart | |
| dial-on-demand | bool | no | dial-on-demand | pppd `demand` | Later | restart | Needs placeholder addresses until the link comes up, and implies persist. Not needed by the deployment |
| idle-timeout | duration, or unlimited | unlimited | idle-timeout | pppd `idle` | MVP | restart | |
| active-filter | string, pcap filter | empty | - | pppd `active-filter` | MVP | restart | Which packets count as activity for `idle`. Needs kernel `CONFIG_PPP_FILTER` |
| allow | list: mschap2, mschap1, chap, pap | mschap2, chap | allow | pppd `refuse-mschap-v2`, `refuse-mschap`, `refuse-chap`, `refuse-pap` for each one left out | MVP | restart | EAP is always refused. The default is the strong two (A-1188): `pap` sends the password in clear and `mschap1` is broken, so each is a choice to add. A default client still logs in to a peer that offers CHAP or MS-CHAPv2 |
| use-peer-dns | enum: no, yes, exclusively | no | use-peer-dns | pppd `usepeerdns` (always on); `/ip/dns` dynamic servers | MVP | yes | Decides only whether offered servers are used: `yes` makes IPCP's `DNS1` and `DNS2` rows of `/ip/dns/dynamic-server` while IPCP is up, used with `/ip/dns use-dynamic-servers` (A-480), and `exclusively` also leaves `/ip/dns servers` out meanwhile. The servers offered show in `dns-offered` either way |
| use-ipv4 | enum: no, yes, required | yes | - | pppd `noip` for `no` | MVP | restart | `no` makes an IPv6-only session, with IPCP off. `required` has no pppd option: the control plane ends the session if IPCP doesn't open within 30 s |
| peer-address-policy | enum: require, optional | require | - | pppd `noremoteip` for `optional` | MVP | restart | Whether the peer has to tell its IPv4 address. Some concentrators send none, and pppd then gives up on IPCP unless this is `optional`, when it uses 10.64.64.64 for the peer |
| add-default-route | bool | yes | add-default-route | netlink RTM_NEWROUTE, destination /0, RTA_OIF | MVP | yes | Installed on IPCP up by the control plane, as a DHCP client's `add-default-route` is, since a PPPoE session is almost always a WAN (A-5582). Never pppd `defaultroute` |
| default-route-distance | int, 1-255 | 1 | default-route-distance | `/ip/route` or `/ipv6/route` distance, then netlink RTA_PRIORITY | MVP | yes | |
| default-route-table | reference to `/routing/table`, or main, local, default | main | routing-table | netlink RTA_TABLE | MVP | yes | |
| default-route-pref-src | IPv4 address | none | pref-src | netlink RTA_PREFSRC | MVP | yes | Without this, the source is the session's IPCP address |
| default-route-check | `/routing/check` name | none | - | the route row's `check` | MVP | yes | Keeps the default only while the check is up, as a route's `check` does: for a session that stays up while what is past it is dead, which LCP echoes don't see. Bound to the session (`source-interface`), the check reaches a far target with no `gateway`, as the link is point-to-point. A check that goes by this default is refused (E-CHECK-SELF, A-1306) |
| use-ipv6 | enum: no, yes, required | yes | use-ipv6 | pppd `+ipv6` or `noipv6` | MVP | restart | Enables IPv6CP. `required` has no pppd option: the control plane ends the session if IPv6CP doesn't open within 30 s |
| peer-address-policy6 | enum: require, optional | require | - | pppd `ipv6cp-noremote` for `optional` | MVP | restart | The same for the peer's IPv6 interface identifier |
| ipv6-interface-id | `::` and a 64-bit host part, or auto, persistent, from-ipv4 | auto | - | pppd `ipv6 <local>,`; `ipv6cp-use-persistent`; `ipv6cp-use-ipaddr` | MVP | restart | Our IPv6CP interface identifier. `auto` is random, or what the peer assigns. `persistent` keeps one across reconnects, as some ISPs bind a session's IPv6 to it, and `from-ipv4` makes it from the IPCP address. A value such as `::1:2:3:4` is used as written |
| add-default-route6 | bool | no | - | netlink RTM_NEWROUTE, destination ::/0, gateway `LLREMOTE` | MVP | yes | For a peer that sends no router advertisement. Never pppd `defaultroute6` |
| default-route6-table | reference to `/routing/table`, or main, local, default | main | routing-table | netlink RTA_TABLE | MVP | yes | |
| default-route6-distance | int, 1-255 | 1 | - | `/ip/route` or `/ipv6/route` distance, then netlink RTA_PRIORITY | MVP | yes | |
| default-route6-pref-src | IPv6 address, or `<interface>@<pool>` | none | pref-src | netlink RTA_PREFSRC | MVP | yes | `<interface>@<pool>` follows a delegated prefix, as on `/ip/route` or `/ipv6/route` (A-106). While it has no address, the route waits |
| default-route6-check | `/routing/check` name | none | - | the route row's `check` | MVP | yes | Keeps the IPv6 default only while the check is up, as a route's `check` does. A default learned from router advertisements on a session has none: turn `accept-ra-defrtr` off and use `add-default-route6` with this (A-1306). On an Ethernet uplink, `ra-default-check` in `/ip/settings/interface` checks the advertised default (A-1750) |
| accept-ra | bool | yes | accept-router-advertisements | sysctl `net.ipv6.conf.<name>.accept_ra` = 2 or 0 | MVP | yes | Must be 2, since forwarding is on. Set as soon as the interface appears, before IPv6CP opens, so the kernel's first router solicitation isn't missed. An `/ip/settings/interface` row for the session's interface that leaves accept-ra, accept-ra-defrtr and autoconf unset doesn't change these (A-748) |
| accept-ra-defrtr | bool | yes | - | sysctl `net.ipv6.conf.<name>.accept_ra_defrtr` | MVP | yes | Whether a default route is learned from RAs |
| ra-default-metric | int, 1 or more | 1024 | - | sysctl `net.ipv6.conf.<name>.ra_defrtr_metric` | MVP | yes | |
| ipv6-autoconf | bool | yes | - | sysctl `net.ipv6.conf.<name>.autoconf` | MVP | yes | SLAAC address from RA prefixes. Prefix delegation lives in `/ipv6/dhcp-client` |
| use-compression | bool | no | use-compression | pppd `noccp` when off; `bsdcomp`, `deflate` options when on | MVP | restart | Off by default, since it costs CPU and is rarely offered |
| vj-compression | bool | no | - | pppd `novj` when off | MVP | restart | |
| field-compression | bool | yes | - | pppd `noaccomp`, `nopcomp` when off | MVP | restart | |
| local-address | IPv4 address | none | - | pppd `<local>:` with `ipcp-accept-local` | MVP | restart | Requests a specific address from the peer |
| vrf | reference to `/routing/vrf` | none | - | pppd binds the interface to a VRF | Later | restart | With VRF, which isn't in 1.0 |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| status | log and hooks | status | MVP | `disabled`, `waiting-for-interface`, `discovering`, `dialing`, `verifying password`, `connected`, `waiting` (holdoff), `disconnected`, `failed` |
| uptime | control plane, from ip-up hook | uptime | MVP | |
| active-links | control plane | active-links | MVP | 1 while a session is up, since multilink bonding isn't offered; left out while not connected |
| encoding | log, `... compression enabled` | encoding | MVP | Empty with the default `noccp`. Asymmetric values are separated by `/` |
| service-name | log, the PADS's `[service-name ...]` | service-name | MVP | Falls back to the PADO's, then the configured value |
| ac-name | hook env `ACNAME` | ac-name | MVP | See Reading AC-Name and AC-MAC |
| ac-mac | hook env `MACREMOTE`, cross-checked with `/proc/net/pppoe` | ac-mac | MVP | |
| mtu | rtnetlink IFLA_MTU on the PPP interface | mtu | MVP | Effective value |
| mru | log, final LCP `<mru N>` | mru | MVP | Falls back to the configured value |
| local-address | hook env `IPLOCAL` | local-address | MVP | |
| remote-address | hook env `IPREMOTE` | remote-address | MVP | |
| local-ipv6-address | hook env `LLLOCAL` | local-ipv6-address | MVP | Link-local |
| remote-ipv6-address | hook env `LLREMOTE` | remote-ipv6-address | MVP | Link-local |
| session-id | `/proc/net/pppoe`, swapped from network order; or log `PPP session is N` | - | MVP | |
| lcp-state | log, tracking LCP packets sent and received | - | MVP | `initial`, `req-sent`, `ack-rcvd`, `ack-sent`, `opened`, `terminating`. An exact value would need the Later plugin (`lcp_fsm[0].state`) |
| ipcp-state, ipv6cp-state | log; hooks for up and down | - | MVP | `off` when the protocol isn't used, `stopped` once the family went down |
| auth-method | log, LCP `<auth ...>` and `... authentication succeeded` | - | MVP | `pap`, `chap`, `mschap1`, `mschap2`, or `none` |
| ppp-peer-name | log, `rcvd [CHAP Challenge ..., name = "..."]` | - | MVP | Another view of the concentrator's identity. CHAP only |
| negotiated-options | log, final LCP and IPCP ConfAck | - | MVP | MRU, magic number, compression, multilink |
| multilink | log, LCP `<mrru N>` in what both sides acked | - | MVP | `off`, `negotiated <mrru>`, or `refused by peer` when `mrru` was asked for and the peer rejected it, which is a warning |
| ppp-max-payload | log, `Max-Payload: N` | - | MVP | Value the concentrator offered, or none |
| ppp-max-payload-honoured | control plane, compares requested and effective MRU | - | MVP | False is a warning: it means a silent fallback to 1492. Left out while no session is up |
| dns-offered | hook env `DNS1`, `DNS2` | - | MVP | Shown whether or not `use-peer-dns` is on |
| dns-refused | the control plane | - | MVP | Offered servers that were not used, and why: loopback, multicast, link-local, unspecified, broadcast, IPv4-mapped or the box's own address, as for a DHCP lease (A-2014) |
| local-ipv6-interface-id, remote-ipv6-interface-id | low 64 bits of `LLLOCAL`, `LLREMOTE` | - | MVP | |
| lcp-rtt | `lcp-rtt-file` | - | MVP | Last round trip of an LCP echo, the average and the worst over 5 minutes, and echoes lost, in microseconds |
| rx-bytes, tx-bytes, rx-packets, tx-packets | rtnetlink IFLA_STATS64 | rx-byte, tx-byte | MVP | Reset on each session. Totals for the last session come from `BYTES_RCVD`, `BYTES_SENT` |
| last-disconnect-reason | log, for example `LCP terminated by peer (...)`, `No response to N echo-requests`, `Modem hangup` | - | MVP | Kept across reconnects, with a timestamp |
| last-failure-reason | log and exit status of the last attempt that didn't connect | - | MVP | Such as `authentication failed: <the peer's message>` or `no PADO` |
| last-exit-status | supervisor; pppd(8) exit code | - | MVP | With pppd's own retries off, pppd exits after every session and every failed attempt |
| last-session-duration | hook env `CONNECT_TIME` | - | MVP | |
| reconnect-count | control plane, counts ip-up events | - | MVP | Since boot |
| retry-state, attempt, next-retry | supervisor | - | MVP | While it's down: what it's doing, and when it tries next |
| last-down-for | session history | - | MVP | How long the last outage lasted |
| discovery-offers | `AF_PACKET` capture of 0x8863 | - | Later | Every PADO seen in the last attempt, with its tags |

### Actions
| Action | What it does | Tier |
|---|---|---|
| monitor | Streams the status fields until interrupted | MVP |
| scan | Sends one PADI on `interface` and lists the PADOs received until a timeout, one for each source MAC and at most 64 (`more-answered` is true when other sources were left out): `service`, `mac-address`, `ac-name`, plus `ppp-max-payload`, and whether a cookie or relay id was present. Sends no PADR, so no session is created, and it's safe on a port with a live session because it uses its own Host-Uniq. Implementation: Go over `AF_PACKET` ethertype 0x8863. `/usr/sbin/pppoe-discovery -I <if> -t <s>` from `ppp-pppoe` prints the same data and serves as a test oracle | MVP |
| reconnect | Ends the session and redials now, skipping holdoff | MVP |
| test-mtu | Sends MRU-sized traffic through the live session and reports the largest size that got through, as RFC 4638 recommends: ICMP echoes to the peer with do-not-fragment, IPv4 to `remote-address` or, on an IPv6-only session, IPv6 to `remote-ipv6-address`. Reports only, changes nothing | MVP |

### Validation
- **Error:** `max-mtu` or `max-mru` is above parent MTU minus 8. Give the message with the number: a PPP MTU of 1500 needs a parent MTU of at least 1508.
- **Error:** `max-mtu` or `max-mru` is above 1500. The plugin caps at this.
- **Warning:** `max-mtu` and `max-mru` differ. The interface MTU is limited by the smaller.
- **Warning:** `max-mtu` is below 1280 and `use-ipv6` is not `no`. IPv6 needs 1280. The kernel removes IPv6 from an interface below that, with no error, and doesn't bring it back. The same can happen at runtime from a negotiated MTU, so the state watcher raises an alert, and the reconciler restores the addresses once the MTU recovers (D-73).
- **Error:** `interface` doesn't exist in config. A parent that exists but is down is fine.
- **Warning:** `interface` is a bridge port. PPPoE on the port itself usually won't see frames.
- **Error:** `allow` is empty.
- **Warning:** `allow` contains only `pap`, or `pap` and `mschap1`. These are weak, and the Ethernet segment may be shared.
- **Warning (W-PPP-8):** `allow` includes `pap`: a concentrator, or anything on the segment that answers first, can ask for the password and receive it in clear. (On an L2TP client W-L2TP-3 says it instead.)
- **Warning (W-PPP-9):** a PPPoE client's `interface` is a loopback, GRE, IPIP, SIT or WireGuard interface, which carries no Ethernet frames. PPPoE discovery cannot run over it, and the `scan` action refuses it.
- **Error:** only one of `lcp-echo-interval` and `lcp-echo-failure` is set.
- **Warning:** `keepalive-timeout=none` with no `lcp-echo-interval`. A silently dead session won't be detected.
- **Error:** `default-route-table` or `default-route6-table` doesn't exist.
- **Warning:** a `*-pref-src` isn't an address on this box. The kernel rejects it, so the route is withheld until the address exists.
- **Warning:** `add-default-route=yes` in `main` while another default exists at the same distance.
- **Error:** `host-uniq` isn't an even number of hex digits.
- **Warning:** two clients on one parent with the same `service-name` and `ac-name`. Both would discover the same offer.
- **Error:** `use-ipv4=no` and `use-ipv6=no`: the session would carry nothing. And `use-ipv4=no` with `add-default-route` or `default-route-pref-src`, or `use-ipv6=no` with `add-default-route6`, `default-route6-pref-src` or `ipv6-interface-id` other than `auto`, as they'd have nothing to act on (E-PPP-1).
- **Error:** `ipv6-interface-id=from-ipv4` with `use-ipv4=no` (E-PPP-1).
- **Error:** `mp-short-seq` or an `mp-endpoint` other than `auto` with `mrru=none` (E-PPP-2).
- **Error:** `vlan-priority` on a parent that isn't a VLAN, or a VLAN whose `egress-qos-map` doesn't map that priority to itself, naming the entry to add (E-PPP-3).
- A DNS server a PPP client learns is taken by `/ip/dns` as a dynamic server (A-480), and is no longer refused.
- **Warning:** `active-filter` with `idle-timeout=unlimited`, as it only says what counts as traffic for that (W-PPP-7).
- **Runtime warning:** the session came up with an MTU below `max-mtu`.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| profile | Common property, points to a shared PPP profile | The agreed path tree has no profile object. Useful fields are direct settings on the client, and the rest are listed below |
| change-tcp-mss | PPP profile | Belongs in `/firewall/mangle` as an MSS rule, so all MSS clamping is in one place |
| on-up, on-down scripts | PPP profile | Arbitrary scripts aren't acceptable on an appliance. Addons get events through the API |
| use-encryption, MPPE | PPP profile; pppd `require-mppe` | PPPoE carries no confidentiality need that MPPE solves well, and it depends on the weak MS-CHAP family. Use a real VPN over the link. `ppp_mppe` isn't in the module list |
| use-mpls | PPP profile | No MPLS in Flintwall |
| use-upnp | PPP profile | No UPnP in Flintwall |
| rate-limit, parent-queue, queue-type, insert-queue-before | PPP profile | Shaping is in `/queue/shaper`, which refers to the interface by name |
| incoming-filter, outgoing-filter, alias-list, interface-list | PPP profile | Firewall membership is by interface name in `/firewall/zone` and `/firewall/alias-list` |
| bridge and bridge-port fields | PPP profile | BCP is unused, and PPP interfaces don't join bridges here |
| only-one, wins-server, remote-address, remote-ipv6-prefix-pool, dhcpv6-pd-pool and other server-side fields | PPP profile | Apply only to a PPP server |
| Multiple parent interfaces (multilink bonding) | Multi-valued `interface`; pppd `multilink` with several pppd processes | Needs a bundle-aware peer, and isn't needed. `active-links` stays 1 |
| User-mode PPPoE | Older `pppoe` helper with pppd `pty` | The kernel path is always available and faster |
| ppp-max-payload as its own setting | RFC 4638 tag | pppd derives it from `mtu` and `mru`. A separate knob could only disagree |
| pppoe-sess | pppd plugin | Attaches to an existing session and so skips discovery, leaving AC-Name unknown. Of no use here |
| ipcp-accept-remote, ipv6cp-accept-remote | pppd(8) | They let the peer override a remote address we gave, and Flintwall gives none, so the peer's is always taken |
| chap-restart, chap-max-challenge, chap-interval | pppd(8) | Only matter where pppd is the authenticator. This side only answers challenges |
| persist, holdoff | pppd(8) | One fixed delay, replaced by the supervisor's retries below |
| connect-delay | pppd(8) | It waits after a connect script, for a serial line's modem. PPPoE and L2TP have no connect script, so it would be accepted and do nothing (A-303 keeps only what can take effect) |

### Reconnecting

Reconnecting should be quick, without hammering the ISP.

| Situation | What happens |
|---|---|
| Session drops | First redial after `reconnect-delay`, 1 second by default |
| Attempt fails | The delay doubles, up to `reconnect-max-delay`, 30 seconds by default, and it keeps trying forever |
| Link comes back | Retries immediately, and the delay resets |
| Login refused | Goes straight to the longest delay, because repeated bad logins can get an account locked |
| Session stays up for 60 seconds | The delay resets |
| Dead session with the link still up | `keepalive-timeout` declares it dead in 15 seconds, and pppd exits about 2 seconds later. With pppd's own defaults, it spends about 6 more seconds retrying its goodbye to a peer that's gone, measured in spike 07 |
| `reconnect-at` comes round | The session is ended and dialled again at once, with no delay, and its history row's `end-reason` is `scheduled` |

pppd's own `persist` and `holdoff` only offer one fixed delay, so a supervisor handles retries, the same way for PPPoE and L2TP. pppd runs without `persist`, so it exits after each session and each failed attempt, and its exit status is seen each time. How quickly a session returns also depends on the ISP's side. Status shows the attempt in progress and the next retry.

**Failed attempts** aren't sessions, so they have no history row of their own. Each one goes to the client's log topic with its reason, the next session's row carries `attempts-before` and the first one's reason as `first-failure-reason`, and `last-failure-reason` is in status, so "wrong password 40 times overnight" is visible.

**Hooks:** pppd 2.5.3 skips a hook script that isn't there without a word, even in its log, and runs whatever is there as root. Flintwall's hook links live in a run directory only root can write, and a session coming up with no hook event within 10 s raises the alarm `ppp-hook-missing:<name>`.

**Later:** if the box restarted uncleanly, the ISP may still hold the old session for a while. Sending PADT for the saved session id before redialling may shorten that wait.

## /interface/pppoe-client/session

A history of this client's sessions, one row each: when it came up, when it dropped and why. Status only. Kept across reboots and updates.

**Backend:** the control plane, stored on the state dataset. A limit of 1000 sessions per client, set by `/system/logging/settings session-history`. Until that object exists, the limit is fixed at 1000.

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| client | control plane | - | MVP | The `/interface/pppoe-client` row's name |
| started, ended | Control plane | - | MVP | Empty `ended` means this is the current session |
| duration | Computed | - | MVP | |
| down-before | Computed | - | MVP | How long it was down before this session came up |
| end-reason | Log | - | MVP | Such as `LCP echo timeout`, `peer-terminated`, `link down`, `operator`, `scheduled`, `core-stopped` |
| exit-status | supervisor; pppd(8) exit code | - | MVP | Empty when pppd was taken over after a restart of the core, and its status couldn't be seen |
| local-address, remote-address | Hooks | - | MVP | So a change of address is visible |
| local-ipv6-interface-id | Hooks, low 64 bits of `LLLOCAL` | - | MVP | So a change of interface id is visible |
| prefix | `/ipv6/dhcp-client` on this interface | - | MVP | The prefix delegated during the session, if any |
| ac-name, ac-mac | Hooks | - | MVP | Which concentrator it was |
| service-name | Log | - | MVP | |
| session-id | `/proc/net/pppoe` or log | - | MVP | |
| auth-method | Log | - | MVP | |
| mtu, mru | Hooks | - | MVP | What was negotiated |
| rx-byte, tx-byte | Interface counters at end | - | MVP | |
| attempts-before | supervisor | - | MVP | Failed attempts before this one connected |
| first-failure-reason | supervisor | - | MVP | Why the first of those failed |

## /interface/l2tp-client

An L2TPv2 client (LAC) tunnel with a PPP session inside, over UDP. The kernel carries the data.

**Backend:** the go-l2tp library (`github.com/katalix/go-l2tp`, MIT) in a small supervised Go process for the control channel, the kernel `l2tp_ppp` data plane, and pppd with `plugin pppol2tp.so` (Alpine package `ppp-l2tp`) for PPP.

**Recommendation: go-l2tp, not xl2tpd.** Its control-channel parser, the code exposed to the network, is memory-safe Go rather than root C. It uses the kernel data plane by design, and as a library it can hand Flintwall the tunnel's AVPs and events directly. xl2tpd stores those AVPs but exposes them only in debug logs. The cost is that go-l2tp needs a small vendored patch, and has no tunnel authentication.

| | go-l2tp | xl2tpd with pppd |
|---|---|---|
| On Alpine | Not packaged (no `go-l2tp` on pkgs.alpinelinux.org, edge). Doesn't need to be, since it's compiled into a Flintwall binary as a Go module | `xl2tpd` in main: 1.3.20-r0 on edge, 1.3.18-r1 on v3.22 |
| Needs from Alpine | `ppp-daemon`, `ppp-l2tp` (`pppol2tp.so`), and `l2tp_ppp.ko`, which is in `linux-lts` | `xl2tpd`, `ppp-daemon`, and `ppp-l2tp` if built for kernel mode. Whether Alpine's build enables it is (unverified). The upstream Makefile sets `USE_KERNEL`, with a comment that support "still needs some changes" |
| Language, network-facing parser | Go | C. Its l2tpd ancestor had a remote buffer overflow in `control.c`, CVE-2004-0649, since fixed |
| Scope | LAC only for L2TPv2, plus static L2TPv3. No LNS to expose | LAC and LNS in one daemon, with a control pipe |
| Peer AVPs | Parsed and validated, then discarded except Assigned Tunnel and Session ID and Result Code. A small patch can retain them and pass them on `TunnelUpEvent` | Hostname, vendor, firmware, framing, bearer and RWS are held in `struct tunnel`. Shown only through `debug avp` log lines. `status-lns` gives only ids, peer address and call byte and packet counts |
| Tunnel and session events | `TunnelUpEvent`, `TunnelDownEvent`, `SessionUpEvent`, `SessionDownEvent` with a `Result` string from the CDN. `TunnelDownEvent` has no StopCCN result, so this needs the patch | Log lines, or the status dump on `SIGUSR1` to the log |
| Control retransmits | Counted per message, not exported. Logged at info as `message=retransmit`. The patch adds a counter | Not exposed as a counter |
| Tunnel authentication (Challenge AVP), hidden AVPs | Not implemented. Challenge is permitted by the message spec but never acted on, and hidden AVPs aren't decoded | Implemented: `challenge`, `hidden bit`, `l2tp-secrets` file |
| Data-plane stats | Kernel netlink, the same in either case | Kernel netlink when in kernel mode |
| Maturity | One maintainer organisation, 61 stars, no GitHub releases listed, doc version v0.1.8 | Long-standing, widely packaged |

Both still depend on pppd, which is C, runs as root, and parses peer-supplied LCP. So the attack-surface difference is the L2TP control parser and the extra server code. Flintwall would embed the library but not the `kl2tpd` binary, whose `package main` holds the roughly 100 lines that spawn pppd. These are reimplemented to add the fixed flags above.

**Patches, kept as a copy of the library.** go-l2tp v0.1.8's `l2tp` package and its `internal/nll2tp` are in `third_party/go-l2tp`, named in `go.mod` by a `replace`, rather than patched in `vendor/`, which `go mod vendor` would put back as it was. Each change is marked in the code and listed in its `PATCHES.md` (A-229):

1. The peer's AVPs from the SCCRP on `TunnelUpEvent`: Host Name, Vendor Name, Firmware Revision, Framing and Bearer Capabilities, Receive Window Size and Protocol Version.
2. A control-retransmit counter on the transport, and a `TunnelDownEvent` for a tunnel that never came up, so a failed setup is seen at once rather than by a timeout.
3. The StopCCN's result and error on `TunnelDownEvent`, received or sent.
4. The kernel's sequence, cookie and invalid counters beside the session's other statistics, and whether it sequences the data each way, for `send-sequencing` and `recv-sequencing`.
5. Later: `SO_MARK` on the tunnel socket; Challenge AVP handling and hidden AVP decoding.
6. Five of the library's own faults, found by the tests: a send on a closed transport that panicked, the Protocol Version AVP without its mandatory bit, which the test server rightly refused, hellos before the control connection was up, no Receive Window Size AVP, and the kernel's session reply parsed with nothing taken from it, so every counter of patch 4 read 0.

12. Malformed control packets cost one frame or one tunnel, never the core (A-2010): an AVP shorter than its header is refused, an ignored unknown AVP is skipped with its payload, a panic in the parser drops that frame, and a panic in the receive path fails the tunnel.

The deployment's L2TP server needs only a username and password, so patch 5 stays Later. The library's `cmd/kl2tpd` builds the PPPoL2TP socket with cgo, and Flintwall builds with none, so the socket is made in Go, as `struct sockaddr_pppol2tp` packed by hand, connected to the session the kernel already has.

**Can L2TP show an equivalent of the AC name and AC MAC?** Name, yes. MAC, no.

- **AC-Name equivalent:** the **Host Name AVP** (type 7) in the server's SCCRP. It is mandatory in RFC 2661 and RFC 3931, and can never be hidden (H-bit must be 0). It's free text chosen by the server, usually a hostname. This is the closest match, and is shown as `peer-host-name`.
- **AC-MAC equivalent:** none. L2TP runs over IP, so the server's MAC isn't visible from here. A next-hop MAC in the neighbour table belongs to the underlay gateway, not to the server. The identity to show instead is the server's IP address and UDP source port (`peer-address`, `peer-port`), plus `peer-vendor-name` when it is sent. L2TPv3 adds Router ID, but this client is L2TPv2 only.

What a peer's control channel can reveal to a client:

| AVP (type) | Message from the server | Required? | Can be hidden? | What it gives | Flintwall reads it through |
|---|---|---|---|---|---|
| Protocol Version (2) | SCCRP | Yes | No | L2TP version and revision | patch 1 |
| Host Name (7) | SCCRP | Yes | No | Server's name | patch 1 |
| Assigned Tunnel ID (9) | SCCRP | Yes | Yes | Server's tunnel id | `TunnelConfig.PeerTunnelID` is set by go-l2tp; also netlink `L2TP_ATTR_PEER_CONN_ID` |
| Framing Capabilities (3) | SCCRP | Yes | Yes | sync, async | patch 1 |
| Bearer Capabilities (4) | SCCRP | No | Yes | analog, digital | patch 1 |
| Receive Window Size (10) | SCCRP | No (absent means 4) | No | Control window the server accepts | patch 1 |
| Firmware Revision (6) | SCCRP | No | Yes | Server's software revision | patch 1 |
| Vendor Name (8) | SCCRP | No | Yes | Server's vendor string | patch 1 |
| Assigned Session ID (14) | ICRP | Yes | Yes | Server's session id | `SessionConfig.PeerSessionID`; also netlink `L2TP_ATTR_PEER_SESSION_ID` |
| Result Code (1) | StopCCN, CDN | Yes | No | Result code, error code, optional text | patch 3 for StopCCN; `SessionDownEvent.Result` for CDN |
| Tx Connect Speed (24), Rx Connect Speed (38) | **None.** Sent in ICCN, which the client sends | - | Yes | Only what the client itself declares | Flintwall's own values, from `tx-connect-speed` and `rx-connect-speed` |

Calling Number, Called Number, Sub-Address and Physical Channel ID are about dial lines. An LNS sends none of them to a client on an incoming call, and they have no meaning here. A peer can hide the hideable AVPs only by using a tunnel secret, which go-l2tp doesn't support, so such a peer wouldn't get past setup in any case. In L2TPv3 the equivalents are Host Name (7), Router ID (60), Vendor Name (8), Firmware Revision (unverified for L2TPv3), Assigned Control Connection ID (61) and Pseudowire Capabilities (62).

**Pinning L2TP to an underlay.** Yes, this needs something special. No host route to the server is installed for you on the common platforms, and Linux adds none either. Without one:

- A default route through the tunnel, or a default learned over BGP on it, would pull the tunnel's own packets into the tunnel. The session then collapses and flaps.
- Traffic to the server follows whatever the default route is at that moment, not the LTE path.

So Flintwall provides this as a setting. `underlay-gateway` (or `underlay-interface`) installs a host route for the server's address before dialling, and keeps it across reconnects. `src-address` sets the source, so a source-based `/routing/rule` also works. Because the kernel data plane uses the same connected UDP socket as the control channel, both follow the same route.

The multi-WAN lab measured what a host route in `main` does. Anything else the box routes to the server's address takes it too, LAN clients included. And when the underlay's carrier goes, the kernel ignores the route (`ignore_routes_with_linkdown`), so the tunnel's packets follow the default and the tunnel redials by another WAN: the pin is only a preference. So an underlay is strict by default (A-751). The host route goes in a table of the client's own, `underlay-<name>`, which Flintwall manages and shows read-only, as it does the return path's, with a blackhole for each family behind it, and a rule `iif lo to <server>` sends this box's own packets to the server there:

```text
pref 850  from all to <server> iif lo lookup underlay-<name>
table underlay-<name>:
  <server> via <underlay-gateway> dev <underlay-interface>
  blackhole default            (IPv4 and IPv6)
```

LAN clients then reach the server's address by the ordinary routes, and with the underlay down the table's blackhole holds the tunnel's packets rather than letting them out another way. A zone's `rpf` check looks the source up as this box's own lookup would, so the server's replies on the underlay pass it. `underlay-fallback=yes` is the old behaviour, for a tunnel that may ride whatever is left: the route goes in `underlay-table`, `main` unless set. `underlay-mode` in status says which. Other things to bear in mind on an LTE path:

- `hello-interval` must be shorter than the LTE router's UDP NAT timeout. go-l2tp sends no hellos by default, so Flintwall sets this explicitly.
- A server may answer from another source port or address. go-l2tp reconnects its socket to the SCCRP's source. Status shows it, and the host route follows if the address changes.
- Overhead is IP 20, UDP 8, L2TP 6-8 and PPP 4, so about 40 bytes. A `max-mtu` in the 1340-1462 range needs checking against the path.


**The server's address.** `connect-to` may be a name with several addresses of both families. It's looked up again on every attempt, and each address of the family `connect-family` allows is tried in turn until one answers, so a server that moved is found without a commit, and one address that's down doesn't stop the rest. Status shows the address used, and the underlay route follows it.

**The underlay route** of a strict underlay is in the kernel view of `/ip/route` or `/ipv6/route` and `/routing/table`, as `managed`, and its rule in `/routing/rule`'s; with `underlay-fallback=yes` it's a dynamic row of `/ip/route` or `/ipv6/route`, named for the client. Either way it goes through the one path that owns routes. Before each attempt the supervisor waits up to 5 s for it to be in the kernel, and for a strict underlay for its rule too, and an attempt without them doesn't dial: `underlay-route-state` says `withheld` and why.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, interface name | required | name | pppd `ifname` | MVP | restart | |
| comment | string | empty | comment | stored by the control plane | MVP | yes | |
| disabled | bool | no | disabled | supervisor ends the tunnel | MVP | restart | Sends CDN and StopCCN on the way down |
| connect-to | IPv4, IPv6 or hostname | required | connect-to | go-l2tp `TunnelConfig.Peer` | MVP | restart | The control plane resolves hostnames itself, on every attempt, so the host route tracks the same address |
| connect-family | enum: any, ipv4, ipv6 | any | - | control plane resolver | MVP | restart | Which of a name's addresses to try |
| l2tp-udp-port | int, 1-65535 | 1701 | l2tp-udp-port | port in go-l2tp `TunnelConfig.Peer` | MVP | restart | Server's UDP port |
| src-address | IPv4 or IPv6 address, or `<interface>` or `<interface>@<pool>` (A-107) | none | src-address | address in go-l2tp `TunnelConfig.Local` | MVP | restart | Binds the tunnel socket. Must be an address on this box. The two A-107 forms are refused for now, as nothing resolves them for a socket yet (E-L2TP-4) |
| random-source-port | bool | yes | random-source-port | port in go-l2tp `TunnelConfig.Local`: 0 if yes, 1701 if no | MVP | restart | Some servers or NATs insist on 1701 as a source port |
| underlay-gateway | IP address | none | - | netlink RTM_NEWROUTE: host route to `connect-to`, RTA_GATEWAY | MVP | yes | Installed before dialling, kept across reconnects, removed on disable |
| underlay-interface | interface name | none | - | netlink RTM_NEWROUTE: host route to `connect-to`, RTA_OIF | MVP | yes | With or without a gateway. For a point-to-point underlay |
| underlay-table | reference to `/routing/table`, or main, local, default | main | routing-table | netlink RTA_TABLE | MVP | yes | With `underlay-fallback=yes` only. A strict underlay's route is in its own table, and a value here then warns (W-L2TP-6) |
| underlay-distance | int, 1-255 | 1 | distance | `/ip/route` or `/ipv6/route` distance, then netlink RTA_PRIORITY | MVP | yes | |
| underlay-fallback | yes, no | no | - | netlink RTM_NEWROUTE in `underlay-<name>`, RTM_NEWRULE `iif lo to <server>`, and the table's blackholes | MVP | yes | `no`, the default with an `underlay-*` setting: the host route goes in a managed, read-only table of the client's own, `underlay-<name>`, behind a blackhole for each family, and a rule for this box's own packets to the server (preferences 850 to 899, ahead of the return path) sends them there, so the tunnel goes by its underlay or nowhere, and LAN clients reach the server's address by the ordinary routes. An attempt waits for the rule as well as the route. `yes`: the route goes in `underlay-table` as a dynamic `/ip/route` or `/ipv6/route` row, and with the underlay's carrier gone the tunnel may redial by another way out (A-751) |
| fwmark | uint32, or none | none | - | `SO_MARK` on the tunnel socket; go-l2tp patch 5 | Later | restart | Selects the route through `/routing/rule`. The kernel data plane is expected to inherit the socket's mark (unverified) |
| user | string | required | user | pppd `user` | MVP | restart | |
| password | string; secret | empty | password | pppd plugin `passwordfd` | MVP | restart | Write-only |
| allow | list: mschap2, mschap1, chap, pap | mschap2, chap | allow | pppd `refuse-mschap-v2`, `refuse-mschap`, `refuse-chap`, `refuse-pap` for each one left out | MVP | restart | EAP is always refused. The default is the strong two (A-1188): `pap` sends the password in clear and `mschap1` is broken, so each is a choice to add. A default client still logs in to a peer that offers CHAP or MS-CHAPv2 |
| max-mtu | int, 576-1500, or auto | auto | max-mtu | pppd `mtu` | MVP | restart | `auto` follows the underlay's family (A-730): 1450 over IPv4, 1430 over IPv6, which has 20 bytes more overhead. An address in `connect-to` fixes it at commit, a name on each attempt from the address used. A number wins. `effective-max-mtu` in status says which. Deployment values are 1340-1462 |
| mss-clamp | none, pmtu, or int 536-65495 | none | - | Visible row in `/firewall/mangle`, chain `mangle_fwd`, both directions, SYN and SYN-ACK | MVP | yes | Shorthand for the mangle rule, which appears in the list as owned by this interface |
| max-mru | int, 576-1500, or auto | auto | max-mru | pppd `mru` | MVP | restart | `auto` as for `max-mtu`. Also limits the interface MTU, as on PPPoE |
| mrru | int, 1500-65535, or none | none | mrru | pppd `multilink mrru <n>` | MVP | restart | Lets full-size packets cross a smaller path, if the server supports it. Status shows what was negotiated |
| mp-short-seq | bool | no | - | pppd `mpshortseq` | MVP | restart | As on PPPoE |
| mp-endpoint | string, pppd's form, or auto | auto | - | pppd `endpoint` | MVP | restart | As on PPPoE |
| keepalive-timeout | seconds, or none | 30 | keepalive-timeout | pppd `lcp-echo-interval 5`, `lcp-echo-failure <timeout/5 rounded up, less 1, at least 1>` | MVP | restart | PPP-level. `hello-interval` is the tunnel-level check. Longer than PPPoE's, as L2TP often runs over a less steady path such as LTE |
| lcp-echo-interval | int, seconds, 1 or more | unset | - | pppd `lcp-echo-interval` | MVP | restart | When set with `lcp-echo-failure`, overrides `keepalive-timeout` |
| lcp-echo-failure | int, 1 or more | unset | - | pppd `lcp-echo-failure` | MVP | restart | |
| lcp-echo-adaptive | bool | no | - | pppd `lcp-echo-adaptive` | MVP | restart | |
| lcp-restart | int, seconds, 1 or more | 1 | - | pppd `lcp-restart` | MVP | restart | As on PPPoE |
| lcp-max-configure, lcp-max-failure | int, 1 or more | unset | - | pppd `lcp-max-configure`, `lcp-max-failure` | MVP | restart | Unset leaves pppd's own |
| lcp-max-terminate | int | 1 | - | pppd `lcp-max-terminate` | MVP | restart | As on PPPoE |
| ipcp-restart, ipv6cp-restart | int, seconds, 1 or more | unset | - | pppd `ipcp-restart`, `ipv6cp-restart` | MVP | restart | Unset leaves pppd's own, 3 |
| ipcp-max-configure, ipcp-max-failure, ipcp-max-terminate, ipv6cp-max-configure, ipv6cp-max-failure, ipv6cp-max-terminate | int, 1 or more | unset | - | pppd's options of those names | MVP | restart | Unset leaves pppd's own |
| pap-restart | int, seconds, 1 or more | unset | - | pppd `pap-restart` | MVP | restart | |
| pap-max-authreq | int, 1 or more | unset | - | pppd `pap-max-authreq` | MVP | restart | |
| add-default-route | bool | no | add-default-route | netlink RTM_NEWROUTE, destination /0, RTA_OIF | MVP | yes | Off for the BGP-speaking backup, where BGP supplies routes |
| default-route-distance | int, 1-255 | 1 | default-route-distance | `/ip/route` or `/ipv6/route` distance, then netlink RTA_PRIORITY | MVP | yes | |
| default-route-table | reference to `/routing/table`, or main, local, default | main | routing-table | netlink RTA_TABLE | MVP | yes | For the egress use: a dedicated table plus `/routing/rule` |
| default-route-pref-src | IPv4 address | none | pref-src | netlink RTA_PREFSRC | MVP | yes | |
| default-route-check | `/routing/check` name | none | - | the route row's `check` | MVP | yes | As on PPPoE (A-1306) |
| dial-on-demand | bool | no | dial-on-demand | control plane holds the tunnel down until traffic arrives (unverified: pppd `demand` can't apply, since pppd starts only once the session exists) | Later | restart | Not needed by the deployment. Design pending |
| idle-timeout | duration, or unlimited | unlimited | idle-timeout | pppd `idle` | MVP | restart | |
| use-peer-dns | enum: no, yes, exclusively | no | use-peer-dns | pppd `usepeerdns` (always on); `/ip/dns` dynamic servers | MVP | yes | As on PPPoE (A-480) |
| use-ipv4 | enum: no, yes, required | yes | - | pppd `noip` for `no` | MVP | restart | As on PPPoE |
| peer-address-policy | enum: require, optional | require | - | pppd `noremoteip` for `optional` | MVP | restart | As on PPPoE |
| use-ipv6 | enum: no, yes, required | yes | use-ipv6 | pppd `+ipv6` or `noipv6` | MVP | restart | |
| peer-address-policy6 | enum: require, optional | require | - | pppd `ipv6cp-noremote` for `optional` | MVP | restart | As on PPPoE |
| ipv6-interface-id | `::` and a 64-bit host part, or auto, persistent, from-ipv4 | auto | - | pppd `ipv6 <local>,`; `ipv6cp-use-persistent`; `ipv6cp-use-ipaddr` | MVP | restart | As on PPPoE |
| add-default-route6 | bool | no | - | netlink RTM_NEWROUTE, destination ::/0, gateway `LLREMOTE` | MVP | yes | For a server that sends no router advertisement |
| default-route6-table | reference to `/routing/table`, or main, local, default | main | routing-table | netlink RTA_TABLE | MVP | yes | |
| default-route6-distance | int, 1-255 | 1 | - | `/ip/route` or `/ipv6/route` distance, then netlink RTA_PRIORITY | MVP | yes | |
| default-route6-pref-src | IPv6 address, or `<interface>@<pool>` | none | pref-src | netlink RTA_PREFSRC | MVP | yes | As on PPPoE (A-106) |
| default-route6-check | `/routing/check` name | none | - | the route row's `check` | MVP | yes | As on PPPoE (A-1306) |
| accept-ra | bool | yes | accept-router-advertisements | sysctl `net.ipv6.conf.<name>.accept_ra` = 2 or 0 | MVP | yes | As on PPPoE: the kernel owns router advertisements on the session. An `/ip/settings/interface` row for the session's interface that leaves accept-ra, accept-ra-defrtr and autoconf unset doesn't change these (A-748) |
| accept-ra-defrtr | bool | yes | - | sysctl `net.ipv6.conf.<name>.accept_ra_defrtr` | MVP | yes | |
| ipv6-autoconf | bool | yes | - | sysctl `net.ipv6.conf.<name>.autoconf` | MVP | yes | |
| ra-default-metric | int, 1 or more | 1024 | - | sysctl `net.ipv6.conf.<name>.ra_defrtr_metric` | MVP | yes | |
| max-session-time | duration, or unlimited | unlimited | session-timeout | pppd `maxconnect` | MVP | restart | As on PPPoE |
| active-filter | string, pcap filter | empty | - | pppd `active-filter` | MVP | restart | As on PPPoE |
| use-compression | bool | no | use-compression | pppd `noccp` when off | MVP | restart | As on PPPoE |
| vj-compression | bool | no | - | pppd `novj` when off | MVP | restart | |
| field-compression | bool | yes | - | pppd `noaccomp`, `nopcomp` when off | MVP | restart | |
| local-address | IPv4 address | none | - | pppd `<local>:` with `ipcp-accept-local` | MVP | restart | As on PPPoE |
| reconnect-delay | duration, 0-60s | 1s | - | supervisor retry timer | MVP | yes | Wait before the first redial. See [Reconnecting](#reconnecting) |
| reconnect-max-delay | duration, 1s-10m | 30s | - | supervisor retry timer | MVP | yes | The delay doubles on each failure, up to this |
| maxfail | int, 0 is no limit | 0 | - | supervisor retry count | MVP | yes | |
| reconnect-at | time of day, HH:MM, or none | none | - | supervisor timer | MVP | yes | As on PPPoE |
| host-name | string | flintwall | - | go-l2tp `TunnelConfig.HostName` | MVP | restart | Our Host Name AVP, which the server sees. It's mandatory in the protocol, so it can't be empty, and it isn't the system identity, which D-42 keeps off WAN links |
| hello-interval | int, seconds, 1 or more, or none | 60 | - | go-l2tp `TunnelConfig.HelloTimeout` | MVP | restart | Detects a dead tunnel, and keeps NAT mappings alive. The library's default is off |
| max-retries | int, 1 or more | 5 | - | go-l2tp `TunnelConfig.MaxRetries` | MVP | restart | How many times a control message is sent in all, as go-l2tp counts it: 3 sends three SCCRQs to a silent server, read from the wire. The library's default is 3, too tight for LTE |
| retry-timeout | duration, 100ms-1m | 1s | - | go-l2tp `TunnelConfig.RetryTimeout` | MVP | restart | Backs off exponentially from here |
| window-size | int, 1 or more | 4 | - | go-l2tp `TunnelConfig.WindowSize` | MVP | restart | Our Receive Window Size AVP |
| framing-caps | list: sync, async | sync, async | - | go-l2tp `TunnelConfig.FramingCaps` | MVP | restart | For peers that are picky about the AVP |
| reorder-timeout | duration, 0s-1m, 0 is off | 0s | - | go-l2tp `SessionConfig.ReorderTimeout`; pppd `pppol2tp_reorderto` | MVP | restart | |
| tx-connect-speed, rx-connect-speed | int, bits per second | unset | - | Tx Connect Speed and Rx Connect Speed AVPs in ICCN; go-l2tp patch needed | Later | restart | Some servers log these. xl2tpd's name for this is `tx bps`, `rx bps` |
| tunnel-secret | string; secret | none | - | Challenge AVP, hidden AVPs; go-l2tp patch 5 | Later | restart | RFC 2661 tunnel authentication. Write-only. The deployment's server doesn't need it, but other servers may |
| use-ipsec | bool | no | use-ipsec | none yet: needs an IPsec stack, not in the platform list | Later | restart | Commit is refused with `yes` until the stack exists. L2TP alone gives no confidentiality on the path |
| ipsec-secret | string; secret | none | ipsec-secret | none yet | Later | restart | Write-only. Goes with `use-ipsec` |
| vrf | reference to `/routing/vrf` | none | - | pppd binds the interface to a VRF | Later | restart | With VRF, which isn't in 1.0 |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| status | supervisor, go-l2tp events, log and hooks | status | MVP | `disabled`, `tunnel-connecting`, `dialing`, `verifying password`, `connected`, `waiting`, `disconnected`, `failed` |
| uptime | control plane, from ip-up hook | uptime | MVP | |
| active-links | control plane | active-links | MVP | 1 while a session is up; left out while not connected |
| encoding | log, `... compression enabled` | encoding | MVP | Empty with the default `noccp` |
| mtu | rtnetlink IFLA_MTU on the PPP interface | mtu | MVP | |
| mru | log, final LCP `<mru N>` | mru | MVP | |
| local-address | hook env `IPLOCAL` | local-address | MVP | The BGP session's source, typically |
| remote-address | hook env `IPREMOTE` | remote-address | MVP | The BGP peer, typically |
| local-ipv6-address | hook env `LLLOCAL` | local-ipv6-address | MVP | |
| remote-ipv6-address | hook env `LLREMOTE` | remote-ipv6-address | MVP | |
| peer-host-name | Host Name AVP in SCCRP, patch 1 | - | MVP | The equivalent of AC name |
| peer-vendor-name | Vendor Name AVP in SCCRP, patch 1 | - | MVP | Empty if not sent |
| peer-firmware-revision | Firmware Revision AVP in SCCRP, patch 1 | - | MVP | Empty if not sent |
| peer-address, peer-port | `TunnelUpEvent.PeerAddress` | current-remote-address | MVP | Shows a change of source by the server |
| tunnel-local-address, tunnel-local-port | `TunnelUpEvent.LocalAddress` | - | MVP | The socket's source on the underlay |
| peer-framing-caps | Framing Capabilities AVP, patch 1 | - | MVP | |
| peer-bearer-caps | Bearer Capabilities AVP, patch 1 | - | MVP | Empty if not sent |
| peer-receive-window | Receive Window Size AVP, patch 1 | - | MVP | 4 if not sent |
| peer-protocol-version | Protocol Version AVP, patch 1 | - | MVP | |
| local-tunnel-id, peer-tunnel-id | the tunnel's config once go-l2tp has it up, the kernel's `L2TP_ATTR_CONN_ID` and `L2TP_ATTR_PEER_CONN_ID` | - | MVP | Peer's comes from the Assigned Tunnel ID AVP |
| local-session-id, peer-session-id | the session's config once up, the kernel's `L2TP_ATTR_SESSION_ID` and `L2TP_ATTR_PEER_SESSION_ID` | - | MVP | Peer's comes from the Assigned Session ID AVP |
| control-retransmits | go-l2tp transport, patch 2 | - | MVP | For the tunnel up now |
| control-rx-dropped | go-l2tp transport, patch 13 | - | MVP | Control frames and messages dropped before queueing (another tunnel's id, a sequence number outside the window or seen already, a message that failed the checks), for the tunnel up now |
| rx-seq-discards | generic netlink `L2TP_ATTR_RX_SEQ_DISCARDS`, patch 4 | - | MVP | Sequence errors. Zero unless the server sequences its data |
| rx-oos-packets | generic netlink `L2TP_ATTR_RX_OOS_PACKETS`, patch 4 | - | MVP | |
| send-sequencing | generic netlink `L2TP_ATTR_SEND_SEQ`, patch 4 | - | MVP | What the server chose, as `data-sequencing` is the LNS's (A-303): a client's kernel puts sequence numbers on its data once the server's data has them, and stops when it hasn't |
| recv-sequencing | generic netlink `L2TP_ATTR_RECV_SEQ`, patch 4 | - | MVP | Whether the kernel drops the server's data without sequence numbers. Flintwall never sets it, so it's off unless something else did |
| rx-errors, tx-errors | generic netlink `L2TP_ATTR_RX_ERRORS`, `L2TP_ATTR_TX_ERRORS` | - | MVP | |
| rx-cookie-discards, rx-invalid | generic netlink `L2TP_ATTR_RX_COOKIE_DISCARDS`, `L2TP_ATTR_RX_INVALID` | - | MVP | Patch 4 |
| rx-bytes, tx-bytes, rx-packets, tx-packets | rtnetlink IFLA_STATS64 on the PPP interface | rx-byte, tx-byte | MVP | Also available from generic netlink `L2TP_ATTR_*_BYTES` |
| last-result-code, last-error-code, last-error-message | Result Code AVP: StopCCN through patch 3, CDN through `SessionDownEvent.Result` | - | MVP | Decoded using the RFC 2661 tables: for example StopCCN 4 is "requester not authorized", CDN 3 is "administrative reasons", and error 7 is "try another LNS" |
| last-disconnect-reason | go-l2tp events and log | - | MVP | One line: which layer ended it, and why |
| last-failure-reason | the last attempt that didn't connect | - | MVP | Such as `the tunnel didn't come up: no answer from the server` |
| last-exit-status | supervisor; pppd(8) exit code | - | MVP | |
| last-session-duration | hook env `CONNECT_TIME` | - | MVP | |
| reconnect-count | control plane, counts session-up events | - | MVP | Since boot |
| retry-state, attempt, next-retry | supervisor | - | MVP | While it's down: what it's doing, and when it tries next |
| last-down-for | session history | - | MVP | How long the last outage lasted |
| lcp-state, ipcp-state, ipv6cp-state | log | - | MVP | |
| auth-method | log | - | MVP | |
| ppp-peer-name | log, CHAP Challenge name | - | MVP | Another view of the server's identity. CHAP only |
| negotiated-options | log | - | MVP | |
| multilink | log | - | MVP | `off`, `negotiated <mrru>`, or `refused by peer` |
| dns-offered | hook env `DNS1`, `DNS2` | - | MVP | |
| dns-refused | the control plane | - | MVP | As for PPPoE |
| local-ipv6-interface-id, remote-ipv6-interface-id | low 64 bits of `LLLOCAL`, `LLREMOTE` | - | MVP | |
| lcp-rtt | `lcp-rtt-file` | - | MVP | As on PPPoE |
| resolved-connect-to | control plane resolver | current-remote-address | MVP | The address this attempt used |
| underlay-route-state | control plane | - | MVP | `off`, `installed`, or `withheld` with a reason |
| underlay-mode | config | - | MVP | `strict, table underlay-<name>`, `fallback, table <underlay-table>`, or `off` with no `underlay-*` setting (A-751) |
| effective-max-mtu | control plane | - | MVP | The `max-mtu` in use and its source: `1430 (default, ipv6 underlay)`, `1450 (default, ipv4 underlay)` or `1400 (explicit)` |
| effective-max-mru | control plane | - | MVP | The same for `max-mru` |

### Actions
| Action | What it does | Tier |
|---|---|---|
| monitor | Streams the status fields until interrupted | MVP |
| reconnect | Ends the session and tunnel, and redials now | MVP |

### Validation
- **Warning:** `add-default-route=yes` in `main` with no `underlay-*` setting. The tunnel's own packets could follow the default into the tunnel (W-L2TP-1).
- **Warning:** `/routing/bgp/peer` runs over this interface with no `underlay-*` setting, once BGP exists. A learned default would pull the tunnel into itself.
- **Error:** `underlay-gateway` or `underlay-interface` refers to this interface (E-L2TP-1).
- **Error:** `underlay-gateway` is a different address family from a literal `connect-to`, or `connect-family` rules it out (E-L2TP-2).
- **Error:** `src-address` is of a different address family from a literal `connect-to` (E-L2TP-2), or one of the A-107 forms, until the resolver for them exists (E-L2TP-4).
- **Warning:** `src-address` isn't an address on this box. Dialling waits until it exists (W-L2TP-2).
- **Warning:** `max-mtu` and `max-mru` differ.
- **Warning:** `max-mtu` is below 1280 and `use-ipv6` is not `no`.
- **Error:** `allow` is empty.
- **Warning:** `allow` includes `pap`. The password can cross the underlay in the clear, as L2TP has no encryption of its own (W-L2TP-3). The default `allow` has no `pap`, so a default client raises nothing.
- **Warning:** `hello-interval=none` with an `underlay-*` setting. NAT mappings on the path can expire, and a dead tunnel goes unnoticed until LCP echo fails (W-L2TP-4).
- **Warning:** `keepalive-timeout=none` with `hello-interval=none`. Nothing detects a dead link (W-L2TP-4).
- **Warning:** an IPv6 underlay (a literal IPv6 `connect-to`, or `connect-family=ipv6`) with `max-mtu` or `max-mru` above 1440. Over IPv6 the tunnel costs about 60 bytes, so 1450 doesn't fit a 1500 path (the default `auto` takes 1430 there, A-730), and full-size packets were lost against an independent server (W-L2TP-5).
- **Error:** `default-route-table` or `underlay-table` doesn't exist.
- **Warning:** `underlay-table` set on a strict underlay, where it isn't used (W-L2TP-6).
- **Error:** the ones shared with PPPoE: E-PPP-1, E-PPP-2 and E-PPP-5.

**Not built yet:** the runtime check that withdraws a default once the route to `connect-to` would resolve into the tunnel, as a BGP-learned one can. Until it is, W-L2TP-1 is the only guard.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| profile | Common property, points to a shared PPP profile | The agreed path tree has no profile object. Treated as on `/interface/pppoe-client` |
| allow-fast-path | Common property; forwards packets without extra kernel processing | The kernel data plane is always in use. Software flow offload is decided per zone pair in `/firewall/policy`, not per tunnel |
| l2tp-proto-version | Common property: l2tpv2, l2tpv3-ip, l2tpv3-udp | go-l2tp's control plane for PPP sessions is L2TPv2 only. Linux supports L2TPv3 data, but with no dynamic control plane in the library. Flintwall is fixed at L2TPv2 over UDP. To be added if a peer ever needs it |
| l2tpv3-circuit-id, l2tpv3-cookie-length, l2tpv3-digest-hash | Common properties; RFC 3931 | L2TPv3 only, as above |
| data-sequencing | go-l2tp `SessionConfig.SeqNum`; the PPPoL2TP socket's `PPPOL2TP_SO_SENDSEQ` and `RECVSEQ` | RFC 2661 5.4 lets the LNS decide, and the kernel holds to it on a client: set to send, the box's data messages went out with no sequence numbers once the test server's first one came without, read from the wire, and set to receive, every one of the server's was dropped and LCP never opened. A client's setting can't hold either way (A-229). `rx-seq-discards` and `reorder-timeout` still count and wait when an LNS sequences |
| Static L2TPv3 pseudowire | `ip l2tp`, `ql2tpd` | Ethernet over a static, unauthenticated tunnel with no control protocol. Not a client in this sense, and not needed |
| copy-from | Common property | A CLI convenience, not a setting of this object |
| Calling Number, Called Number, Sub-Address, Physical Channel ID, Proxy Authen AVPs | RFC 2661, for dial lines and LAC proxying | There is no dial line behind this client |
| L2TP over IPv6 zone-scoped peers | go-l2tp has a TODO for zone ids | A link-local `connect-to` won't work. Global IPv6 does |
| debug avp, debug network, debug state, debug tunnel, debug packet | xl2tpd.conf(5) | go-l2tp has a structured logger. Log level belongs to `/system/logging` |
| redial, redial timeout, max redials, autodial | xl2tpd.conf(5) | Covered by `reconnect-delay`, `maxfail` and `disabled`, since the supervisor redials |
| ipsec saref, saref refinfo | xl2tpd.conf(5) | Specific to one IPsec stack's kernel patch, which isn't in use |
| length bit, flow bits, call rws | xl2tpd.conf(5) | Data-channel details with no go-l2tp knob, and the kernel data plane decides them. `data-sequencing` is the part that matters |
| listen-addr, port, access control, auth file, lns, exclusive, ip range and other server options | xl2tpd.conf(5) | Server features or xl2tpd's own configuration. L2TP server is omitted below |
| Several servers with failover | Mature platforms | `Later`: one `connect-to` with several addresses fails over between them already |

**Underlay matters.** L2TP inside the same ISP's PPPoE session failed in spike 08: the control channel came up, but the server never saw PPP replies. It worked over a different path, so commit warns if an L2TP client's server would route through a PPP session and no underlay is set.

## /interface/l2tp-client/session

A history of this client's sessions, one row each: when it came up, when it dropped and why. Status only. Kept across reboots and updates.

**Backend:** the control plane, stored on the state dataset. A limit of 1000 sessions per client, set by `/system/logging/settings session-history`. Until that object exists, the limit is fixed at 1000.

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| client | control plane | - | MVP | The `/interface/l2tp-client` row's name |
| started, ended | Control plane | - | MVP | Empty `ended` means this is the current session |
| duration | Computed | - | MVP | |
| down-before | Computed | - | MVP | How long it was down before this session came up |
| end-reason | Log and go-l2tp events | - | MVP | Such as `LCP echo timeout`, `peer-terminated`, `link down`, `operator`, `scheduled` |
| exit-status | supervisor; pppd(8) exit code | - | MVP | Empty when pppd was taken over after a restart of the core |
| local-address, remote-address | Hooks | - | MVP | So a change of address is visible |
| local-ipv6-interface-id | Hooks | - | MVP | |
| prefix | `/ipv6/dhcp-client` on this interface | - | MVP | The prefix delegated during the session, if any |
| peer-host-name, peer-address | go-l2tp's `TunnelUpEvent`, patch 1 | - | MVP | Which server it was |
| peer-port | go-l2tp's `TunnelUpEvent` | - | MVP | |
| result-code | StopCCN or CDN | - | MVP | How the tunnel or session ended, if the protocol said |
| auth-method | Log | - | MVP | |
| mtu, mru | Hooks | - | MVP | What was negotiated |
| rx-byte, tx-byte | Interface counters at end | - | MVP | |
| attempts-before | supervisor | - | MVP | Failed attempts before this one connected |
| first-failure-reason | supervisor | - | MVP | Why the first of those failed |


## /interface/gre

A point-to-point GRE tunnel carrying IP.

**Backend:** rtnetlink, link kind `gre` (`ip6gre` for an IPv6 outer header, chosen from the address family). In-place changes through RTM_NEWLINK work with no new interface, tested per field in T-APPLY-4. The kernel's changelink starts from nothing, so a change resends every attribute, and a change of underlay resets the MTU, which then goes back on.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, interface name | required | name | netlink IFLA_IFNAME | MVP | flap | |
| comment | string | empty | comment | stored by the control plane | MVP | yes | |
| disabled | bool | no | disabled | netlink ifi_flags IFF_UP | MVP | flap | |
| mtu | int, 1280-65535, or auto | auto | mtu | netlink IFLA_MTU | MVP | yes | `auto` lets the kernel work it out from the underlying route Put back to auto, it is not written: the kernel keeps the old value until the interface is next made again (W-IF-AUTO). |
| allow-from | list of zones | empty | - | Visible row in `<zone> -> self` for the tunnel's outer protocol | MVP | yes | Opens this tunnel's outer traffic from these zones. Empty means no accept, and lint warns |
| mss-clamp | none, pmtu, or int 536-65495 | none | - | Visible row in `/firewall/mangle`, chain `mangle_fwd`, both directions, SYN and SYN-ACK | MVP | yes | Shorthand for the mangle rule, as on WireGuard |
| local-address | IP address, or `<interface>` or `<interface>@<pool>` (A-107) | none | local-address | netlink IFLA_GRE_LOCAL | MVP | flap | Required for an IPv6 outer header: the kernel's `ip6gre` with no local address takes packets in and sends none (A-1740) |
| remote-address | IP address or hostname | required | remote-address | netlink IFLA_GRE_REMOTE | MVP | flap | The control plane resolves hostnames. With no `local-address`, IPv4 is preferred, and a name with only an AAAA record leaves the tunnel waiting with "an IPv6 tunnel needs a local-address" rather than making one that can't send (A-1740) |
| interface | reference to an interface | none | - | netlink IFLA_GRE_LINK | MVP | flap | Binds the outer packets to one device |
| ttl | int, 0-255, 0 inherits | 0 | - | netlink IFLA_GRE_TTL | MVP | yes | |
| dscp | int, 0-63, or inherit | inherit | dscp | netlink IFLA_GRE_TOS | MVP | yes | The kernel field is TOS, so the value is shifted left by 2 |
| dont-fragment | bool | yes | dont-fragment | netlink IFLA_GRE_PMTUDISC | MVP | yes | Fixed TTL is incompatible with turning this off |
| ignore-df | bool | no | - | netlink IFLA_GRE_IGNORE_DF | MVP | yes | The kernel refuses it with path MTU discovery on, so it needs `dont-fragment=no`. IPv4 outer header only |
| key | uint32, or none | none | tunnel-id, key | netlink IFLA_GRE_IKEY, IFLA_GRE_OKEY, with GRE_KEY in IFLA_GRE_IFLAGS, IFLA_GRE_OFLAGS | MVP | flap | Same value both ways. Separate `ikey` and `okey` aren't exposed until asked for |
| checksum | bool | no | - | GRE_CSUM in IFLA_GRE_IFLAGS, IFLA_GRE_OFLAGS | MVP | flap | |
| sequence | bool | no | - | GRE_SEQ in IFLA_GRE_IFLAGS, IFLA_GRE_OFLAGS | MVP | flap | |
| fwmark | uint32, or none | none | - | netlink IFLA_GRE_FWMARK | MVP | yes | Same purpose as on WireGuard |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| running | rtnetlink ifi_flags | running | MVP | GRE has no signal from the far end. Use `/routing/check` |
| actual-mtu | rtnetlink IFLA_MTU | actual-mtu | MVP | |
| current-remote-address | control plane resolver | current-remote-address | MVP | |
| rx-bytes, tx-bytes, rx-errors, tx-errors | rtnetlink IFLA_STATS64 | rx-byte, tx-byte | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| monitor | Streams status | MVP |

### Validation
- **W-IF-AUTO:** `mtu` is put back to `auto` (or unset) after it had a value. Nothing is written for it, so the kernel keeps the old value until the interface is next made again. `mtu is back to auto, and the kernel keeps the old value until the interface is next made again. Disable and enable it to do that now, which drops its traffic for a moment`
- **Error:** `remote-address` and `local-address` differ in address family.
- **Error:** `dont-fragment=no` with a non-zero `ttl`. The kernel refuses this combination.
- **Error:** `ignore-df=yes` with `dont-fragment=yes`. The kernel refuses this combination too.
- **Error, routing loop:** the route to `remote-address` resolves into this tunnel.
- **Error:** two GRE tunnels with the same local, remote and key. The kernel couldn't tell them apart.
- **E-GRE-V6LOCAL:** an IPv6 `remote-address` with no `local-address` (A-1740). `a GRE tunnel to an IPv6 address sends nothing without a local-address. Set local-address to one of this box's IPv6 addresses`
- **Warning:** `local-address` isn't an address on this box.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| keepalive | Common property | The kernel has no GRE keepalive. `/routing/check` gives the same result and works on every tunnel type |
| clamp-tcp-mss | Common property | Lives in `/firewall/mangle` |
| ipsec-secret | Common property | No IPsec stack on the platform yet |
| allow-fast-path | Common property | Software flow offload is decided in `/firewall/policy` |
| Ethernet over GRE (`gretap`, and vendor-specific variants) | ip-link(8), other platforms | A layer 2 tunnel, not in the agreed paths. VXLAN covers the need, and the vendor variants don't interoperate |
| erspan, ip6erspan | ip-link(8) | Traffic mirroring, not a tunnel to route through |
| encap fou, gue, encap-sport, encap-csum, encap-remcsum | ip-link(8) | UDP encapsulation of GRE, with no use case here |
| external | ip-link(8) | Collect-metadata mode, for a control plane Flintwall doesn't have |
| encaplimit, flowlabel | ip-tunnel(8), IPv6 outer header | Rarely useful. Add if an IPv6 GRE user needs them |
| ikey, okey as separate settings | ip-link(8) | Asymmetric keys are very rare. `key` covers the normal case |

## /interface/ipip

A point-to-point IPv4-in-IPv4 tunnel.

**Backend:** rtnetlink, link kind `ipip`. As on `/interface/gre`, tested per field.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, interface name | required | name | netlink IFLA_IFNAME | MVP | flap | |
| comment | string | empty | comment | stored by the control plane | MVP | yes | |
| disabled | bool | no | disabled | netlink ifi_flags IFF_UP | MVP | flap | |
| mtu | int, 576-65535, or auto | auto | mtu | netlink IFLA_MTU | MVP | yes | Put back to auto, it is not written: the kernel keeps the old value until the interface is next made again (W-IF-AUTO). |
| allow-from | list of zones | empty | - | Visible row in `<zone> -> self` for the tunnel's outer protocol | MVP | yes | Opens this tunnel's outer traffic from these zones. Empty means no accept, and lint warns |
| mss-clamp | none, pmtu, or int 536-65495 | none | - | Visible row in `/firewall/mangle`, chain `mangle_fwd`, both directions, SYN and SYN-ACK | MVP | yes | Shorthand for the mangle rule, as on WireGuard |
| local-address | IPv4 address, or `<interface>` or `<interface>@<pool>` (A-107) | none | local-address | netlink IFLA_IPTUN_LOCAL | MVP | flap | |
| remote-address | IPv4 address or hostname | required | remote-address | netlink IFLA_IPTUN_REMOTE | MVP | flap | |
| interface | reference to an interface | none | - | netlink IFLA_IPTUN_LINK | MVP | flap | |
| ttl | int, 0-255, 0 inherits | 0 | - | netlink IFLA_IPTUN_TTL | MVP | yes | |
| dscp | int, 0-63, or inherit | inherit | dscp | netlink IFLA_IPTUN_TOS | MVP | yes | |
| dont-fragment | bool | yes | dont-fragment | netlink IFLA_IPTUN_PMTUDISC | MVP | yes | |
| fwmark | uint32, or none | none | - | netlink IFLA_IPTUN_FWMARK | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| running | rtnetlink ifi_flags | running | MVP | |
| actual-mtu | rtnetlink IFLA_MTU | actual-mtu | MVP | |
| current-remote-address | control plane resolver | current-remote-address | MVP | |
| rx-bytes, tx-bytes, rx-errors, tx-errors | rtnetlink IFLA_STATS64 | rx-byte, tx-byte | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| monitor | Streams status | MVP |

### Validation
- **W-IF-AUTO:** `mtu` is put back to `auto` (or unset) after it had a value. Nothing is written for it, so the kernel keeps the old value until the interface is next made again. `mtu is back to auto, and the kernel keeps the old value until the interface is next made again. Disable and enable it to do that now, which drops its traffic for a moment`
- **Error:** either address isn't IPv4.
- **Error:** `dont-fragment=no` with a non-zero `ttl`.
- **Error, routing loop:** the route to `remote-address` resolves into this tunnel.
- **Warning:** `local-address` isn't an address on this box.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| keepalive | Common property | No kernel support. Use `/routing/check` |
| clamp-tcp-mss | Common property | Lives in `/firewall/mangle` |
| ipsec-secret | Common property | No IPsec stack on the platform yet |
| allow-fast-path | Common property | Software flow offload is decided in `/firewall/policy` |
| mode any, mplsip | ip-link(8) | No MPLS in Flintwall |
| encap fou, gue | ip-link(8) | No use case here |
| external | ip-link(8) | Collect-metadata mode, for a control plane Flintwall doesn't have |

## /interface/sit

An IPv6-in-IPv4 tunnel, for 6in4 tunnel brokers, 6to4 and 6rd.

**Backend:** rtnetlink, link kind `sit`. As on `/interface/gre`, tested per field, except `mode`, which changelink doesn't touch, so a change recreates the tunnel.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, interface name | required | name | netlink IFLA_IFNAME | MVP | flap | |
| comment | string | empty | comment | stored by the control plane | MVP | yes | |
| disabled | bool | no | disabled | netlink ifi_flags IFF_UP | MVP | flap | |
| mtu | int, 1280-65535, or auto | auto | mtu | netlink IFLA_MTU | MVP | yes | Put back to auto, it is not written: the kernel keeps the old value until the interface is next made again (W-IF-AUTO). |
| allow-from | list of zones | empty | - | Visible row in `<zone> -> self` for the tunnel's outer protocol | MVP | yes | Opens this tunnel's outer traffic from these zones. Empty means no accept, and lint warns |
| mss-clamp | none, pmtu, or int 536-65495 | none | - | Visible row in `/firewall/mangle`, chain `mangle_fwd`, both directions, SYN and SYN-ACK | MVP | yes | Shorthand for the mangle rule, as on WireGuard |
| local-address | IPv4 address, or `<interface>` or `<interface>@<pool>` (A-107) | none | local-address | netlink IFLA_IPTUN_LOCAL | MVP | flap | |
| remote-address | IPv4 address or hostname, or any | any | remote-address | netlink IFLA_IPTUN_REMOTE | MVP | flap | Unset gives an automatic 6to4 tunnel, if the addresses are in the 6to4 prefix |
| interface | reference to an interface | none | - | netlink IFLA_IPTUN_LINK | MVP | flap | |
| ttl | int, 0-255, 0 inherits | 64 | - | netlink IFLA_IPTUN_TTL | MVP | yes | |
| dscp | int, 0-63, or inherit | inherit | dscp | netlink IFLA_IPTUN_TOS | MVP | yes | |
| dont-fragment | enum: no, inherit | inherit | dont-fragment | netlink IFLA_IPTUN_PMTUDISC | MVP | yes | `inherit` is path MTU discovery on, `no` is off |
| mode | enum: ip6ip, any | ip6ip | - | netlink IFLA_IPTUN_PROTO | MVP | recreate | Not changed by the kernel's changelink, found by test, so a change recreates the tunnel |
| prefix-6rd | IPv6 prefix | none | - | netlink IFLA_IPTUN_6RD_PREFIX, IFLA_IPTUN_6RD_PREFIXLEN | MVP | flap | With `remote-address=any`. Unset is 6to4's 2002::/16, the kernel's own. Named this way round as a setting's name starts with a letter |
| relay-prefix-6rd | IPv4 prefix | none | - | netlink IFLA_IPTUN_6RD_RELAY_PREFIX, IFLA_IPTUN_6RD_RELAY_PREFIXLEN | MVP | flap | The IPv4 bits the 6rd prefix leaves out. Unset is none |
| fwmark | uint32, or none | none | - | netlink IFLA_IPTUN_FWMARK | MVP | yes | |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| running | rtnetlink ifi_flags | running | MVP | |
| actual-mtu | rtnetlink IFLA_MTU | actual-mtu | MVP | |
| current-remote-address | control plane resolver | current-remote-address | MVP | |
| rx-bytes, tx-bytes, rx-errors, tx-errors | rtnetlink IFLA_STATS64 | rx-byte, tx-byte | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| monitor | Streams status | MVP |

### Validation
- **W-IF-AUTO:** `mtu` is put back to `auto` (or unset) after it had a value. Nothing is written for it, so the kernel keeps the old value until the interface is next made again. `mtu is back to auto, and the kernel keeps the old value until the interface is next made again. Disable and enable it to do that now, which drops its traffic for a moment`
- **Error:** `local-address` or `remote-address` isn't IPv4.
- **Error:** `dont-fragment=no` with a non-zero `ttl`.
- **Error, routing loop:** the route to `remote-address` resolves into this tunnel.
- **Error:** `6rd-prefix` is set while `remote-address` is set. 6rd is point-to-multipoint.
- **Warning:** `mtu` is below 1280.
- **Warning:** `local-address` isn't an address on this box.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| keepalive | Common property | No kernel support. Use `/routing/check` |
| clamp-tcp-mss | Common property | Lives in `/firewall/mangle` |
| ipsec-secret | Common property | No IPsec stack on the platform yet |
| ISATAP, `prl` | ip-tunnel(8); `SIT_ISATAP` | A legacy transition method, with no use on a home or small-site firewall |
| mplsip | ip-link(8) | No MPLS in Flintwall |
| encap fou, gue | ip-link(8) | No use case here |
| external | ip-link(8) | Collect-metadata mode, for a control plane Flintwall doesn't have |

## /interface/vxlan

A VXLAN segment: a layer 2 interface over UDP. It usually joins a bridge.

**Backend:** rtnetlink, link kind `vxlan`, and `bridge fdb` semantics through netlink for remote endpoints. Most attributes are fixed at creation in the kernel, so changes recreate the interface. `mtu`, `mac-address` and `vtep` change in place, tested in T-APPLY-4 and T-TUN-2.

### Settings
| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, interface name | required | name | netlink IFLA_IFNAME | MVP | flap | |
| comment | string | empty | comment | stored by the control plane | MVP | yes | |
| disabled | bool | no | disabled | netlink ifi_flags IFF_UP | MVP | flap | |
| mtu | int, 576-65535, or auto | auto | mtu | netlink IFLA_MTU | MVP | yes | `auto` is the kernel's: 1500, or with `interface` set, the underlay's MTU less 50 bytes, or 70 on IPv6, measured on 6.18.60. A number is written whatever it is, and has to fit the same way: the kernel refuses 1500 on a 1500 underlay (A-200) |
| allow-from | list of zones | empty | - | Visible row in `<zone> -> self` for the tunnel's outer protocol | MVP | yes | Opens this tunnel's outer traffic from these zones. Empty means no accept, and lint warns |
| mss-clamp | none, pmtu, or int 536-65495 | none | - | Visible row in `/firewall/mangle`, chain `mangle_fwd`, both directions, SYN and SYN-ACK | MVP | yes | Shorthand for the mangle rule, as on WireGuard |
| mac-address | MAC address, or random | random | mac-address | netlink IFLA_ADDRESS | MVP | flap | Generated from the row's permanent id, so it stays stable with nothing to store (A-29) |
| vni | int, 1-16777215 | required | vni | netlink IFLA_VXLAN_ID | MVP | recreate | |
| group | multicast address | none | group | netlink IFLA_VXLAN_GROUP, IFLA_VXLAN_GROUP6 | MVP | recreate | Needs `interface` |
| interface | reference to an interface | none | interface | netlink IFLA_VXLAN_LINK | MVP | recreate | |
| vtep | list of IP addresses | empty | vteps, remote-ip | netlink RTM_NEWNEIGH, all-zero MAC, `NLM_F_APPEND`, NDA_DST; as `bridge fdb append 00:00:00:00:00:00 dst <ip> self` | MVP | yes | Unicast flood list. A list on the object, since the agreed paths have no sub-path |
| port | int, 1-65535 | 4789 | port | netlink IFLA_VXLAN_PORT | MVP | recreate | |
| src-port-range | two ints | kernel default | - | netlink IFLA_VXLAN_PORT_RANGE | MVP | recreate | |
| local-address | IP address, or `<interface>` or `<interface>@<pool>` (A-107) | none | local-address | netlink IFLA_VXLAN_LOCAL, IFLA_VXLAN_LOCAL6 | MVP | recreate | |
| ttl | int, 0-255, or auto | auto | ttl | netlink IFLA_VXLAN_TTL | MVP | recreate | `auto` is written as 0, which the kernel takes as the route's hop limit and reports back as 0, so a TTL set back to `auto` doesn't stay (A-200) |
| dscp | int, 0-63, or inherit | 0 | dscp | netlink IFLA_VXLAN_TOS | MVP | recreate | |
| dont-fragment | enum: unset, set, inherit | unset | dont-fragment | netlink IFLA_VXLAN_DF | MVP | recreate | IPv4 outer header only |
| flowlabel | int | 0 | - | netlink IFLA_VXLAN_LABEL | MVP | recreate | IPv6 outer header only |
| checksum | bool | no | checksum | netlink IFLA_VXLAN_UDP_CSUM | MVP | recreate | IPv4 outer header only |
| udp6-zero-checksum-tx | bool | no | - | netlink IFLA_VXLAN_UDP_ZERO_CSUM6_TX | MVP | recreate | |
| udp6-zero-checksum-rx | bool | no | - | netlink IFLA_VXLAN_UDP_ZERO_CSUM6_RX | MVP | recreate | |
| rem-csum | enum: none, rx, tx, both | none | rem-csum | netlink IFLA_VXLAN_REMCSUM_RX, IFLA_VXLAN_REMCSUM_TX | MVP | recreate | |
| learning | bool | yes | learning | netlink IFLA_VXLAN_LEARNING | MVP | recreate | |
| ageing | int, seconds | 300 | - | netlink IFLA_VXLAN_AGEING | MVP | recreate | |
| max-fdb-size | int, 0 is unlimited | 4096 | max-fdb-size | netlink IFLA_VXLAN_LIMIT | MVP | recreate | The default follows the usual platform value, not the kernel's unlimited |
| proxy | bool | no | - | netlink IFLA_VXLAN_PROXY | MVP | recreate | ARP proxy in the driver |
| rsc | bool | no | - | netlink IFLA_VXLAN_RSC | MVP | recreate | Route short circuit |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| running | rtnetlink ifi_flags | running | MVP | |
| actual-mtu | rtnetlink IFLA_MTU | actual-mtu | MVP | |
| mac-address | rtnetlink IFLA_ADDRESS | mac-address | MVP | |
| fdb | netlink RTM_GETNEIGH on the interface | fdb | MVP | Learned MACs and their remote endpoints |
| rx-bytes, tx-bytes, rx-errors, tx-errors | rtnetlink IFLA_STATS64 | rx-byte, tx-byte | MVP | |

### Actions
| Action | What it does | Tier |
|---|---|---|
| monitor | Streams status | MVP |
| flush-fdb | Removes learned FDB entries | MVP |

### Validation
- **Error:** `vni` is missing or out of range.
- **Error:** `group` and `vtep` are both set. The kernel also rejects `group` with a unicast remote.
- **Error:** `group` is set without `interface`.
- **Error:** `group` isn't a multicast address.
- **Error:** `vtep` addresses differ in family from `local-address`.
- **E-VX-V6LOCAL:** an IPv6 `vtep` with no `local-address` and no `group` (A-3072). The kernel takes the outer family from the local address or the group, and cannot make the segment without one (address family not supported). `a VXLAN segment to IPv6 vteps can't be created without a local-address. Set local-address to one of this box's IPv6 addresses`
- **Error:** two VXLAN interfaces share `vni`, `port` and local address.
- **Warning:** `mtu` plus 50 (or 70 on IPv6) exceeds the underlay's MTU.
- **Warning:** no `group` and no `vtep`, with `learning=no`. The interface can't reach anyone.

### Omitted
| Setting | Where it comes from | Why it is left out |
|---|---|---|
| bridge, bridge-pvid | Common properties | Bridge membership lives in `/interface/bridge/port` |
| arp, arp-timeout | Common properties | Per-interface ARP behaviour lives in `/ip/settings` |
| allow-fast-path | Common property | Software flow offload is decided in `/firewall/policy` |
| hw | Common property | Hardware VXLAN offload belongs to the NIC driver, and the target has no switch chip |
| vtep-vrf | Common property | No VRF object in the agreed paths |
| vteps-ip-version | Common property | Inferred from the addresses |
| loop-protect and related fields | Common properties | A proprietary loop-detection protocol. STP on `/interface/bridge` does this job |
| group-policy (gbp), gpe, external, vnifilter | ip-link(8), if_link.h | For controllers and overlays Flintwall doesn't have |
| l2miss, l3miss | ip-link(8) | Notifications for an external control plane |
| localbypass, ttl-inherit, remcsum-nopartial, label-policy, reserved-bits, mc-route | if_link.h | Rarely useful. Add when needed |

## Left out of this file

Whole features, not rows.

| Feature | Where it comes from | Why it is left out |
|---|---|---|
| L2TP server (LNS) | Common VPN feature | Later. Flintwall dials out, and doesn't terminate users. Would need a daemon that go-l2tp doesn't provide, and a larger network-facing surface |
| PPPoE server | Common access feature | Omit. A firewall is the subscriber end of the line here, and an access concentrator is a different product role |
| OpenVPN | Common VPN | Later, as an addon if at all. WireGuard covers routed tunnels with far less code. Adds a large userspace daemon and a TLS stack |
| SSTP | Common VPN | Omit. TLS-wrapped PPP, mainly for one client OS. Linux support relies on a third-party daemon, not in the platform list |
| PPTP | Common legacy VPN | Omit. MS-CHAP and MPPE are broken, so offering it is a trap |
| IPsec | Common VPN | Later, as its own object and spec. No IKE daemon is in the platform list yet. `use-ipsec` on the L2TP client is reserved for it |
| ZeroTier | Overlay network | Omit from the core. Third-party control plane and daemon. Would be an addon using `managed-by` style dynamic entries |
| Vendor-specific Ethernet-over-GRE tunnels | Other platforms | Omit. Non-standard. VXLAN is the standard equivalent |
| Static L2TPv3 pseudowires | `ip l2tp` | Omit. See `/interface/l2tp-client` |
| `/ppp/profile`, `/ppp/secret`, `/ppp/active` | Common PPP menus | Omit. Not in the agreed paths. Client settings are on each client, and secrets belong to a PPP server |

## Evidence

Read for this file: pppd(8), and ppp source at tag v2.5.2 (`pppd/plugins/pppoe/plugin.c`, `discovery.c`, `pppoe.h`, `pppol2tp.c`, `lcp.c`, `pppd.h`, `options.c`); go-l2tp source and docs at master (`l2tp/`, `cmd/kl2tpd/`, `pppoe/`, `doc/`); xl2tpd source and `xl2tpd.conf(5)` at master; wg(8), wg-quick(8) and its Linux script; wgctrl `wgtypes`; kernel `drivers/net/wireguard/netlink.c`, `drivers/net/ppp/pppoe.c`, `include/uapi/linux/l2tp.h`, `if_tunnel.h`, `if_link.h`, `Documentation/networking/l2tp` and `ip-sysctl`; ip-l2tp(8), ip-tunnel(8), ip-link(8), bridge(8), rtnetlink(7); RFC 2661, RFC 3931, RFC 4638; pkgs.alpinelinux.org for package and file listings on edge and v3.22. Property names under **Known as** were checked against current platform CLI references.

Open items, also marked `(unverified)` where they occur:

- `l2tp-udp-port` wasn't found as a client property in the references consulted. The setting stays because the server's port must be configurable.
- `responder` is an approximation on Linux, since the kernel has no such flag.
- A changed preshared key taking effect at the next handshake is inferred, not read in the kernel source. Tested only as far as the kernel holding the new key.
- Whether Alpine's xl2tpd is built for kernel mode.
- Whether the L2TP kernel data plane inherits `SO_MARK` from the tunnel socket.
- Firmware Revision as an L2TPv3 AVP.
- Whether go-l2tp's `pppoe` package can be reused for `scan` as it stands.

## Codes with no section of their own

Codes the checks raise that no object section above describes, in order. Each says what it is about; the object or setting is in the message the operator sees.

| Code | Kind | What it says |
|---|---|---|
| E-PPP-10 | error | A PPP MTU needs a parent MTU at least 8 bytes larger, so a PPP MTU of 1500 needs a parent of 1508. |
| E-PPP-6 | error | A PPP client sets only one of lcp-echo-interval and lcp-echo-failure; set both, or neither so that keepalive-timeout decides. |
| E-PPP-7 | error | A PPP client's allow list is empty; it must name at least one authentication method. |
| E-PPP-8 | error | A PPP client names a routing table (its table or its underlay-table) that has no row in /routing/table. |
| E-PPP-9 | error | A PPPoE client's parent interface is not in the configuration, so there is no link to run the session over. |
| W-PPP-1 | warning | A PPP client has no LCP echoes, so a session whose far end silently dies is not noticed. |
| W-PPP-2 | warning | Only pap and mschap1 are allowed, which are weak, and the segment may be shared. |
| W-PPP-3 | warning | The setting max-mtu and max-mru differ, and the interface MTU is the smaller of the two. |
| W-PPP-4 | warning | The MTU is below 1280 with IPv6 on, and IPv6 needs 1280, so the kernel takes IPv6 off the interface. |
| W-PPP-5 | warning | The PPPoE parent interface is a bridge port, so PPPoE on the port itself usually will not see the frames. |
| W-PPP-6 | warning | Another client on the same parent asks for the same service and concentrator, so both would take the same offer. |
| E-PPP-11 | error | The PPP action needs a client to act on, and none was named. |
| E-PPP-12 | error | A PPP client action was refused because the interface has no Ethernet address to send PPPoE discovery on, or the client is not running because it is disabled or its commit has not applied. |

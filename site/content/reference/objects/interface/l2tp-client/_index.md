---
title: "L2TP clients"
description: "An L2TPv2 client over UDP, with the kernel carrying the data and pppd the PPP session inside."
object: "/interface/l2tp-client"
generated: true
---

Path: `/interface/l2tp-client`

An L2TPv2 client over UDP, with the kernel carrying the data and pppd the PPP session inside. Its server's address is looked up on every attempt, and an underlay route keeps the tunnel's own packets out of it.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | restart | Ends the session and the tunnel, with a CDN and a StopCCN, and keeps the config. |
| `name` | text, up to 15 characters |  | restart | **required** The PPP interface's name. |
| `connect-to` | address or name |  | restart | **required** The server: an address, or a name looked up on every attempt. |
| `connect-family` | one of any, ipv4, ipv6 | `any` | restart | Which of a name's addresses to try, each in turn. |
| `l2tp-udp-port` | int, 1 to 65535 | `1701` | restart | The server's UDP port. |
| `host-name` | text, up to 64 characters | `flintwall` | restart | Our Host Name AVP. Mandatory in the protocol, and not the system identity, which stays off WAN links. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Authentication {#group-authentication}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `user` | text, up to 255 characters |  | restart | **required** The login. |
| `password` | secret |  | restart | Write-only. Reaches pppd through a pipe, never argv or a file. A secret: shown as a reference, never as its value. |
| `pap-restart` | int, 1 to 2147483647 s |  | restart | How long to wait for an answer to a PAP request. Unset leaves the pppd default. |
| `pap-max-authreq` | int, 1 to 2147483647 |  | restart | PAP requests before giving up. Unset leaves the pppd default. |
| `allow` | list of one of mschap2, mschap1, chap, pap, no repeats, at most 4 | `["mschap2","chap"]` | restart | Methods the peer may ask for. EAP is always refused. The default is the strong two: pap sends the password in clear and mschap1 is broken, so both are a choice to add. |

### Underlay {#group-underlay}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `src-address` | text, up to 80 characters |  | restart | The tunnel socket's source: an address on this box. \<interface> and \<interface>@\<pool> are refused for now. |
| `underlay-gateway` | address |  | live | A host route to the server by this gateway, put in before dialling. |
| `underlay-interface` | text, up to 15 characters |  | live | A host route to the server out of this interface. |
| `underlay-table` | reference to `/routing/table`, or one of main, local, default | `main` | live | The host route's table, with underlay-fallback=yes. A strict underlay has a table of its own. |
| `underlay-distance` | int, 1 to 255 | `1` | live | The host route's distance. |
| `underlay-fallback` | yes or no | `false` | live | no: the host route goes in a managed table of the client's own, underlay-\<name>, with a blackhole behind it and a rule for this box's own packets to the server, so the tunnel goes by its underlay or nowhere. yes: the route goes in underlay-table, and with the underlay gone the tunnel may follow another way out. |

### Tunnel {#group-tunnel}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `random-source-port` | yes or no | `true` | restart | A random UDP source port. Off is 1701, which some servers and NATs insist on. |
| `retry-timeout` | duration, 100ms to 1m | `1s` | restart | The first wait for a control message's ack, doubling on each retry. |
| `window-size` | int, 1 to 65535 count | `4` | restart | Our Receive Window Size AVP: control messages the server may have unacked. |
| `framing-caps` | list of one of sync, async, no repeats, at most 2 | `["sync","async"]` | restart | Our Framing Capabilities AVP. |
| `reorder-timeout` | duration, 0s to 1m | `0s` | restart | How long out-of-order data waits to be put in order, with sequencing. 0 is off. |

### IPv4 {#group-ipv4}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `use-ipv4` | one of no, yes, required | `yes` | restart | no makes an IPv6-only session. required ends the session if IPCP doesn't open in 30 s. |
| `peer-address-policy` | one of require, optional | `require` | restart | optional lets a peer that tells no address keep the session, with 10.64.64.64 for it. |
| `add-default-route` | yes or no | `false` | live | A default route through the session, as a dynamic /ip/route row. |
| `default-route-distance` | int, 1 to 255 | `1` | live | Its distance. |
| `default-route-table` | reference to `/routing/table`, or one of main, local, default | `main` | live | Its table. |
| `default-route-pref-src` | IPv4 address |  | live | Its preferred source. Without one, the session's own address. |
| `default-route-check` | reference to `/routing/check` |  | live | A /routing/check that keeps the default only while it's up, as a route's check does: for a session that stays up while what's past it is dead, which a keepalive doesn't see. |
| `local-address` | IPv4 address |  | restart | Ask the peer for this IPv4 address. It may give another, which is taken. |
| `use-peer-dns` | one of no, yes, exclusively | `no` | live | Whether offered DNS servers are used: yes puts them in /ip/dns/dynamic-server, after /ip/dns servers, while the session is up, and exclusively leaves /ip/dns servers out meanwhile. Offered servers show in dns-offered either way. |

### IPv6 {#group-ipv6}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `use-ipv6` | one of no, yes, required | `yes` | restart | IPv6CP. required ends the session if IPv6CP doesn't open in 30 s. |
| `peer-address-policy6` | one of require, optional | `require` | restart | optional lets a peer that tells no interface identifier keep the session. |
| `ipv6-interface-id` | text, up to 39 characters, or one of auto, persistent, from-ipv4 | `auto` | restart | Our IPv6CP identifier: auto, persistent across reconnects, from-ipv4, or written as ::1:2:3:4. |
| `add-default-route6` | yes or no | `false` | live | A default route by the peer's link-local address, for a peer that sends no router advertisement. |
| `default-route6-table` | reference to `/routing/table`, or one of main, local, default | `main` | live | Its table. |
| `default-route6-distance` | int, 1 to 255 | `1` | live | Its distance. |
| `default-route6-pref-src` | text, up to 80 characters |  | live | Its preferred source: an address, or \<interface>@\<pool>, which follows a delegated prefix. |
| `default-route6-check` | reference to `/routing/check` |  | live | A /routing/check that keeps this default only while it's up. A default learned from router advertisements has none (see accept-ra-defrtr). |
| `accept-ra` | yes or no | `true` | live | Router advertisements from the peer: accept_ra 2, as forwarding is on, or 0. |
| `accept-ra-defrtr` | yes or no | `true` | live | Whether a default route is learned from them. |
| `ipv6-autoconf` | yes or no | `true` | live | A SLAAC address from their prefixes. |
| `ra-default-metric` | int, 1 to 4294967295 | `1024` | live | The metric of a default route learned from advertisements. |

### MTU {#group-mtu}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `max-mtu` | int, 576 to 1500 bytes, or one of auto | `auto` | restart | pppd's mtu. The interface MTU is the least of this, max-mru and the peer's MRU. |
| `max-mru` | int, 576 to 1500 bytes, or one of auto | `auto` | restart | pppd's mru. Also limits the interface MTU. |
| `mss-clamp` | int, 536 to 65495 bytes, or one of none, pmtu | `none` | live | Shorthand for a clamp in both directions, shown as a mangle row in compile. |

### Session {#group-session}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `max-session-time` | duration, 1s to 365d, or one of unlimited | `unlimited` | restart | Ends a session that has lasted this long. pppd's maxconnect. |
| `idle-timeout` | duration, 1s to 365d, or one of unlimited | `unlimited` | restart | Ends a session with no traffic for this long. The supervisor then dials again. |
| `active-filter` | text, up to 1024 characters |  | restart | A pcap filter: the packets that count as traffic for idle-timeout. |

### Keepalive {#group-keepalive}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `hello-interval` | int, 1 to 2147483647 s, or one of none | `60` | restart | L2TP hellos, which find a dead tunnel and keep NAT mappings alive. |
| `max-retries` | int, 1 to 2147483647 | `5` | restart | Retries of a control message before the tunnel is given up. |
| `keepalive-timeout` | int, 1 to 2147483647 s, or one of none | `30` | restart | How long an unresponsive session takes to be declared dead: LCP echoes every 5 s. none sends none. |
| `lcp-echo-interval` | int, 1 to 2147483647 s |  | restart | With lcp-echo-failure, overrides keepalive-timeout. |
| `lcp-echo-failure` | int, 1 to 2147483647 |  | restart | Echoes unanswered before the session is dead. |
| `lcp-echo-adaptive` | yes or no | `false` | restart | Send an echo only when nothing was received since the last. |

### Reconnect {#group-reconnect}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `reconnect-delay` | duration, 0s to 1m | `1s` | live | Wait before the first redial. |
| `reconnect-max-delay` | duration, 1s to 10m | `30s` | live | The delay doubles on each failure, up to this. |
| `maxfail` | int, 0 to 2147483647 | `0` | live | Failed attempts before giving up. 0 never gives up. |
| `reconnect-at` | text, up to 5 characters, or one of none | `none` | live | Ends the session and dials again at this time each day, so a forced reconnect can be at a quiet hour. |

### Multilink {#group-multilink}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `mrru` | int, 1500 to 65535, or one of none | `none` | restart | Multilink reassembly on one link. The peer has to agree, and status says whether it did. |
| `mp-short-seq` | yes or no | `false` | restart | 12-bit multilink sequence numbers. Only with mrru. |
| `mp-endpoint` | text, up to 64 characters, or one of auto | `auto` | restart | The endpoint discriminator, in pppd's form. auto leaves pppd's. Only with mrru. |

### LCP {#group-lcp}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `lcp-restart` | int, 1 to 2147483647 s | `1` | restart | Seconds between LCP requests. Lower than pppd's 3, so a peer that's back is found quickly. |
| `lcp-max-configure` | int, 1 to 2147483647 |  | restart | Configure-Requests before giving up. Unset leaves the pppd default. |
| `lcp-max-failure` | int, 1 to 2147483647 |  | restart | Configure-Naks before rejecting. Unset leaves the pppd default. |
| `lcp-max-terminate` | int, 1 to 2147483647 | `1` | restart | Terminate-Requests to a peer that's probably gone. |

### IPCP {#group-ipcp}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `ipcp-restart` | int, 1 to 2147483647 s |  | restart | Seconds between IPCP (IPv4) requests. Unset leaves the pppd default. |
| `ipcp-max-configure` | int, 1 to 2147483647 |  | restart | IPCP Configure-Requests sent before giving up. Unset leaves the pppd default. |
| `ipcp-max-failure` | int, 1 to 2147483647 |  | restart | IPCP Configure-Naks accepted before the request is rejected. Unset leaves the pppd default. |
| `ipcp-max-terminate` | int, 1 to 2147483647 |  | restart | IPCP Terminate-Requests sent to a peer that does not answer. Unset leaves the pppd default. |

### IPv6CP {#group-ipv6cp}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `ipv6cp-restart` | int, 1 to 2147483647 s |  | restart | Seconds between IPv6CP requests: shorter asks a slow concentrator again sooner. Unset leaves the pppd default. |
| `ipv6cp-max-configure` | int, 1 to 2147483647 |  | restart | IPv6CP Configure-Requests sent before giving up. Unset leaves the pppd default. |
| `ipv6cp-max-failure` | int, 1 to 2147483647 |  | restart | IPv6CP Configure-Naks accepted before the request is rejected. Unset leaves the pppd default. |
| `ipv6cp-max-terminate` | int, 1 to 2147483647 |  | restart | IPv6CP Terminate-Requests sent to a peer that does not answer. Unset leaves the pppd default. |

### Compression {#group-compression}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `use-compression` | yes or no | `false` | restart | Let CCP negotiate deflate or BSD compression. Off sends noccp. |
| `vj-compression` | yes or no | `false` | restart | Van Jacobson TCP/IP header compression. Off sends novj. |
| `field-compression` | yes or no | `true` | restart | Address, control and protocol field compression. Off sends noaccomp and nopcomp. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `status` | state | disabled, waiting-for-interface, discovering, dialing, verifying password, connected, waiting, disconnected or failed. Can be used as a trigger condition. |
| `uptime` | timespan | How long the session has been up. Left out while it is not. |
| `active-links` | gauge | Always 1. Left out when it could not be read. |
| `encoding` | text, up to 256 characters | Compression in use, empty with none. |
| `mtu` | gauge | The PPP interface's MTU, from the kernel. Can be used as a trigger condition. |
| `mru` | gauge | The MRU negotiated. |
| `local-address` | address | From IPCP. |
| `remote-address` | address | From IPCP. |
| `local-ipv6-address` | address | Link-local, from IPv6CP. |
| `remote-ipv6-address` | address | Link-local, from IPv6CP. |
| `lcp-state` | state | initial, req-sent, ack-rcvd, ack-sent, opened or terminating. |
| `ipcp-state` | state | As lcp-state, stopped after the family went down, or off. |
| `ipv6cp-state` | state | As lcp-state, stopped after the family went down, or off. |
| `auth-method` | text, up to 256 characters | pap, chap, mschap1, mschap2 or none. |
| `ppp-peer-name` | text, up to 256 characters | The name in the peer's CHAP challenge, another view of who it is. CHAP only. |
| `negotiated-options` | list of text, up to 256 characters, at most 64 | MRU, magic number, compression and multilink, from the final ConfAcks. |
| `multilink` | text, up to 256 characters | off, negotiated \<mrru>, or refused by peer. |
| `dns-offered` | list of text, up to 256 characters, at most 4 | DNS servers the peer offered. |
| `dns-refused` | list of text, up to 256 characters, at most 4 | Offered DNS servers that were not used, and why: loopback, multicast, link-local, unspecified or the box's own address. |
| `local-ipv6-interface-id` | text, up to 256 characters | The low 64 bits of local-ipv6-address. |
| `remote-ipv6-interface-id` | text, up to 256 characters | The low 64 bits of remote-ipv6-address. |
| `lcp-rtt` | text, up to 256 characters | LCP echo round trips: last, average and worst over 5 minutes, and echoes lost. |
| `rx-bytes` | counter | From the kernel, for this session. |
| `tx-bytes` | counter | From the kernel, for this session. |
| `rx-packets` | counter | From the kernel. |
| `tx-packets` | counter | From the kernel. |
| `last-disconnect-reason` | text, up to 256 characters | Why the last session ended, with when. |
| `last-failure-reason` | text, up to 256 characters | Why the last attempt that didn't connect failed. |
| `last-exit-status` | text, up to 256 characters | pppd's last exit code, with what pppd(8) calls it. |
| `last-session-duration` | timespan | How long the last session lasted. |
| `reconnect-count` | counter | Sessions since boot. |
| `retry-state` | text, up to 256 characters | While down: what the supervisor is doing. |
| `attempt` | gauge | The attempt in progress, since the last session. |
| `next-retry` | text, up to 256 characters | When it tries next. |
| `last-down-for` | timespan | How long the last outage lasted. |
| `peer-host-name` | text, up to 256 characters | The server's Host Name AVP, its equivalent of an AC name. Chosen by whoever answers. |
| `peer-vendor-name` | text, up to 256 characters | Its Vendor Name AVP, if sent. |
| `peer-firmware-revision` | text, up to 256 characters | Its Firmware Revision AVP, if sent. |
| `peer-address` | address | Where the server answers from. |
| `peer-port` | gauge | Its UDP port. Left out when it could not be read. |
| `tunnel-local-address` | address | The tunnel socket's source. |
| `tunnel-local-port` | gauge | Its port. Left out when it could not be read. |
| `peer-framing-caps` | text, up to 256 characters | sync, async. |
| `peer-bearer-caps` | text, up to 256 characters | digital, analog, if sent. |
| `peer-receive-window` | gauge | Its Receive Window Size, 4 if not sent. Left out when it could not be read. |
| `local-tunnel-id` | id | Ours. Left out when it could not be read. |
| `peer-tunnel-id` | id | The server's. Left out when it could not be read. |
| `local-session-id` | id | Ours. Left out when it could not be read. |
| `peer-session-id` | id | The server's. Left out when it could not be read. |
| `control-retransmits` | counter | Control messages sent again for want of an ack, on the tunnel up now. |
| `control-rx-dropped` | counter | Control frames and messages dropped before they were used, on the tunnel up now: another tunnel's id, a sequence number outside the window or seen already, or a message that failed the checks. A count that climbs is a peer that is spoofing, reordering or broken. |
| `rx-seq-discards` | counter | Sequence errors, from the kernel. |
| `rx-oos-packets` | counter | Out of sequence, from the kernel. |
| `send-sequencing` | yes or no | Whether the kernel puts sequence numbers on our data, which follows the server's own. |
| `recv-sequencing` | yes or no | Whether the kernel drops the server's data without sequence numbers. |
| `rx-errors` | counter | From the kernel's L2TP session. |
| `tx-errors` | counter | From the kernel's L2TP session. |
| `last-result-code` | text, up to 256 characters | The last StopCCN's or CDN's result, decoded. |
| `last-error-code` | text, up to 256 characters | Its error code, decoded. |
| `last-error-message` | text, up to 256 characters | Its message. |
| `peer-protocol-version` | text, up to 256 characters | Its Protocol Version AVP. |
| `rx-cookie-discards` | counter | Data with the wrong cookie, from the kernel. |
| `rx-invalid` | counter | Data the kernel couldn't take as L2TP. |
| `resolved-connect-to` | text, up to 256 characters | The address this attempt used. |
| `underlay-route-state` | text, up to 256 characters | off, installed, or withheld with why. |
| `underlay-mode` | text, up to 256 characters | strict, with the table the route is in; fallback, with underlay-table; or off, with no underlay-* setting. |
| `effective-max-mtu` | text, up to 256 characters | The max-mtu in use, and where it came from: explicit, or the default for the underlay's family. |
| `effective-max-mru` | text, up to 256 characters | The max-mru in use, and where it came from. |

## Actions

### `monitor` {#action-monitor}

Returns the status.

### `reconnect` {#action-reconnect}

Ends the session and the tunnel, and dials again now.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/interface/l2tp-client` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/interface/l2tp-client` | Stage a new row. |
| `GET` | `/rest/interface/l2tp-client/{selector}` | Read one row. |
| `PATCH` | `/rest/interface/l2tp-client/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/interface/l2tp-client/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/interface/l2tp-client/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/interface/l2tp-client/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/interface/l2tp-client/{selector}/action/monitor` | Run `monitor`. |
| `POST` | `/rest/interface/l2tp-client/{selector}/action/reconnect` | Run `reconnect`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/interface/l2tp-client/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/interface/l2tp-client/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/interface/l2tp-client` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "connect-to": "2001:db8::1",
  "user": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/interface/l2tp-client/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "host-name": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `monitor` {#rest-action-monitor}

Takes no arguments: send no body, or `{}`.

#### `reconnect` {#rest-action-reconnect}

Takes no arguments: send no body, or `{}`.


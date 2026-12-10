---
title: "Connection tracking"
description: "Connection tracking settings, each one sysctl or, under Helpers, one parameter of a helper's module."
object: "/firewall/conntrack"
generated: true
---

Path: `/firewall/conntrack`

Connection tracking settings, each one sysctl or, under Helpers, one parameter of a helper's module. A sysctl left unset is written as its default, so removing a setting puts the kernel back.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `max-entries` | int, 1 to 2147483647 |  | live | The most connections tracked at once (nf_conntrack_max). A new connection past it is dropped. Unset, it is RAM / 16 KiB: 262,144 at 4 GB, about 105 MiB of kernel memory. The kernel's own default there is only 65,536. |
| `buckets` | int, 1024 to 1048576 |  | flap | Size of the connection table's hash (nf_conntrack_buckets): more buckets mean faster lookups and more memory. Unset, it follows max-entries, within 1,024 to 1,048,576. |
| `expect-max` | int, 1 to 2147483647 |  | live | The most expected connections helpers may have waiting at once (nf_conntrack_expect_max), such as FTP data connections not yet opened. Unset, the kernel's own value worked out from RAM at boot: 4,096 above 4 GiB. |
| `acct` | yes or no | `true` | live | Count bytes and packets for each connection, which the connection list and the connection-bytes match need. The kernel's own default is off. Costs a little CPU. |
| `timestamp` | yes or no | `true` | live | Record when each connection started, which its age needs. The kernel's own default is off. |
| `events` | one of no, yes, auto | `auto` | live | Whether the kernel sends connection events (new, updated, destroyed) to programs that listen, such as the connection log. auto turns them on only while a listener exists, which saves CPU. yes and no force it. |
| `checksum` | yes or no | `true` | live | Check packets' checksums, and mark ones with a bad checksum invalid, which the policy then drops. The kernel's default is on. |
| `log-invalid` | one of none, 1, 6, 17, 41, 136, 255 | `none` | live | Log packets connection tracking calls invalid to the kernel log, for one protocol: its number (1 ICMP, 6 TCP, 17 UDP, 41 IPv6, 136 UDPLite) or 255 for all. none logs none. Heavy on a busy box. |
| `loose-tcp-tracking` | yes or no | `true` | live | Pick up an established TCP connection in the middle, from packets that aren't a SYN, as if it had started here. Needed so connections survive a restart of the firewall or a failover. Off drops them as invalid. |
| `liberal-tcp-tracking` | yes or no | `false` | live | Make connection tracking treat a TCP packet as valid unless it is a RST out of the window, whatever its sequence numbers. For troubleshooting a broken TCP stack: it weakens the checks. |
| `ignore-invalid-rst` | yes or no | `false` | live | Ignore a TCP RST that is out of the window, so it doesn't change the connection's state or end it (nf_conntrack_tcp_ignore_invalid_rst). Guards against forged resets. |
| `tcp-max-retrans` | int, 0 to 255 | `3` | live | How many times a TCP packet may be retransmitted with no ACK before the connection's timer drops to tcp-max-retrans-timeout (nf_conntrack_tcp_max_retrans). |

### Timeouts {#group-timeouts}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `tcp-syn-sent-timeout` | int, 1 to 2147483647 s | `120` | live | How long a TCP connection may wait for an answer to its first SYN. In seconds. The kernel's setting is nf_conntrack_tcp_timeout_syn_sent. |
| `tcp-syn-received-timeout` | int, 1 to 2147483647 s | `60` | live | How long a TCP connection may wait in the handshake after the SYN-ACK, for the final ACK. In seconds. The kernel's setting is nf_conntrack_tcp_timeout_syn_recv. |
| `tcp-established-timeout` | int, 1 to 2147483647 s | `432000` | live | How long an idle established TCP connection is kept before it is forgotten. The default is 5 days. In seconds. The kernel's setting is nf_conntrack_tcp_timeout_established. |
| `tcp-fin-wait-timeout` | int, 1 to 2147483647 s | `120` | live | How long to keep a TCP connection after the side that opened it closed, waiting for the other side's FIN. In seconds. The kernel's setting is nf_conntrack_tcp_timeout_fin_wait. |
| `tcp-close-wait-timeout` | int, 1 to 2147483647 s | `60` | live | How long to keep a TCP connection after the other side closed, waiting for this side to close. In seconds. The kernel's setting is nf_conntrack_tcp_timeout_close_wait. |
| `tcp-last-ack-timeout` | int, 1 to 2147483647 s | `30` | live | How long to keep a TCP connection waiting for the last ACK of its close. In seconds. The kernel's setting is nf_conntrack_tcp_timeout_last_ack. |
| `tcp-time-wait-timeout` | int, 1 to 2147483647 s | `120` | live | How long to keep a closed TCP connection so late packets still match it. In seconds. The kernel's setting is nf_conntrack_tcp_timeout_time_wait. |
| `tcp-close-timeout` | int, 1 to 2147483647 s | `10` | live | How long to keep a TCP connection after it was reset or fully closed. In seconds. The kernel's setting is nf_conntrack_tcp_timeout_close. |
| `tcp-max-retrans-timeout` | int, 1 to 2147483647 s | `300` | live | How long to keep a TCP connection that has retransmitted more than tcp-max-retrans times without an ACK. In seconds. The kernel's setting is nf_conntrack_tcp_timeout_max_retrans. |
| `tcp-unacked-timeout` | int, 1 to 2147483647 s | `300` | live | How long to keep a TCP connection with sent data that is not acknowledged. In seconds. The kernel's setting is nf_conntrack_tcp_timeout_unacknowledged. |
| `udp-timeout` | int, 1 to 2147483647 s | `30` | live | How long to keep a UDP flow that has had traffic in one direction only. In seconds. The kernel's setting is nf_conntrack_udp_timeout. |
| `udp-stream-timeout` | int, 1 to 2147483647 s | `120` | live | How long to keep a UDP flow that has had traffic in both directions. In seconds. The kernel's setting is nf_conntrack_udp_timeout_stream. |
| `icmp-timeout` | int, 1 to 2147483647 s | `30` | live | How long to keep an ICMP request, such as a ping, waiting for its reply. In seconds. The kernel's setting is nf_conntrack_icmp_timeout. |
| `icmpv6-timeout` | int, 1 to 2147483647 s | `30` | live | How long to keep an ICMPv6 request, such as a ping, waiting for its reply. In seconds. The kernel's setting is nf_conntrack_icmpv6_timeout. |
| `generic-timeout` | int, 1 to 2147483647 s | `600` | live | How long to keep an idle connection of any protocol that has no timeout of its own. In seconds. The kernel's setting is nf_conntrack_generic_timeout. |
| `gre-timeout` | int, 1 to 2147483647 s | `30` | live | How long to keep a GRE flow that has had traffic in one direction only. In seconds. The kernel's setting is nf_conntrack_gre_timeout. |
| `gre-stream-timeout` | int, 1 to 2147483647 s | `180` | live | How long to keep a GRE flow that has had traffic in both directions. In seconds. The kernel's setting is nf_conntrack_gre_timeout_stream. |
| `sctp-closed-timeout` | int, 1 to 2147483647 s | `10` | live | How long to keep a closed SCTP association. In seconds. The kernel's setting is nf_conntrack_sctp_timeout_closed. |
| `sctp-cookie-wait-timeout` | int, 1 to 2147483647 s | `3` | live | How long an SCTP association may wait in the cookie-wait state, after the INIT. In seconds. The kernel's setting is nf_conntrack_sctp_timeout_cookie_wait. |
| `sctp-cookie-echoed-timeout` | int, 1 to 2147483647 s | `3` | live | How long an SCTP association may wait in the cookie-echoed state, for the COOKIE-ACK. In seconds. The kernel's setting is nf_conntrack_sctp_timeout_cookie_echoed. |
| `sctp-established-timeout` | int, 1 to 2147483647 s | `210` | live | How long to keep an idle established SCTP association. In seconds. The kernel's setting is nf_conntrack_sctp_timeout_established. |
| `sctp-shutdown-sent-timeout` | int, 1 to 2147483647 s | `3` | live | How long an SCTP association may wait in the shutdown-sent state. In seconds. The kernel's setting is nf_conntrack_sctp_timeout_shutdown_sent. |
| `sctp-shutdown-recd-timeout` | int, 1 to 2147483647 s | `3` | live | How long an SCTP association may wait in the shutdown-received state. In seconds. The kernel's setting is nf_conntrack_sctp_timeout_shutdown_recd. |
| `sctp-shutdown-ack-sent-timeout` | int, 1 to 2147483647 s | `3` | live | How long an SCTP association may wait in the shutdown-ack-sent state. In seconds. The kernel's setting is nf_conntrack_sctp_timeout_shutdown_ack_sent. |
| `sctp-heartbeat-sent-timeout` | int, 1 to 2147483647 s | `30` | live | How long an SCTP association may wait for the answer to a heartbeat. In seconds. The kernel's setting is nf_conntrack_sctp_timeout_heartbeat_sent. |
| `frag6-timeout` | int, 1 to 2147483647 s | `60` | live | How long to wait for the rest of a fragmented IPv6 packet before dropping the pieces. In seconds. The kernel's setting is nf_conntrack_frag6_timeout. |
| `offload-tcp-timeout` | int, 1 to 2147483647 s | `30` | live | How long an idle offloaded TCP connection stays in the flowtable before it goes back to the normal path. In seconds. The kernel's setting is nf_flowtable_tcp_timeout. |
| `offload-udp-timeout` | int, 1 to 2147483647 s | `30` | live | How long an idle offloaded UDP flow stays in the flowtable before it goes back to the normal path. In seconds. The kernel's setting is nf_flowtable_udp_timeout. |

### Fragments {#group-fragments}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `frag6-high-thresh` | int, 1 to 2147483647 bytes | `4194304` | live | Bytes of memory IPv6 fragment reassembly may use before new fragments are dropped (nf_conntrack_frag6_high_thresh). |
| `frag6-low-thresh` | int, 1 to 2147483647 bytes | `3145728` | live | Bytes that IPv6 fragment reassembly prunes back to once it hit the high threshold (nf_conntrack_frag6_low_thresh). Below frag6-high-thresh. |

### Helpers {#group-helpers}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `ftp-loose` | yes or no | `false` | live | FTP helper: accept the address in a PORT or PASV message even when it isn't the control connection's peer, which lets a third host open a data connection. Off is safer (nf_conntrack_ftp loose). |
| `sip-direct-media` | yes or no | `true` | live | SIP helper: allow media only to and from the hosts that did the signalling (nf_conntrack_sip sip_direct_media). |
| `sip-direct-signalling` | yes or no | `true` | live | SIP helper: allow incoming calls only from the registrar (nf_conntrack_sip sip_direct_signalling). |
| `sip-external-media` | yes or no | `false` | live | SIP helper: let media take a different route than the signalling did (nf_conntrack_sip sip_external_media). |
| `sip-timeout` | int, 1 to 2147483647 s | `3600` | live | SIP helper: how long, in seconds, an idle SIP signalling connection is kept (nf_conntrack_sip sip_timeout). |
| `h323-default-rrq-ttl` | int, 1 to 2147483647 s | `300` | live | H.323 helper: a registration's lifetime in seconds when its request gives none (nf_conntrack_h323 default_rrq_ttl). |
| `h323-gkrouted-only` | yes or no | `true` | live | H.323 helper: track only calls routed through the gatekeeper (nf_conntrack_h323 gkrouted_only). |
| `h323-callforward-filter` | yes or no | `true` | live | H.323 helper: don't expect a connection for a call forwarded to the same side (nf_conntrack_h323 callforward_filter). |
| `irc-max-dcc-channels` | int, 1 to 65535 | `8` | live | IRC helper: how many DCC offers one IRC connection may have open (nf_conntrack_irc max_dcc_channels). Read when the module loads, so a change waits for the next boot. |
| `irc-dcc-timeout` | int, 1 to 2147483647 s | `300` | live | IRC helper: how long, in seconds, a DCC offer waits to be taken up (nf_conntrack_irc dcc_timeout). Read when the module loads, so a change waits for the next boot. |
| `amanda-master-timeout` | int, 1 to 2147483647 s | `300` | live | Amanda helper: how long, in seconds, the control connection is kept (nf_conntrack_amanda master_timeout). |
| `amanda-text-search` | one of kmp, bm | `kmp` | live | Amanda helper: the text search method it uses, kmp or bm (nf_conntrack_amanda ts_algo). Read when the module loads, so a change waits for the next boot. |
| `netbios-ns-timeout` | int, 1 to 2147483647 s | `3` | live | NetBIOS name service helper: how long, in seconds, the box's broadcast query waits for answers (nf_conntrack_netbios_ns timeout). Read when the module loads, so a change waits for the next boot. |
| `snmp-timeout` | int, 1 to 2147483647 s | `30` | live | SNMP helper: how long, in seconds, the box's broadcast query waits for answers (nf_conntrack_snmp timeout). Read when the module loads, so a change waits for the next boot. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `total-entries` | gauge | How many connections are tracked now. |
| `usage-percent` | gauge | How full the connection table is, in percent: total-entries over max-entries. Near 100, new connections are dropped. |
| `stats-found` | counter | Lookups that found an existing connection, summed over all CPUs. Left out when it could not be read. |
| `stats-invalid` | counter | Packets that connection tracking judged invalid and didn't track, summed over all CPUs. Left out when it could not be read. |
| `stats-insert` | counter | Connections added to the table, summed over all CPUs. Left out when it could not be read. |
| `stats-insert-failed` | counter | Connections that could not be added, such as a clash with an existing one, summed over all CPUs. Left out when it could not be read. |
| `stats-drop` | counter | Packets dropped because their connection could not be tracked, such as with the table full, summed over all CPUs. Left out when it could not be read. |
| `stats-early-drop` | counter | Connections evicted before their timeout to make room when the table was full, summed over all CPUs. Left out when it could not be read. |
| `stats-error` | counter | ICMP and ICMPv6 packets that connection tracking's error check turned away, summed over all CPUs: an error message, such as unreachable, quoting a packet of no tracked connection, or any ICMP packet too short or, with checksum on, with a bad checksum. They go untracked, so rules see them as ct state invalid, and stats-invalid doesn't count them. Left out when it could not be read. |
| `stats-search-restart` | counter | Table lookups restarted because the table changed during them, summed over all CPUs. A high count suggests too few buckets. Left out when it could not be read. |
| `expect-count` | gauge | Expectations now, from conntrack. At expect-max, a helper's next expected connection is refused, and an alarm says so. Left out when it could not be read. |
| `expect-max` | gauge | The expect-max the kernel is using now. |
| `helper-parameters` | list of text, up to 256 characters, at most 4096 | Each helper module parameter the kernel has now, and whether it's waiting for the next boot. |

## Actions

### `reload-helper` {#action-reload-helper}

Unload a helper type's modules and load them again now, with the load-time parameters set here, rather than at the next boot. It drops the expectations and helper state the modules hold, so without confirm it says what it would drop and does nothing.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `type` | one of ftp, tftp, sip, h323, irc, pptp, sane, snmp, snmp-trap, amanda, netbios-ns |  | live | **required** The helper type whose modules to reload. |
| `confirm` | yes or no |  | live | Do it. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-FW-61` | `frag6-high-thresh` below `frag6-low-thresh` (counting the default of whichever is unset) is an error, because the kernel refuses a high threshold under the low one and the commit would fail at apply. |
| `W-FW-21` | `max-entries` much greater than `buckets` (more than 8 entries a bucket) is a warning, because long hash chains slow lookups. |
| `W-FW-22` | `acct=no` is a warning that bytes and packets disappear from `/firewall/connection`. `timestamp=no` is the same for `age`. |
| `W-FW-23` | A helper new in this commit is a warning that it opens expected connections from packet content. See /firewall/helper. |
| `W-FW-24` | `liberal-tcp-tracking=yes` is a warning. It is for troubleshooting. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/firewall/conntrack` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/firewall/conntrack` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/firewall/conntrack` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/firewall/conntrack/status` | Read the live status. |
| `POST` | `/rest/firewall/conntrack/action/reload-helper` | Run `reload-helper`. |

### Changing a row

`PATCH /rest/firewall/conntrack` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `reload-helper` {#rest-action-reload-helper}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "type": "ftp"
}
```


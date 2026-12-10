---
title: "NTP server"
description: "Serving time to named zones and prefixes."
object: "/system/ntp/server"
generated: true
---

Path: `/system/ntp/server`

Serving time to named zones and prefixes. Nobody is served unless named.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `true` | restart | Keep the configuration, but don't run it. Off by default: with this on, no time is served on port 123. |
| `allowed-zones` | list of reference to `/firewall/zone`, no repeats, at most 64 |  | live | Zones whose interfaces' prefixes are served, from /ip/address at each commit. |
| `allowed-networks` | list of reference to `/ip/dhcp-server/network`, no repeats, at most 64 |  | live | /ip/dhcp-server/network rows whose prefixes are served, so a network that is handed out time is also served it. |
| `allowed-prefixes` | list of prefix, no repeats, at most 256 |  | live | Prefixes whose clients are served time, besides the allowed zones' interfaces. |
| `denied-prefixes` | list of prefix, no repeats, at most 256 |  | live | Prefixes inside the served ones that are refused: the more specific rule wins, so a host or a subnet can be left out of a zone that is served. |
| `listen-address` | list of address, no repeats, at most 2 |  | restart | One address of each family. Empty is every address. |
| `ratelimit-interval` | int, -19 to 12 | `3` | restart | Each client's mean interval, as a power of 2 seconds. |
| `ratelimit-burst` | int, 1 to 255 packets | `8` | restart | Packets a client may send in a burst. |
| `ratelimit-leak` | int, 1 to 4 | `2` | restart | One packet in 2 to the power of this, of those over the rate limit, still gets an answer, so a client that is being limited can still tell. Higher answers fewer. |
| `ratelimit-kod` | int, 0 to 4 | `0` | restart | One packet in 2 to the power of this, of those over the limit, gets a kiss-o'-death reply, telling a well-behaved client to slow down. 0 sends none. |
| `client-log-limit` | size, 8192 to 1073741824 bytes | `524288` | restart | Memory for the list of clients the rate limit counts. Past it, the oldest are forgotten, and a busy server counts fewer clients. |
| `bind-device` | text, up to 15 characters |  | restart | Serve only on this interface, whatever the address. |
| `local-distance` | text, up to 16 characters | `1` | restart | With local-clock, the root distance in seconds the local clock claims, over the other sources'. |
| `local-orphan` | yes or no | `false` | restart | With local-clock, serve from the local clock only when no other server of this kind is reachable too, so several boxes agree on one. |
| `local-clock` | yes or no | `false` | restart | Keep serving when the upstreams are lost, at local-stratum. |
| `local-stratum` | int, 1 to 15 | `10` | restart | The stratum served from the local clock. |
| `nts-server` | yes or no | `false` | restart | Serve NTS-KE, so clients can authenticate the time. |
| `nts-certificate` | reference to `/system/certificate`, or one of management | `management` | restart | The certificate NTS-KE serves: management, the box CA's for the box's names, or a /system/certificate row with its key. |
| `nts-port` | int, 1 to 65535 | `4460` | restart | The NTS-KE port, TCP. |
| `nts-processes` | int, 0 to 64 | `1` | restart | NTS-KE helper processes. 0 serves NTS-KE in chronyd itself. |
| `max-nts-connections` | int, 1 to 100000 | `100` | restart | NTS-KE connections open at once, in each process. |
| `nts-rotate` | duration, 0s to 365d | `7d` | restart | How often the server's cookie keys change. 0s never. |
| `nts-ratelimit-interval` | int, -19 to 12 | `6` | restart | Each client's mean interval between NTS-KE connections, as a power of 2 seconds. |
| `nts-ratelimit-burst` | int, 1 to 255 packets | `8` | restart | NTS-KE connections a client may make in a burst. |
| `nts-server-name` | address or name |  | restart | The NTP server NTS-KE tells clients to use, when it isn't this one. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `expanded-prefixes` | list of prefix, at most 4096 | What's allowed, as chronyd has it. |
| `packets-received` | text, up to 65536 characters | NTP packets received from clients. |
| `packets-dropped` | text, up to 65536 characters | NTP packets dropped by the rate limit. |
| `client-log-dropped` | text, up to 65536 characters | Clients the rate limit stopped tracking. |
| `nts-ke-dropped` | text, up to 65536 characters | NTS-KE connections dropped. |
| `nts-connections` | text, up to 65536 characters | NTS-KE connections accepted. |
| `nts-certificate-fingerprint` | text, up to 65536 characters | SHA-256 of the certificate NTS-KE serves, as written for chronyd. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/ntp/server` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/ntp/server` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/ntp/server` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/ntp/server/status` | Read the live status. |

### Changing a row

`PATCH /rest/system/ntp/server` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "client-log-limit": 8192
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


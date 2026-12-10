---
title: "Router advertisements"
description: "Router advertisements on one interface, from radvd: the prefixes on it, DNS, routes and timers."
object: "/ipv6/nd"
generated: true
---

Path: `/ipv6/nd`

Router advertisements on one interface, from radvd: the prefixes on it, DNS, routes and timers.

Any number of rows. A row is named by `interface`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `interface` | text, up to 15 characters |  | live | **required** May not exist yet: radvd starts advertising when it appears. |
| `advertise` | yes or no | `true` | live | Send router advertisements on this interface. Off, none are sent and hosts here learn nothing from this box. |
| `captive-portal-url` | text, up to 2048 characters |  | live | An external captive portal's API URL, RFC 8910, as https://. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Flags {#group-flags}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `managed-address-configuration` | yes or no | `false` | live | The M (managed) flag: hosts ask DHCPv6 for their addresses. A warning is raised when no /ipv6/dhcp-server serves the interface. |
| `other-configuration` | yes or no | `false` | live | The O (other) flag: hosts ask DHCPv6 for other settings, such as DNS servers, while still making their own addresses. |

### Router {#group-router}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `ra-lifetime` | int, 0 to 65535 s |  | live | Seconds hosts keep this router as a default router: 0, or from ra-interval's max up to 9000. 0 means this box is not a default router. Unset is 3 times ra-interval's max. |
| `ra-preference` | one of low, medium, high | `medium` | live | The preference hosts give this router as a default router: low, medium or high. |
| `mtu` | int, 0 to 65535 bytes | `0` | live | The MTU hosts use on this link, in bytes, 1280 or more. 0 sends none. |
| `advertise-mac-address` | yes or no | `true` | live | Send the source link-layer address option, so hosts needn't ask for this router's MAC. |
| `remove-adv-on-exit` | yes or no | `false` | live | Have radvd send a zero router lifetime when it stops. Off, so a restart doesn't drop hosts' default route. |
| `default-router` | one of auto, always, never | `auto` | live | auto advertises ra-lifetime only while the table this LAN's traffic uses has an IPv6 default route, and a ULA-only LAN only behind nptv6, as RFC 7084 G-4, G-5 and ULA-5 ask, and 0 at once when it goes. always and never don't look. |
| `ra-src-address` | list of IPv6 address, at most 16 |  | live | Send from the first of these the interface has. Link-local, as hosts drop RAs from anything else. |

### DNS {#group-dns}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `advertise-dns` | yes or no | `true` | live | Send the dns servers to hosts as RDNSS (RFC 8106). |
| `dns` | list of text, up to 64 characters, at most 127 |  | live | DNS servers: IPv6 addresses, \<interface> for its one global IPv6 address, or \<interface>@\<pool> for its address from that pool, each followed with no commit. |
| `dns-lifetime` | int, 0 to 4294967294 s, or one of unlimited |  | live | Seconds hosts keep the DNS servers, or unlimited. Unset is 3 times ra-interval's max. |
| `dns-register` | one of none, static-only, all | `all` | live | Whether addresses hosts made for themselves on this interface are named in /ip/dns from the neighbour table. The method only names hosts with a static IPv4 lease, so static-only is all; none names nothing here, whether the row advertises or not. |
| `dnssl` | list of text, up to 253 characters, at most 64 |  | live | The DNS search domains sent to hosts, as DNSSL (RFC 8106). |
| `dnssl-lifetime` | int, 0 to 4294967294 s, or one of unlimited |  | live | Seconds hosts keep the search domains, or unlimited. Unset is 3 times ra-interval's max. |
| `dns-flush-on-exit` | yes or no | `false` | live | When radvd stops, its last RA sends the DNS servers at a lifetime of 0. |
| `dnssl-flush-on-exit` | yes or no | `false` | live | When radvd stops, its last RA sends the search list at a lifetime of 0. |

### Routes {#group-routes}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `route` | list of text, up to 64 characters, at most 64 |  | live | Route Information Options: IPv6 prefixes, or a pool's name for its whole prefix. |
| `route-lifetime` | int, 0 to 4294967294 s, or one of unlimited |  | live | Seconds hosts keep the routes, or unlimited. Unset is 3 times ra-interval's max. |
| `route-preference` | one of low, medium, high | `medium` | live | The preference hosts give every route of this entry: low, medium or high. |
| `advertise-pool-route` | yes or no | `true` | live | A route for each delegated pool a prefix here comes from, as RFC 7084 L-3 asks. |
| `route-remove-on-exit` | yes or no | `false` | live | When radvd stops, its last RA sends the routes at a lifetime of 0. |

### NAT64 {#group-nat64}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `pref64` | IPv6 prefix |  | live | The NAT64 prefix hosts should use (RFC 8781): /32, /40, /48, /56, /64 or /96. Flintwall does no NAT64, so something on the path has to translate for this prefix. |
| `pref64-lifetime` | int, 0 to 65528 s |  | live | Seconds hosts keep the NAT64 prefix. Unset is the lesser of 3 times ra-interval's max and 65528. |

### Timers {#group-timers}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `reachable-time` | int, 0 to 3600000 ms | `0` | live | Milliseconds hosts treat a neighbour as reachable after it confirms. 0 leaves it to hosts. |
| `retransmit-interval` | int, 0 to 4294967295 ms | `0` | live | Milliseconds between the neighbour solicitations hosts send. 0 leaves it to hosts. |
| `hop-limit` | int, 0 to 255 | `64` | live | The hop limit hosts put in the packets they send. 0 leaves it to hosts. |
| `ra-interval` | text, up to 16 characters | `198-600` | live | The time between unsolicited advertisements, as min-max in seconds. The max is 4 to 1800, and the min at least 3 and at most 0.75 times the max. |
| `ra-delay` | int, 1 to 65535 s | `3` | live | The least time between multicast RAs, solicited ones included. |
| `advertise-interval` | yes or no | `false` | live | Send the Advertisement Interval option, so hosts can tell sooner when this router has gone. |

### Delivery {#group-delivery}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `unicast-only` | yes or no | `false` | live | No unsolicited RAs: each solicitation is answered by unicast. For links with no multicast. |
| `unrestricted-unicast` | yes or no | `false` | live | With clients, still answer solicitations from hosts not in the list. |
| `ra-solicited-unicast` | yes or no | `true` | live | Answer a solicitation by unicast rather than multicast, as RFC 7772 recommends. |
| `clients` | list of text, up to 64 characters, at most 64 |  | live | Only these hosts, by unicast: IPv6 addresses, and ! before one to never advertise to it. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | running, waiting-for-interface, retiring, disabled, not-advertising or radvd-down. |
| `advertised-prefixes` | list of text, up to 512 characters, at most 512 | Each prefix with its lifetimes, deprecating ones too. |
| `advertised-routes` | list of text, up to 512 characters, at most 128 | Each route with its lifetime. |
| `advertised-dns` | list of text, up to 512 characters, at most 128 | The DNS servers the dns entries resolved to, and any still waiting to resolve. |
| `warnings` | list of text, up to 512 characters, at most 64 | What the commit checker said about this entry. |
| `ras-sent` | counter | Router advertisements sent on the interface. |
| `rss-received` | counter | Router solicitations received on the interface. |
| `ras-received` | counter | Router advertisements received on the interface. Above zero means another router advertises here. |
| `last-ra-sent` | time | When ras-sent last went up. |
| `other-routers` | list of text, up to 512 characters, at most 64 | Other routers heard advertising here, with their prefixes. |
| `advertised-router-lifetime` | timespan | The router lifetime going out now, after default-router. |
| `default-route` | text, up to 512 characters | With default-router auto: the table this LAN's traffic uses, and whether it has an IPv6 default route now. |

## Actions

### `send-now` {#action-send-now}

Has radvd reread its config, which sends an RA on every interface at once.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ipv6/nd` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ipv6/nd` | Stage a new row. |
| `GET` | `/rest/ipv6/nd/{selector}` | Read one row. |
| `PATCH` | `/rest/ipv6/nd/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ipv6/nd/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ipv6/nd/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ipv6/nd/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ipv6/nd/{selector}/action/send-now` | Run `send-now`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ipv6/nd/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `interface`: `/rest/ipv6/nd/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ipv6/nd` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "interface": "eth0"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ipv6/nd/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "captive-portal-url": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `send-now` {#rest-action-send-now}

Takes no arguments: send no body, or `{}`.


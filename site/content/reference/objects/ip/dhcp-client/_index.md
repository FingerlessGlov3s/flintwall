---
title: "DHCP client"
description: "A DHCPv4 client on one interface: a WAN's address, routes and servers from a lease."
object: "/ip/dhcp-client"
generated: true
---

Path: `/ip/dhcp-client`

A DHCPv4 client on one interface: a WAN's address, routes and servers from a lease. dhcpcd holds the lease, and the control plane applies it.

Any number of rows. A row is named by `interface`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `interface` | text, up to 15 characters |  | restart | **required** Any interface, including a PPP session's. A change restarts only this client. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Servers {#group-servers}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `accept-servers` | list of IPv4 prefix, at most 64 |  | restart | Only offers from these server addresses are taken. Unset takes offers from any server. |
| `reject-servers` | list of IPv4 prefix, at most 64 |  | restart | Offers from these server addresses are ignored. |

### Identity {#group-identity}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `client-id` | text, up to 400 characters | `mac` | restart | mac sends type 1 with the interface's address, duid RFC 4361's IAID and DUID, none nothing, or hex as written. |
| `host-name` | text, up to 63 characters |  | restart | Option 12: the host name sent to the server. Unset sends none, so the box's name stays off the WAN. |
| `vendor-class` | text, up to 255 characters |  | restart | Option 60: the vendor class sent to the server. Unset sends none, rather than dhcpcd's own string with the kernel's version. |
| `user-class` | text, up to 255 characters |  | restart | Option 77: the user class sent to the server. |
| `anonymous` | yes or no | `false` | restart | Follow RFC 7844's anonymity profile, which sends as little identifying information as it can. A warning names any of host-name, vendor-class and user-class it overrides. |
| `vendor-specific` | list of text, up to 600 characters, at most 32 |  | restart | Option 43, each as code,value with the value in hex bytes, such as 1,01:02. |
| `fqdn` | one of no, none, ptr, both | `no` | restart | Option 81, with host-name: no sends no FQDN option. none sends it and asks for no DNS updates; ptr and both say which DNS records the server should make: the reverse record only, or both. |

### Routes {#group-routes}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `add-default-route` | one of yes, no, special-classless | `yes` | live | yes installs the default route from the lease, no installs none, and special-classless installs only the classless (option 121) default. |
| `default-route-distance` | int, 1 to 255 | `1` | live | Distance (priority) of the default route the lease installs, as on /ip/route. |
| `default-route-table` | reference to `/routing/table`, or one of main, local, default | `main` | live | The routing table the lease's default route goes in. |
| `default-route-pref-src` | IPv4 address |  | live | The source address this box's own traffic uses on the lease's default route. |
| `default-route-check` | reference to `/routing/check` |  | live | A /routing/check that keeps the default route only while it's up, as a route's check does. A PPP client's default-route-check is the same setting. |

### Options {#group-options}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `use-peer-dns` | yes or no | `false` | live | Use the lease's option 6 servers as /ip/dns forwarders, in /ip/dns/dynamic-server, while it lasts. Option 6 is always asked for and shown in status. |
| `use-peer-ntp` | yes or no | `false` | live | Use the lease's option 42 servers as NTP sources, dynamic rows of /system/ntp/client/server, while it lasts. Option 42 is always asked for and shown in status. |
| `use-peer-routes` | yes or no | `true` | restart | Ask for option 121, and install its routes. With them, option 3 is ignored, as RFC 3442 says. |
| `use-peer-mtu` | yes or no | `false` | restart | Ask for option 26, and set the interface's MTU from it. |
| `use-broadcast` | yes or no | `false` | restart | Ask the server to broadcast its answers, for a link that loses unicast before an address is up. |
| `allow-reconfigure` | yes or no | `false` | restart | Accept FORCERENEW from the server with no authentication, which lets anything on the link make the client renew. |
| `request-address` | IPv4 address |  | restart | Option 50: ask for this address. |
| `request-options` | list of text, up to 64 characters, no repeats, at most 64 |  | restart | More options to ask the server for, by dhcpcd's option names. |
| `require-options` | list of text, up to 64 characters, no repeats, at most 64 |  | restart | Take no offer that lacks these options, by dhcpcd's option names. |
| `reject-options` | list of text, up to 64 characters, no repeats, at most 64 |  | restart | Drop these options from what the server sends before anything uses them, by dhcpcd's option names. |

### Authentication {#group-authentication}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `auth-protocol` | one of none, delayed, delayedrealm | `none` | restart | RFC 3118 delayed authentication. With one set, unauthenticated offers are refused unless allow-reconfigure is on. |
| `auth-realm` | text, up to 255 characters |  | restart | The authentication realm, for auth-protocol delayedrealm. |
| `auth-secret-id` | int, 0 to 4294967295 | `0` | restart | The id of the authentication key, as RFC 3118 sends it. |
| `auth-secret` | secret |  | restart | The key. Write-only. A secret: shown as a reference, never as its value. |

### Timers {#group-timers}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `last-lease` | yes or no | `false` | restart | After a reboot with no server answering, use the stored lease for as long as it is still within its time. |
| `request-time` | int, 0 to 2147483647 s | `180` | restart | Seconds to keep asking before giving up one round and starting again. 0 is for ever. |
| `reboot-timeout` | int, 0 to 2147483647 s | `5` | restart | Seconds to try the stored lease after a restart before asking for a new one. |
| `nodelay` | yes or no | `true` | restart | Skip the random wait before the first request. |
| `timeout` | int, 0 to 2147483647 s | `0` | restart | Seconds to keep looking for a lease before giving up. 0 keeps looking for ever. |
| `lease-time-request` | int, 0 to 4294967295 s |  | restart | Option 51: ask for a lease this many seconds long. The server decides. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `status` | one of bound, renewing, rebinding, searching, stopped, disabled, waiting-for-interface | What the client is doing: bound, renewing, rebinding, searching, stopped, disabled or waiting-for-interface. Can be used as a trigger condition. |
| `expires-after` | timespan | Time left on the lease. |
| `renew-at` | time | When the client will ask the server to renew the lease. |
| `rebind-at` | time | When the client will ask any server for the lease, if the renewal goes unanswered. |
| `last-failure-reason` | text, up to 256 characters | Why the last attempt failed, from dhcpcd's log or the timers. |
| `options` | list of text, up to 256 characters, at most 1024 | Every option received: code, name, raw hex and decoded value. |
| `refused` | list of text, up to 256 characters, at most 1024 | What the lease offered that wasn't used, and why: a route that would take over the box's own addresses, a next hop or server that can't be one, anything past the limits. |
| `address` | prefix | The leased address, with its prefix length. |
| `netmask` | text, up to 256 characters | The subnet mask the lease gave. |
| `gateway` | text, up to 256 characters | The routers the lease gave. |
| `dhcp-server` | text, up to 256 characters | The address the server identified itself by (option 54). |
| `lease-acquired` | text, up to 256 characters | When the lease began. |
| `lease-time` | text, up to 256 characters | The lease's length in seconds, as the server gave it. |
| `last-renew` | time | When it last renewed. |
| `renew-failures` | counter | Renewal times that passed with no renewal, since the last one that worked. Can be used as a trigger condition. |
| `primary-dns` | text, up to 256 characters | The first DNS server in option 6. |
| `secondary-dns` | text, up to 256 characters | The second DNS server in option 6. |
| `primary-ntp` | text, up to 256 characters | The first NTP server in option 42. |
| `secondary-ntp` | text, up to 256 characters | The second NTP server in option 42. |
| `client-id-sent` | text, up to 256 characters | The identifier actually sent, which client-id came to. |

## Actions

### `renew` {#action-renew}

Asks the lease's server to renew the lease now, as at the renewal time: a request to that server for the address held. The address is kept while the server agrees, so it is safe to run. It waits up to 10 seconds for the answer and says it: renewed, refused by the server, or no answer; a refusal or no answer counts in renew-failures and is logged. With no lease, asks for one at once. Refused when the client is not running.

### `release` {#action-release}

Releases the lease, then asks for a new one. This is the only way a release is sent.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dhcp-client` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/dhcp-client` | Stage a new row. |
| `GET` | `/rest/ip/dhcp-client/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/dhcp-client/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/dhcp-client/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/dhcp-client/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ip/dhcp-client/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ip/dhcp-client/{selector}/action/renew` | Run `renew`. |
| `POST` | `/rest/ip/dhcp-client/{selector}/action/release` | Run `release`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/dhcp-client/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `interface`: `/rest/ip/dhcp-client/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ip/dhcp-client` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "interface": "eth0"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/dhcp-client/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `renew` {#rest-action-renew}

Takes no arguments: send no body, or `{}`.

#### `release` {#rest-action-release}

Takes no arguments: send no body, or `{}`.


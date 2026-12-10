---
title: "DHCP classes"
description: "A set of clients, by what they send or where they are, which can get their own options, boot settings, lease times and limits, or be the only ones a server or pool serves."
object: "/ip/dhcp-server/class"
generated: true
---

Path: `/ip/dhcp-server/class`

A set of clients, by what they send or where they are, which can get their own options, boot settings, lease times and limits, or be the only ones a server or pool serves.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 63 characters |  | live | **required** What servers, pools and leases call it. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Match {#group-match}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `match` | one of all, any | `all` | live | Whether a client must match every match setting given, or any one. |
| `vendor-class` | text, up to 255 characters |  | live | The vendor class starts with this: option 60, or DHCPv6's 16. |
| `user-class` | text, up to 255 characters |  | live | The user class is this: option 77, or DHCPv6's 15. |
| `mac-prefix` | list of text, up to 17 characters, no repeats, at most 32 |  | live | The client's MAC starts with one of these. |
| `client-arch` | list of int, 0 to 65535, no repeats, at most 16 |  | live | The client's architecture, option 93 or DHCPv6's 61, is one of these: 0 BIOS, 7 and 9 x86-64 UEFI, 11 ARM64 UEFI, 16 HTTP UEFI. |
| `interface` | text, up to 15 characters |  | live | The request came in on this interface. |
| `expression` | text, up to 1024 characters |  | live | A Kea classification expression, for anything else. |
| `circuit-id` | text, up to 512 characters |  | live | The relay's circuit id, option 82's first sub-option, is this. |
| `remote-id` | text, up to 512 characters |  | live | The relay's remote id, option 82's second sub-option, is this. |
| `relay-address` | list of IPv4 address, no repeats, at most 16 |  | live | The relay's address, giaddr, is one of these. |

### Gives {#group-gives}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `dhcp-options` | list of text, up to 63 characters, no repeats, at most 64 |  | live | Options its members get. |
| `lease-time` | duration, 10s to 49710d6h28m14s, or one of unlimited, or one of server | `server` | live | Its members' lease time. |
| `min-lease-time` | duration, 10s to 49710d6h28m14s, or one of unlimited, or one of server | `server` | live | The shortest its members may ask for. |
| `max-lease-time` | duration, 10s to 49710d6h28m14s, or one of unlimited, or one of server | `server` | live | The longest its members may ask for. |
| `drop` | yes or no | `false` | live | Answer its members nothing at all. |
| `next-server` | IPv4 address, or one of none | `none` | live | Its members' boot server, siaddr. |
| `boot-file-name` | text, up to 128 characters |  | live | Its members' boot file. |
| `boot-server-name` | text, up to 64 characters |  | live | Its members' boot server's name. |
| `offer-lifetime` | duration, 1s to 1h, or one of server | `server` | live | How long an address offered to a member is held. |

### Limits {#group-limits}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `packet-rate-limit` | int, 1 to 1000000 packet/s, or one of unlimited | `unlimited` | live | Packets a second its members are answered, all together; the rest are dropped. |
| `lease-limit` | int, 1 to 16777216, or one of unlimited | `unlimited` | live | The most leases its members hold at once. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `used-by` | list of text, up to 256 characters | Servers, pools and static leases naming it. |
| `active-leases` | gauge | Leases now held by its members. |
| `kea-test` | text, up to 256 characters | The classification expression Kea is actually given, built from the match settings. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dhcp-server/class` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/dhcp-server/class` | Stage a new row. |
| `GET` | `/rest/ip/dhcp-server/class/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/dhcp-server/class/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/dhcp-server/class/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/dhcp-server/class/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ip/dhcp-server/class/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/dhcp-server/class/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/ip/dhcp-server/class/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ip/dhcp-server/class` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/dhcp-server/class/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


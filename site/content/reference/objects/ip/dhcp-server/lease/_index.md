---
title: "DHCP static leases"
description: "A static lease: a reservation by MAC, client id or relay circuit id, with an address, a host name, options and classes."
object: "/ip/dhcp-server/lease"
generated: true
---

Path: `/ip/dhcp-server/lease`

A static lease: a reservation by MAC, client id or relay circuit id, with an address, a host name, options and classes. Leases handed out from pools are under /ip/dhcp-server/active.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `server` | text, up to 63 characters |  | live | **required** Which /ip/dhcp-server's networks the lease belongs to. |
| `mac-address` | MAC address |  | live | Who it's for, by MAC. One of mac-address, client-id and agent-circuit-id. |
| `client-id` | text, up to 767 characters |  | live | Who it's for, by option 61. |
| `agent-circuit-id` | text, up to 512 characters |  | live | Who it's for, by the relay's circuit id: the port behind the relay. |
| `address` | IPv4 address |  | live | The address it gets. Unset gives one from the pool, with this lease's other settings. |
| `host-name` | text, up to 253 characters |  | live | A name for it, which wins over what the client sends. |
| `aliases` | list of text, up to 32 characters, no repeats, at most 32 |  | live | Firewall aliases its address joins. |
| `alias-mode` | one of bound, always | `bound` | live | bound adds its address to its aliases only while the lease is bound. always keeps it there even while the lease is off, so rules keep matching. |
| `block-access` | yes or no | `false` | live | Answer it nothing at all, on this lease's server only. Denies DHCP only, not traffic. |
| `lease-time` | duration, 10s to 49710d6h28m14s, or one of unlimited, or one of server | `server` | live | Its own lease time. |
| `classes` | list of text, up to 63 characters, no repeats, at most 16 |  | live | Classes it's put in, with what they give. |
| `dns-register` | yes or no | `true` | live | Register its name in /ip/dns while it holds an address. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Options {#group-options}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `dhcp-options` | list of text, up to 63 characters, no repeats, at most 64 |  | live | /ip/dhcp-server/option rows for it alone. |
| `routes` | list of text, up to 64 characters, at most 64 |  | live | Classless routes for it alone, option 121. |

### Boot {#group-boot}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `next-server` | IPv4 address, or one of none | `none` | live | Its boot server, siaddr. |
| `boot-file-name` | text, up to 128 characters |  | live | Its boot file. |
| `boot-server-name` | text, up to 64 characters |  | live | Its boot server's name, sname. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `status` | state | The lease's state: bound, offered, waiting (a static lease not in use), blocked, declined, expired, registered (an address a host registered), released, or unknown (a state number this build does not know). |
| `dynamic` | yes or no | True when the lease isn't from a static lease. |
| `active-address` | address | The address it holds. |
| `active-mac-address` | MAC address | The client's MAC address, as Kea has it. |
| `active-client-id` | text, up to 256 characters | The client identifier (option 61), as Kea has it. |
| `active-server` | text, up to 256 characters | Which DHCP server gave the lease. |
| `host-name` | text, up to 256 characters | The host name the client sent, as received. It is escaped when shown. |
| `class-id` | text, up to 256 characters | The client's vendor class (option 60), from its last request. |
| `user-class` | text, up to 256 characters | The client's user class (option 77), from its last request. |
| `requested-options` | list of text, up to 256 characters | The options the client asked for (option 55), from its last request. |
| `classes` | list of text, up to 256 characters | The classes Kea put the client in. |
| `expires-after` | timespan | Time left on the lease. |
| `lease-time` | timespan | The lease's length in seconds, as given. |
| `last-seen` | time | When the client's last transaction was (Kea's cltt). |
| `age` | timespan | How long since the lease was first bound. Left out for a lease that has not been bound. |
| `active-aliases` | list of text, up to 256 characters | The aliases the lease's address is in now. |
| `interface` | text, up to 256 characters | The interface the client's last request came in on. |
| `relay-address` | address | The relay it came through (giaddr), if any. |
| `active-agent-circuit-id` | text, up to 256 characters | The relay's circuit id (option 82 sub-option 1), from Kea's extended info. |
| `active-agent-remote-id` | text, up to 256 characters | The relay's remote id (option 82 sub-option 2). |
| `dns-name` | text, up to 256 characters | The name its records have in /ip/dns, or empty. |
| `dns-state` | state | registered, registered-no-ptr, shadowed, conflict-static, conflict-lease, invalid-name, no-name, no-domain, off, or for DHCPv6 mac-mismatch or mac-unknown. |

## Actions

### `import` {#action-import}

Load static leases from a file into a candidate.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `data` | text, up to 4194304 characters |  | live | **required** The file's contents. |
| `format` | one of csv, cli, dhcp-host, ethers, kea | `csv` | live | csv with a header row, cli statements, dhcp-host lines, /etc/ethers lines, or Kea reservations as JSON. |
| `server` | text, up to 63 characters |  | live | **required** The server the leases are for, unless a line names one. |
| `candidate` | text, up to 64 characters |  | live | **required** The candidate to fill. |
| `on-duplicate` | one of error, skip | `error` | live | A lease for a client that already has one in the candidate: refuse the file, or leave the one there. |
| `on-error` | one of stop, skip | `stop` | live | A line that doesn't parse: stop and import nothing, or skip it. |

### `export` {#action-export}

Write the static leases in an import format.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `format` | one of csv, cli, kea | `csv` | live | csv, cli statements, or Kea reservations as JSON. |
| `server` | text, up to 63 characters |  | live | One server's only. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dhcp-server/lease` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/dhcp-server/lease` | Stage a new row. |
| `GET` | `/rest/ip/dhcp-server/lease/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/dhcp-server/lease/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/dhcp-server/lease/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/dhcp-server/lease/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ip/dhcp-server/lease/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ip/dhcp-server/lease/{selector}/action/import` | Run `import`. |
| `POST` | `/rest/ip/dhcp-server/lease/{selector}/action/export` | Run `export`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/dhcp-server/lease/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/ip/dhcp-server/lease` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "server": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/dhcp-server/lease/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "agent-circuit-id": "eth1"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `import` {#rest-action-import}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "data": "example",
  "server": "example",
  "candidate": "example"
}
```

#### `export` {#rest-action-export}

Every argument is optional; one is shown.

```json
{
  "format": "csv"
}
```


---
title: "DHCPv6 static leases"
description: "A static DHCPv6 lease, by DUID or MAC: the host part of an address in each of the server's /64s, and the subnet-id of a delegated prefix, so both follow a prefix change."
object: "/ipv6/dhcp-server/lease"
generated: true
---

Path: `/ipv6/dhcp-server/lease`

A static DHCPv6 lease, by DUID or MAC: the host part of an address in each of the server's /64s, and the subnet-id of a delegated prefix, so both follow a prefix change.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `server` | text, up to 63 characters |  | live | **required** Which /ipv6/dhcp-server it belongs to. |
| `duid` | text, up to 410 characters |  | live | Who it's for, by DUID. One of duid and mac-address. |
| `mac-address` | MAC address |  | live | Who it's for, by MAC, as found in a link-layer DUID, the relay's option 79 or the link-local address a client makes from its MAC. A client with another kind of DUID and a random address has no MAC to find: use its DUID. |
| `address` | text, up to 39 characters |  | live | The host part it gets in each /64 the server hands addresses out from. |
| `prefix-id` | text, up to 16 characters |  | live | The subnet-id, at delegate-length, of the prefix it's delegated. |
| `host-name` | text, up to 253 characters |  | live | A name for it. |
| `aliases` | list of text, up to 32 characters, no repeats, at most 32 |  | live | Firewall aliases its addresses join. |
| `alias-mode` | one of bound, always | `bound` | live | bound adds its addresses to its aliases only while the lease is bound. always keeps them there even while the lease is off, so rules keep matching. |
| `block-access` | yes or no | `false` | live | Answer it nothing at all, on this lease's server only. |
| `classes` | list of text, up to 63 characters, no repeats, at most 16 |  | live | Classes it's put in. |
| `dns-register` | yes or no | `true` | live | Register its name in /ip/dns while it holds an address. |
| `dhcp-options` | list of text, up to 63 characters, no repeats, at most 64 |  | live | /ipv6/dhcp-server/option rows for it alone. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `status` | state | The lease's state: bound, waiting (a static lease not in use), blocked, declined, expired, registered (an address a host registered), released, or unknown (a state number this build does not know). |
| `dynamic` | yes or no | True when the lease isn't from a static lease. |
| `type` | text, up to 256 characters | Whether it is an address or a delegated prefix. |
| `active-address` | text, up to 256 characters | The address or prefix it holds. |
| `active-duid` | text, up to 256 characters | The client's DUID, as Kea has it. |
| `active-mac-address` | MAC address | The client's MAC address, as Kea found it, if it could. |
| `iaid` | gauge | The identity association (IA) the lease is in. |
| `active-server` | text, up to 256 characters | Which DHCPv6 server gave the lease. |
| `host-name` | text, up to 256 characters | The host name from the client's FQDN option, as received. |
| `classes` | list of text, up to 256 characters | The classes Kea put the client in. |
| `preferred-lifetime` | timespan | The preferred lifetime in seconds, as given. |
| `valid-lifetime` | timespan | The valid lifetime in seconds, as given. |
| `expires-after` | timespan | Time left on the lease. |
| `last-seen` | time | When the client's last transaction was. |
| `router` | text, up to 256 characters | For a delegated prefix: the router's address its route goes by. |
| `route-state` | text, up to 256 characters | For a delegated prefix: installed, or why not. |
| `router-alarm` | text, up to 256 characters | For a delegated prefix: set when a message for it came from a source other than its router, or another interface. Empty otherwise. |
| `active-aliases` | list of text, up to 256 characters | The aliases the lease's address is in now. |
| `interface` | text, up to 256 characters | The interface the client's last message came in on. |
| `relay-address` | address | The relay it came through, if any. |
| `dns-name` | text, up to 256 characters | The name its records have in /ip/dns, or empty. |
| `dns-state` | state | registered, registered-no-ptr, shadowed, conflict-static, conflict-lease, invalid-name, no-name, no-domain, off, or for DHCPv6 mac-mismatch or mac-unknown. |

## Actions

### `import` {#action-import}

Load static leases from a file into a candidate.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `data` | text, up to 4194304 characters |  | live | **required** The file's contents. |
| `format` | one of csv, cli, kea | `csv` | live | csv with a header row, cli statements, dhcp-host lines, /etc/ethers lines, or Kea reservations as JSON. |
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
| `GET` | `/rest/ipv6/dhcp-server/lease` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ipv6/dhcp-server/lease` | Stage a new row. |
| `GET` | `/rest/ipv6/dhcp-server/lease/{selector}` | Read one row. |
| `PATCH` | `/rest/ipv6/dhcp-server/lease/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ipv6/dhcp-server/lease/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ipv6/dhcp-server/lease/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ipv6/dhcp-server/lease/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/ipv6/dhcp-server/lease/{selector}/action/import` | Run `import`. |
| `POST` | `/rest/ipv6/dhcp-server/lease/{selector}/action/export` | Run `export`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ipv6/dhcp-server/lease/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/ipv6/dhcp-server/lease` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "server": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ipv6/dhcp-server/lease/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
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


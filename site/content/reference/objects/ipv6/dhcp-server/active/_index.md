---
title: "DHCPv6 leases"
description: "Every lease kea-dhcp6 holds now: addresses and delegated prefixes, static and dynamic, and addresses hosts registered."
object: "/ipv6/dhcp-server/active"
generated: true
---

Path: `/ipv6/dhcp-server/active`

Every lease kea-dhcp6 holds now: addresses and delegated prefixes, static and dynamic, and addresses hosts registered. Filter with ?server=, ?address=, ?duid=.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `address` | text, up to 256 characters | The leased address or prefix. |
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

### `make-static` {#action-make-static}

Copy a lease into a static lease in a candidate.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | **required** Where the static lease goes. |

### `remove` {#action-remove}

Delete a dynamic lease from Kea now. A delegated prefix's route goes with it.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ipv6/dhcp-server/active` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/ipv6/dhcp-server/active/{selector}` | Read one row, selected by its `name`. |
| `POST` | `/rest/ipv6/dhcp-server/active/{selector}/action/make-static` | Run `make-static`. |
| `POST` | `/rest/ipv6/dhcp-server/active/{selector}/action/remove` | Run `remove`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ipv6/dhcp-server/active/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `make-static` {#rest-action-make-static}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "candidate": "example"
}
```

#### `remove` {#rest-action-remove}

Takes no arguments: send no body, or `{}`.


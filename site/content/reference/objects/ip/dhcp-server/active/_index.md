---
title: "DHCP leases"
description: "Every lease kea-dhcp4 holds now, static and dynamic, read from its control socket."
object: "/ip/dhcp-server/active"
generated: true
---

Path: `/ip/dhcp-server/active`

Every lease kea-dhcp4 holds now, static and dynamic, read from its control socket. Filter with ?server=, ?address=, ?mac-address=.

Any number of rows. A view: it has no stored rows, it shows what the system reports, and it can't be written.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `address` | address | The leased address. |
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

### `make-static` {#action-make-static}

Copies a lease into a static lease in a candidate, so the client keeps this address.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `candidate` | text, up to 64 characters |  | live | **required** Where the static lease goes. |
| `by` | one of mac-address, client-id | `mac-address` | live | What it's matched by. |

### `remove` {#action-remove}

Delete a dynamic lease from Kea now, so its address is free. The client keeps using it until it renews and is told no.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dhcp-server/active` | List what the system reports, as `rows`. This object can't be written. |
| `GET` | `/rest/ip/dhcp-server/active/{selector}` | Read one row, selected by its `name`. |
| `POST` | `/rest/ip/dhcp-server/active/{selector}/action/make-static` | Run `make-static`. |
| `POST` | `/rest/ip/dhcp-server/active/{selector}/action/remove` | Run `remove`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/dhcp-server/active/01JD3G6A1R5M8X0P4C2KWYE7FH`. A view's rows are selected by their `name`.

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


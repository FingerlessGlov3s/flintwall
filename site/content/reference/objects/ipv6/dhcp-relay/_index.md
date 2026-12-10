---
title: "DHCPv6 relays"
description: "Relays DHCPv6 between clients on one interface and servers elsewhere, with RFC 8415 Relay-Forward and Relay-Reply messages, in the core."
object: "/ipv6/dhcp-relay"
generated: true
---

Path: `/ipv6/dhcp-relay`

Relays DHCPv6 between clients on one interface and servers elsewhere, with RFC 8415 Relay-Forward and Relay-Reply messages, in the core.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 63 characters |  | live | **required** The relay's name. |
| `interface` | text, up to 15 characters |  | live | **required** The interface the clients are on: where messages are received. |
| `servers` | list of IPv6 address, no repeats, at most 8 |  | live | **required** The servers each message goes to: addresses, or ff05::1:3 for all servers on the site, sent out of upstream-interface. |
| `upstream-interface` | text, up to 15 characters |  | live | Where multicast to servers leaves. Needed for a multicast or link-local server. |
| `link-address` | IPv6 address, or one of auto | `auto` | live | The link address in each Relay-Forward, which servers pick a network by. auto is the interface's first global address, or :: with interface-id. |
| `max-hops` | int, 1 to 32 | `8` | live | Messages that have already passed this many relays are dropped. RFC 8415 sets 8. |
| `allow-downstream-relays` | yes or no | `false` | live | Relay a Relay-Forward that arrives on the clients' interface, as a relay below this one sends. Off, such a message is dropped: a client on the segment could write one with any link address in it, and the server would give it an address or a prefix from that link's pool. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Relay options {#group-relay-options}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `interface-id` | text, up to 512 characters, or one of interface, none | `interface` | live | Option 18, which the server echoes so the reply finds its interface: interface sends the interface's name, or give a text of your own. |
| `remote-id` | text, up to 512 characters, or one of none | `none` | live | Option 37, the remote id: none sends none, or give a text of your own. |
| `remote-id-enterprise` | int, 0 to 4294967295 | `0` | live | The enterprise number option 37 carries. |
| `subscriber-id` | text, up to 512 characters, or one of none | `none` | live | Option 38, the subscriber id: none sends none, or give a text of your own. |
| `client-link-layer` | yes or no | `true` | live | Add the client's MAC (option 79, RFC 6939), so servers can match it. |

### Delegation {#group-delegation}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `route-delegations` | yes or no | `true` | live | Install a route to each prefix a server delegates through it, by the router it went to, for the delegation's valid lifetime (RFC 8987). |
| `delegation-min-length` | int, 16 to 128 | `48` | live | The shortest delegated prefix that gets a route. A shorter one is refused and counted. |
| `delegation-max-length` | int, 16 to 128 | `64` | live | The longest delegated prefix that gets a route. A longer one is refused and counted. |
| `max-delegations` | int, 1 to 65535 | `1024` | live | How many delegated prefixes it holds routes to at once. Past it, a new one is refused and counted. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | running, waiting-for-interface, waiting-for-address, disabled, failed with the reason, or invalid-agent-id with the value. |
| `listening-on` | list of text, up to 256 characters | The sockets it has open. |
| `requests` | counter | Client messages relayed to the servers. |
| `replies` | counter | Server replies relayed to clients. |
| `dropped-hops` | counter | Dropped for having passed too many relays. |
| `dropped-malformed` | counter | Dropped as unreadable. |
| `dropped-unknown-server` | counter | Replies dropped for coming from an address not in servers. |
| `dropped-send` | counter | Messages the kernel wouldn't send, such as with no route to a server. |
| `dropped-wrong-interface` | counter | Replies from a server's address, or on IPv6 for a multicast server from anyone, that came in on an interface where no server of it is: not the one the route to the server leaves by, or on IPv6 upstream-interface. Each raises the alarm dhcp-relay-refused-reply. |
| `dropped-fault` | counter | Messages dropped because handling them failed inside the relay, a bug. Each is logged with its stack and raises the alarm dhcp-relay-fault. |
| `last-request` | time | When a request was last relayed. |
| `last-reply` | text, up to 256 characters | When a reply was last relayed, and from which server. |
| `dropped-downstream-relay` | counter | Messages dropped for being a relay's own (a request with a giaddr, or a Relay-Forward) when allow-downstream-relays is off. |
| `link-address` | address | The link address it puts in each Relay-Forward. |
| `delegations` | list of text, up to 256 characters | Prefixes delegated through it, each with the router it went to and its route's state. |
| `dropped-delegations` | counter | Delegated prefixes given no route: not a global unicast prefix, a length outside delegation-min-length to delegation-max-length, overlapping the box's own, another route's, or past max-delegations. Each raises the alarm dhcp-relay-refused-delegation. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ipv6/dhcp-relay` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ipv6/dhcp-relay` | Stage a new row. |
| `GET` | `/rest/ipv6/dhcp-relay/{selector}` | Read one row. |
| `PATCH` | `/rest/ipv6/dhcp-relay/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ipv6/dhcp-relay/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ipv6/dhcp-relay/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ipv6/dhcp-relay/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ipv6/dhcp-relay/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/ipv6/dhcp-relay/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ipv6/dhcp-relay` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "interface": "eth0",
  "servers": ["2001:db8::1"]
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ipv6/dhcp-relay/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


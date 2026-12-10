---
title: "DHCP relays"
description: "Relays DHCPv4 between clients on one interface and servers elsewhere (RFC 1542, RFC 3046), in the core."
object: "/ip/dhcp-relay"
generated: true
---

Path: `/ip/dhcp-relay`

Relays DHCPv4 between clients on one interface and servers elsewhere (RFC 1542, RFC 3046), in the core.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 63 characters |  | live | **required** The relay's name. |
| `interface` | text, up to 15 characters |  | live | **required** The interface the clients are on: where requests are received. |
| `servers` | list of IPv4 address, no repeats, at most 8 |  | live | **required** The DHCP servers each request goes to, all of them. |
| `giaddr` | IPv4 address, or one of auto | `auto` | live | The address put in giaddr, which servers pick a network by and reply to. auto is the interface's first address. |
| `max-hops` | int, 1 to 16 | `4` | live | Requests that have already passed this many relays are dropped. |
| `allow-downstream-relays` | yes or no | `false` | live | Relay a request that already has a giaddr, as a relay below this one sends. Off, such a request is dropped: a client on the segment could name any address in giaddr and have the server's reply sent there. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Option 82 {#group-option-82}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `add-agent-info` | yes or no | `true` | live | Add relay agent information (option 82) to each request, and take it off each reply. |
| `circuit-id` | text, up to 512 characters, or one of interface, none | `interface` | live | Option 82 sub-option 1, the circuit id: interface sends the interface's name, or give a text of your own. |
| `remote-id` | text, up to 512 characters, or one of none | `none` | live | Option 82 sub-option 2, the remote id: none sends none, or give a text of your own. |
| `agent-info-policy` | one of replace, keep, drop | `replace` | live | A request that already has option 82 from a client or a relay below: replace it with ours, keep it and add nothing, or drop the request. |
| `link-selection` | yes or no | `false` | live | Add the link selection sub-option (RFC 3527) naming the interface's network, for servers that reach the relay by another address. |
| `server-id-override` | yes or no | `false` | live | Add the server identifier override sub-option (RFC 5107), so renewals come to the relay too. |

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
| `giaddr` | text, up to 256 characters | The address the relay puts in giaddr. |
| `dropped-agent-info` | counter | Requests dropped by agent-info-policy=drop, or replies whose option 82 wasn't ours. |
| `dropped-no-address` | counter | Replies that had to go to a client's MAC but couldn't, as the interface has no IPv4 address to send from. Each raises the alarm dhcp-relay-no-address. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/ip/dhcp-relay` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/ip/dhcp-relay` | Stage a new row. |
| `GET` | `/rest/ip/dhcp-relay/{selector}` | Read one row. |
| `PATCH` | `/rest/ip/dhcp-relay/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/ip/dhcp-relay/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/ip/dhcp-relay/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/ip/dhcp-relay/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/ip/dhcp-relay/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/ip/dhcp-relay/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/ip/dhcp-relay` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example",
  "interface": "eth0",
  "servers": ["192.0.2.1"]
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/ip/dhcp-relay/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


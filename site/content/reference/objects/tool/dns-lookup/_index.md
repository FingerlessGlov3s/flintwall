---
title: "DNS lookup"
description: "Asks a DNS server one question and prints the answer as zone-file lines, with the flags, the response code and the time."
object: "/tool/dns-lookup"
generated: true
---

Path: `/tool/dns-lookup`

Asks a DNS server one question and prints the answer as zone-file lines, with the flags, the response code and the time. By UDP, TCP, TLS or HTTPS, from the box, optionally by an interface, a routing table or a source address, as ping does. With no server it asks the box's own resolver.

There is exactly one of these, and it always exists. A command, not a table: in the CLI `/tool/dns-lookup <name> [argument=value ...]` runs it, as `/tool/dns-lookup run` does, and it has none of the standard commands such as print, set or monitor. Over REST it is the `run` action, and a read of the path gives the last run's status.

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `running` | gauge | How many lookups are going. |
| `stopped` | yes or no | Whether the last run was ended by stop or Ctrl-C, rather than by finishing, its time or its caller going. |
| `answer` | list of text, up to 256 characters, at most 1000 | The answer section, one record a line. |
| `authority` | list of text, up to 256 characters, at most 1000 | The authority section. |
| `additional` | list of text, up to 256 characters, at most 1000 | The additional section, without the EDNS pseudo-record. |
| `rcode` | text, up to 256 characters | The response code, such as NOERROR, NXDOMAIN or SERVFAIL. |
| `flags` | text, up to 256 characters | qr, aa, tc, rd, ra, ad and cd, as set. |
| `time` | text, up to 256 characters | How long the last exchange took, in milliseconds. |
| `server-used` | text, up to 256 characters | The server and transport that answered. |
| `extended-error` | text, up to 256 characters | The extended DNS error's code and text: why a SERVFAIL happened. |
| `nsid` | text, up to 256 characters | The server's name server identifier, when asked for. |
| `size` | gauge | Bytes in the answer. |
| `truncated` | yes or no | The UDP answer was cut and the question was asked again over TCP. |
| `edns-udp-size` | gauge | The size the server said it accepts. |
| `notice` | text, up to 256 characters | Something worth knowing, such as a refusal and where to look. |
| `command` | text, up to 256 characters | What was asked: name, class, type, server and transport. |
| `tls` | text, up to 256 characters | With tls or https: the version, the certificate's subject, and whether it verified. |

## Actions

### `run` {#action-run}

Asks the question and returns the answer.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `name` | text, up to 255 characters |  | live | **required** **positional** The name to look up. An address, IPv4 or IPv6, makes a PTR question. It can be given first without its name: /tool/dns-lookup example.com type=AAAA. |
| `type` | text, up to 16 characters |  | live | The record type. A if unset (PTR for an address). |
| `class` | one of IN, CH |  | live | IN if unset. CH asks for version.bind or id.server. |
| `server` | address or name |  | live | The server to ask. The box's own resolver if unset. |
| `port` | int, 1 to 65535 |  | live | 53 for udp and tcp, 853 for tls and 443 for https if unset. |
| `protocol` | one of udp, tcp, tls, https |  | live | udp if unset. |
| `url` | text, up to 512 characters |  | live | With https, the DNS-over-HTTPS URL. https://\<server>/dns-query if unset. With no server, a URL whose host is loopback or one of this box's own addresses, or a name that resolves to one, is refused: give server to say that is meant. |
| `tls-name` | text, up to 255 characters |  | live | The name the server's certificate must carry. The server's name if it is one. |
| `tls-verify` | yes or no |  | live | Check the server's certificate against the system's trust. Yes if unset. |
| `recursion-desired` | yes or no |  | live | Set the RD bit. Yes if unset. |
| `dnssec` | yes or no |  | live | Set the DO bit and ask for signatures. |
| `checking-disabled` | yes or no |  | live | Set the CD bit. |
| `edns-buffer-size` | int, 512 to 4096 |  | live | The EDNS payload size to offer. 1232 if unset. |
| `edns` | yes or no |  | live | Send an EDNS option record. Yes if unset. |
| `nsid` | yes or no |  | live | Ask the server for its identifier. |
| `tcp-fallback` | yes or no |  | live | Ask again over TCP when a UDP answer is truncated. Yes if unset. |
| `src-address` | text, up to 80 characters |  | live | The source address: one of the box's own addresses, an interface (its address is used), or \<interface>@\<pool> for an address from a pool on that interface. |
| `interface` | text, up to 15 characters |  | live | Send out of this interface. Needed for an IPv6 link-local server. |
| `table` | text, up to 64 characters |  | live | A routing table: ask by that table's routes, with a temporary rule on a reserved mark. |
| `ipv6` | yes or no |  | live | Force the family when a server name has both. |
| `timeout` | duration, 1s to 30s |  | live | How long to wait. 5s if unset. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-LOOKUP-1` | E-LOOKUP-1: {name} is not a valid DNS name |
| `E-LOOKUP-2` | E-LOOKUP-2: tls-name is needed to check the certificate of a server given by address |
| `E-LOOKUP-3` | E-LOOKUP-3: a link-local server needs interface |
| `E-LOOKUP-4` | E-LOOKUP-4: interface and table together |
| `E-LOOKUP-5` | E-LOOKUP-5: the url's host {host} is {address}, an address of this box: a request to it would probe what listens here. Give server= to say that is meant, such as server={address} |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/tool/dns-lookup` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/tool/dns-lookup` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/tool/dns-lookup` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/tool/dns-lookup/status` | Read the live status. |
| `POST` | `/rest/tool/dns-lookup/action/run` | Run `run`. |

### Changing a row

`PATCH /rest/tool/dns-lookup` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `run` {#rest-action-run}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "name": "example"
}
```


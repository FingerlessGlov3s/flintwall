---
title: "NTP sources"
description: "One server or pool."
object: "/system/ntp/client/server"
generated: true
---

Path: `/system/ntp/client/server`

One server or pool. Changes reload chronyd's sources, with no restart.

Any number of rows. A row is named by `address`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the source, and leave it out. |
| `address` | address or name |  | live | **required** The server or pool: a host name, looked up again as needed, or an address. |
| `pool` | yes or no | `false` | live | A pool: a name standing for several servers. |
| `iburst` | yes or no | `true` | live | Send four quick polls when the source first becomes reachable, so the clock settles in seconds rather than minutes. |
| `minpoll` | int, -7 to 24 | `6` | live | The shortest poll, as a power of 2 seconds. |
| `maxpoll` | int, -7 to 24 | `10` | live | The longest poll, as a power of 2 seconds. |
| `nts` | yes or no | `false` | live | Authenticate this source with Network Time Security: a key exchange on ntsport, then signed packets. The server's certificate is checked, so the clock must be roughly right first. |
| `ntsport` | int, 1 to 65535 | `4460` | live | The server's NTS-KE port. |
| `trusted-certs` | list of reference to `/system/certificate`, no repeats, at most 16 |  | live | Trusted /system/certificate rows this NTS source's certificate is checked against, alone: a set of its own, with no system CA in it. Changing the certificates of a source that has a set already starts its key exchange again and leaves chronyd running; the first source to get a set, or the last to lose its, restarts chronyd. |
| `prefer` | yes or no | `false` | live | Prefer this source when several agree equally well. |
| `family` | one of any, ipv4, ipv6 | `any` | live | Use only the IPv4 or the IPv6 address of the name. The box looks the name up itself, as chronyd can't be told, and gives chronyd the address, so it is looked up again at every commit and every refresh, and a name with no address of that family has no source until it has. |
| `noselect` | yes or no | `false` | live | Measured and shown, but never used to set the clock. |
| `trust` | yes or no | `false` | live | Trust this source: other sources that disagree with it are discarded as falsetickers. Use only for a source you control. |
| `require` | yes or no | `false` | live | The clock is adjusted only while this source agrees. |
| `xleave` | yes or no | `false` | live | Use interleaved mode, which is more accurate against a server that supports it. |
| `port` | int, 1 to 65535 | `123` | live | The server's NTP port. |
| `version` | int, 1 to 4 | `4` | live | The NTP version sent. Lower only for an old server. |
| `minstratum` | int, 0 to 16 | `0` | live | Treat the server as at least this stratum. |
| `maxdelay` | duration, 1ms to 1m |  | live | Drop samples with a round trip longer than this. Empty is chrony's own, 3 s. |
| `maxsources` | int, 1 to 16 | `4` | live | A pool's servers in use at once. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Authentication {#group-authentication}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `key-id` | int, 1 to 4294967295 |  | live | Authenticate this source with a symmetric key the server also has: the key's number, which the server's key file gives it. Set with key-type and key. Not with nts. |
| `key-type` | one of SHA256, SHA384, SHA512, SHA3-256, SHA3-384, SHA3-512, AES128, AES256, SHA1, MD5 | `SHA256` | live | The key's hash or cipher: the one the server's key file names for this number. MD5 and SHA1 are old, and offered only for a server that has nothing else. |
| `key` | secret |  | live | The shared secret, as the server's key file has it: text with no spaces, or HEX: and the key in hexadecimal (ASCII: and text is the same as plain text, and the prefix is not counted in the key's length; both prefixes are in capitals, and any other case is plain text). AES128 needs 16 bytes and AES256 32. Write-only: it is never shown again, and is written to a file only chronyd's user can read. A secret: shown as a reference, never as its value. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | list of text, up to 65536 characters | Each of the row's sources as chronyd selects it. |
| `address` | list of address, at most 64 | What the name resolved to. |
| `stratum` | list of text, up to 65536 characters | Each source's stratum: its distance from a reference clock. |
| `poll` | list of text, up to 65536 characters | Each source's current poll interval, as a power of 2 seconds. |
| `reach` | list of text, up to 65536 characters | The last eight polls, in octal. |
| `last-rx` | list of text, up to 65536 characters | Seconds since the last good sample. |
| `offset` | list of text, up to 65536 characters | Each source's last sample's offset from the box's clock, in seconds. |
| `std-dev` | list of text, up to 65536 characters | The spread of each source's recent samples, in seconds. Lower is steadier. |
| `nts-state` | list of text, up to 65536 characters | Each NTS source's key exchange and cookie state, from chronyc authdata. |
| `authentication` | list of text, up to 65536 characters | How each source is authenticated, from chronyc authdata: NTS, a symmetric key with its number and type, or none. |
| `selection-state` | list of text, up to 65536 characters | The letter chronyd gives each source's place in its selection: for example * is the one the clock follows, + is combined, - is not combined, x is a falseticker and ? is unusable. |
| `selection-reason` | list of text, up to 65536 characters | Why a source isn't used, in words. |
| `local-address` | list of text, up to 65536 characters | The local address each source is polled from. |
| `leap-status` | list of text, up to 65536 characters | The leap second warning each source last sent. |
| `authenticated` | list of text, up to 65536 characters | Whether each source's last packet was authenticated. |
| `interleaved` | list of text, up to 65536 characters | Whether each source is polled in interleaved mode. |
| `ntp-tests` | list of text, up to 65536 characters | Which of chronyd's packet tests each source's last packet passed. |
| `rx-count` | list of text, up to 65536 characters | Packets received from each source: total, valid and good. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/ntp/client/server` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/ntp/client/server` | Stage a new row. |
| `GET` | `/rest/system/ntp/client/server/{selector}` | Read one row. |
| `PATCH` | `/rest/system/ntp/client/server/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/ntp/client/server/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/ntp/client/server/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/ntp/client/server/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/ntp/client/server/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `address`: `/rest/system/ntp/client/server/2001:db8::1`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/ntp/client/server` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "address": "2001:db8::1"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/ntp/client/server/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


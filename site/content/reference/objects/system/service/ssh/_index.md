---
title: "SSH"
description: "The SSH service: sshd, configured by the core."
object: "/system/service/ssh"
generated: true
---

Path: `/system/service/ssh`

The SSH service: sshd, configured by the core. Who can reach it is the firewall zones' management, which this reads.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the configuration, but don't run it. yes ends every SSH login and leaves the console and the web UI to reach the box. |
| `port` | list of int, 1 to 65535, no repeats, at most 8 | `[22]` | live | The ports sshd listens on. The firewall's management row follows. |
| `listen-address` | list of text, up to 64 characters, no repeats, at most 32 |  | live | Addresses sshd binds, or interfaces whose addresses it follows. Empty is every address. The firewall still decides who reaches them. |
| `allowed-from` | list of text, up to 64 characters, no repeats, at most 64 |  | live | Prefixes or aliases: narrows who in the allowed zones can log in, in sshd and in the firewall's management row. Empty is the whole zone. |
| `max-sessions` | int, 1 to 1000 | `20` | live | Logged-in SSH sessions at once, counted by the core. |
| `address-family` | one of any, inet, inet6 | `any` | live | Which families sshd listens on. |

### Authentication {#group-authentication}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `password-auth` | yes or no | `true` | live | Passwords, checked against the login cache. Turn off once a key works. |
| `password-auth-from` | list of text, up to 64 characters, no repeats, at most 64 |  | live | Passwords only from these. Empty is everywhere allowed-from allows. |
| `pubkey-auth` | yes or no | `true` | live | Public keys and certificates. |
| `root-login` | one of no, key | `no` | live | key lets root log in over SSH with its keys in /system/user/root-key, never by password, for tests and scripts. An alarm stands while it's on, each root login is audited, and changing it needs a confirm. |
| `trusted-user-ca` | list of text, up to 16384 characters, no repeats, at most 32 |  | live | CA keys whose user certificates log in as the user naming their principal. A CA key logs in as any user, so changing it needs a group that holds every permission, never an API token, and the current password from a web session. |
| `revoked-keys` | list of text, up to 1048576 characters, at most 10000 |  | live | Keys that never log in: public keys, or one OpenSSH key revocation list in base64. Taking one out lets the key in again, so changing it needs a group that holds every permission, never an API token, and the current password from a web session. |
| `host-certificate` | text, up to 65536 characters |  | live | An OpenSSH certificate for one of the host keys. |

### Algorithms {#group-algorithms}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `kex-algorithms` | list of text, up to 128 characters, at most 64 |  | live | Key exchange. Empty is OpenSSH's default. |
| `ciphers` | list of text, up to 128 characters, at most 64 |  | live | Ciphers. Empty is OpenSSH's default. |
| `macs` | list of text, up to 128 characters, at most 64 |  | live | MACs. Empty is OpenSSH's default without hmac-sha1. |
| `host-key-types` | list of one of ed25519, ecdsa, rsa, no repeats, at most 3 | `["ed25519","rsa"]` | live | Host keys, generated once and kept. |
| `required-rsa-size` | int, 1024 to 16384 bits | `2048` | live | The smallest RSA key accepted. |

### Limits {#group-limits}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `max-startups` | text, up to 20 characters | `10:30:100` | live | Connections not yet logged in: start:rate:full, refusing rate percent past start, and all past full. |
| `per-source-max-startups` | int, 1 to 10000, or one of unlimited | `unlimited` | live | Connections not yet logged in from one source, by per-source-netblock-size. The lower of this and max-startups holds. |

### Timers {#group-timers}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `idle-timeout` | duration, 0s to 1d | `10m` | live | sshd's backstop for an idle session. 0 is off. The CLI's own timer counts input only. |
| `client-alive-interval` | int, 1 to 60 s | `5` | live | Seconds between dead-peer probes. |
| `client-alive-count-max` | int, 1 to 10 | `3` | live | Probes missed before the session ends, which is what safe mode waits on. |
| `max-auth-tries` | int, 1 to 100 | `3` | live | Attempts per connection. |
| `per-source-netblock-size` | text, up to 7 characters | `32:64` | live | How sshd groups sources for its own limits: an IPv6 /64 is one source. |
| `login-grace-time` | int, 1 to 600 s | `30` | live | Seconds to finish logging in. |
| `log-level` | one of QUIET, FATAL, ERROR, INFO, VERBOSE, DEBUG | `INFO` | live | How much sshd logs: QUIET to DEBUG. VERBOSE also records each login's key and the sources it penalises, which status shows. DEBUG can log sensitive detail, so use it briefly. |

### Penalties {#group-penalties}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `per-source-penalties` | yes or no | `true` | live | sshd's own penalties: a source that fails is refused for a while, before PAM is asked, beside the core's lockout. |
| `penalty-crash` | duration, 0s to 1d | `1m30s` | live | For a client that makes sshd crash. |
| `penalty-authfail` | duration, 0s to 1d | `5s` | live | For a client that disconnects after failing to log in. |
| `penalty-invaliduser` | duration, 0s to 1d | `5s` | live | For trying a user that doesn't exist. |
| `penalty-noauth` | duration, 0s to 1d | `1s` | live | For a client that disconnects without trying to log in. |
| `penalty-grace-exceeded` | duration, 0s to 1d | `10s` | live | For a client that doesn't finish within login-grace-time. |
| `penalty-refuseconnection` | duration, 0s to 1d | `10s` | live | For a client sshd's RefuseConnection refused. |
| `penalty-max` | duration, 0s to 1d | `10m` | live | The longest a source is refused for, however much it accrues. |
| `penalty-min` | duration, 0s to 1d | `15s` | live | Accrued before a source is refused at all. |
| `penalty-max-sources4` | int, 1 to 16777216 | `65536` | live | IPv4 sources sshd keeps penalties for. |
| `penalty-max-sources6` | int, 1 to 16777216 | `65536` | live | IPv6 sources sshd keeps penalties for. |
| `penalty-overflow` | one of permissive, deny-all | `permissive` | live | With max-sources4 full: permissive drops penalties early, and deny-all refuses every new source until some expire. |
| `penalty-overflow6` | one of permissive, deny-all |  | live | The same for IPv6. Unset is as penalty-overflow. |
| `per-source-penalty-exempt` | list of text, up to 64 characters, no repeats, at most 64 |  | live | Prefixes or aliases never penalised, such as a monitoring host. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | running, disabled or failed. |
| `listening-on` | list of text, up to 64 characters | Addresses and ports sshd has open. |
| `allowed-zones` | list of text, up to 64 characters | Zones whose management names ssh. |
| `effective-prefixes` | list of text, up to 256 characters, at most 4096 | What allowed-from leaves, as prefixes (an alias is shown as what it holds now, and as its name when it holds more than 4096), or the words the whole of and the zones when it is not set. |
| `active-sessions` | gauge | Logged-in SSH sessions. |
| `host-key-fingerprints` | list of text, up to 128 characters | SHA-256 fingerprints of the host keys. |
| `effective-kex` | list of text, up to 128 characters | The key exchange algorithms sshd will offer, as sshd reports its running config. |
| `effective-ciphers` | list of text, up to 128 characters | The ciphers sshd will offer. |
| `effective-macs` | list of text, up to 128 characters | The MACs sshd will offer. |
| `effective-host-key-algorithms` | list of text, up to 128 characters | The host key algorithms sshd will offer clients. |
| `effective-pubkey-algorithms` | list of text, up to 128 characters | The public key algorithms sshd accepts from clients. |
| `config-file` | text, up to 1048576 characters | The generated sshd_config, as written. |
| `effective-penalties` | text, up to 1024 characters | PerSourcePenalties as sshd -T has it. |
| `penalised-sources` | list of text, up to 256 characters | The sources sshd last penalised, latest first, with how long and why, from its log: it says so at log-level VERBOSE. |
| `penalty-drops` | counter | Connections sshd dropped for a penalty, in the part of its log read. |

## Actions

### `regenerate-host-keys` {#action-regenerate-host-keys}

Adds new host keys beside the old, or with remove-old removes all but the newest.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `remove-old` | yes or no | `false` | live | Remove the older keys of each type. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/service/ssh` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/service/ssh` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/service/ssh` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/service/ssh/status` | Read the live status. |
| `POST` | `/rest/system/service/ssh/action/regenerate-host-keys` | Run `regenerate-host-keys`. |

### Changing a row

`PATCH /rest/system/service/ssh` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `regenerate-host-keys` {#rest-action-regenerate-host-keys}

Every argument is optional; one is shown.

```json
{
  "remove-old": true
}
```


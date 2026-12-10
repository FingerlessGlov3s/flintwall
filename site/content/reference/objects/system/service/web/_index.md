---
title: "Web service"
description: "The HTTPS web UI, served by its own process."
object: "/system/service/web"
generated: true
---

Path: `/system/service/web`

The HTTPS web UI, served by its own process. Who can reach it is the firewall zones' management, which this reads.

There is exactly one of these, and it always exists.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | live | Keep the configuration, but don't run it. The web UI is served over HTTPS. |
| `port` | int, 1 to 65535 | `443` | live | The HTTPS port. The firewall's management row follows. |
| `listen-address` | list of text, up to 64 characters, no repeats, at most 32 |  | live | Addresses to bind, or interfaces whose addresses it follows. Empty is every address. The firewall still decides who reaches them. |
| `address-family` | one of any, inet, inet6 | `any` | live | Which families it listens on. |
| `allowed-from` | list of text, up to 64 characters, no repeats, at most 64 |  | live | Prefixes or aliases: narrows who in the allowed zones can reach it and log in, in the firewall's management row and in the login check. Empty is the whole zone. |
| `max-sessions` | int, 1 to 1000 | `20` | live | Logged-in web sessions at once. |
| `force` | yes or no | `false` | live | Allow the service to run with no zone naming it. Only the local console then reaches a box with every service unbound. |

### TLS {#group-tls}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `certificate` | reference to `/system/certificate`, or one of management | `management` | live | The certificate served. management is the box CA's certificate for its names and addresses. A new one applies without a restart. |
| `tls-version` | one of 1.2, 1.3 | `1.2` | live | The lowest TLS version accepted. |
| `tls-ciphers` | list of text, up to 64 characters, at most 32 |  | live | TLS 1.2 suites, by Go's names. Empty is Go's default. TLS 1.3's aren't configurable, and the order is ignored. |
| `tls-curves` | list of text, up to 64 characters, at most 8 |  | live | Key exchange groups, by Go's names. Empty is Go's default, which includes the post-quantum hybrid. The order is ignored. |

### Sessions {#group-sessions}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `web-shell` | yes or no | `false` | live | Let a web session open the root shell in the browser's terminal. Off by default, and turned on only from SSH or the console. It still needs the shell permission, and is audited like a shell from SSH. |
| `session-lifetime` | duration, 5m to 7d | `12h` | live | The longest a login lasts. The idle limit is the user's inactivity-timeout. |

### HTTP {#group-http}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `http-redirect` | yes or no | `false` | live | Listen on http-port only to redirect to HTTPS and answer certificate challenges. It never serves content, and redirects only to a name the Host check accepts. |
| `http-port` | int, 1 to 65535 | `80` | live | The redirect's port. The firewall opens it only while http-redirect is on. |
| `hsts` | yes or no | `false` | live | Send Strict-Transport-Security. A browser then refuses a certificate it doesn't trust, with no way to click through. |
| `hsts-max-age` | duration, 5m to 730d | `365d` | live | How long a browser remembers it. Never includeSubDomains, never preload. |
| `allowed-hosts` | list of text, up to 253 characters, no repeats, at most 32 |  | live | Extra names the browser may use for the box, beyond its own names and addresses. |

### Limits {#group-limits}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `max-connections` | int, 1 to 10000 | `256` | live | Open connections, all sources. |
| `per-source-max-connections` | int, 1 to 1000 | `32` | live | Open connections per source address. An IPv6 source counts by its lockout-ipv6-prefix. |
| `login-rate` | int, 1 to 1000 count/min | `10` | live | Failed logins per source per minute before more are refused unchecked, with 429. |
| `request-log` | one of none, refused, all | `refused` | live | Which of the web service's requests are written to the log. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `state` | state | starting, running, disabled or failed. |
| `listening-on` | list of text, up to 256 characters | Addresses and ports open, per family, as the kernel has them. |
| `allowed-zones` | list of text, up to 256 characters | Zones whose management names the service. |
| `effective-prefixes` | list of text, up to 256 characters, at most 4096 | What allowed-from leaves, as prefixes (an alias is shown as what it holds now, and as its name when it holds more than 4096), or the words the whole of and the zones when it is not set. |
| `active-sessions` | gauge | Logged-in web sessions. |
| `certificate-expires-at` | time | When the certificate in use ends. Left out while none is loaded. |
| `certificate-name` | text, up to 256 characters | The name of the certificate served. Left out while none is loaded. |
| `certificate-fingerprint` | text, up to 256 characters | The SHA-256 fingerprint of the certificate served, to check a browser's warning against on first use. Left out while none is loaded. |
| `certificate-names` | list of text, up to 256 characters | The names and addresses the certificate served is made for. Left out while none is loaded. |
| `effective-ciphers` | list of text, up to 256 characters | The TLS 1.2 suites that will be offered. |
| `effective-curves` | list of text, up to 256 characters | The key exchange groups that will be offered. |
| `urls` | list of text, up to 256 characters | https://\<address>:\<port>/ for each listening address and the host name. |
| `refused-host` | counter | Requests refused for a Host header the service does not answer to, since the web process started. Left out until the process has reported. |
| `refused-origin` | counter | Requests refused for an Origin that is not the service's own, since the web process started. Left out until the process has reported. |
| `refused-csrf` | counter | Requests refused for a missing or wrong anti-forgery token, since the web process started. Left out until the process has reported. |
| `refused-rate` | counter | Requests refused over the login or bad-token rate, since the web process started. Left out until the process has reported. |
| `refused-connection-limit` | counter | Connections closed at accept for the open-connection limits, since the web process started. Left out until the process has reported. |
| `refused-handshake` | counter | TLS handshakes refused, since the web process started. Left out until the process has reported. |
| `refused-bad-token` | counter | Bearer tokens refused as bad, since the web process started. Left out until the process has reported. |
| `shared-with` | text, up to 256 characters | The other service, when the two share their sockets (one port): a handshake then serves both, so their TLS settings and certificate agree, and each request is held to its own service's limits. Left out when this service's sockets are its own. |
| `effective-tls-version` | text, up to 256 characters | The lowest TLS version a handshake on this service's sockets accepts. |
| `effective-max-connections` | gauge | The open connections this service holds itself to. |
| `effective-per-source-max-connections` | gauge | The open connections per source this service holds itself to: per-source-max-connections, held to a sixteenth of max-connections. |
| `accept-max-connections` | gauge | The open connections each of this service's sockets takes before it refuses one at accept: this service's own, or on a socket both services share the larger of the two, as which service a connection is for is not known until its first request. |
| `accept-per-source-max-connections` | gauge | The same per source. |
| `effective-login-rate` | gauge | The failed logins per source a minute this service takes before refusing more unchecked. |
| `effective-request-log` | text, up to 256 characters | Which of this service's requests are written to the log. |
| `pid` | id | The web process's id. Left out while none runs. |
| `uid` | id | The user id it runs as. Left out while none runs. |
| `started-at` | time | When the web process was started. Left out while none runs. |
| `restarts` | counter | How many times it has been restarted since the core started. |
| `effective-hosts` | list of text, up to 256 characters | Every name and address the Host check accepts. |

## Actions

### `restart` {#action-restart}

Restart the web process. Sessions are kept, so a browser reconnects without logging in.

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-WEB-1` | `disabled=no` with no zone naming the service. The local console is the only way in to a box with every service unbound, so this needs `force`. |
| `E-WEB-2` | A `tls-ciphers` entry is unknown or in Go's `tls.InsecureCipherSuites`, or a `tls-curves` entry is not a curve Go knows. |
| `E-WEB-3` | `certificate` names no certificate, or one with no key, or a CA-only one. |
| `E-WEB-4` | `allowed-from` names an alias that does not exist. |
| `E-WEB-5` | web and api share port {port}, so their listen-address and address-family must agree |
| `E-WEB-13` | web and api share port {port}, where one TLS handshake serves both before the path is known, but {setting} is {value} on {service} and {value} on {other}: set the same on both, or give them separate ports |
| `E-WEB-6` | `http-port` equals `port` while `http-redirect=yes`. |
| `E-WEB-10` | web-shell can only be turned on from SSH or the console, not from the web UI or an API token: make this change in a CLI session |
| `E-WEB-7` | An `allowed-hosts` entry is neither a DNS name nor an address. |
| `E-WEB-9` | web and api share port {port}, which the firewall opens to the zones of both, but {zones} names only one of them: name the same zones for both, or give them separate ports |
| `E-WEB-8` | `api` `disabled=no` while no API token exists. |
| `E-PORT-1` |  |
| `W-WEB-1` | `tls-version=1.2` with a non-AEAD suite in `tls-ciphers`. |
| `W-WEB-2` | The allowed zones include a `wan` zone. |
| `W-WEB-3` | `hsts=yes` with the box CA's certificate. |
| `W-WEB-4` | `listen-address` names an interface no row defines. |
| `W-WEB-5` | `tls-curves` is set and leaves out every post-quantum hybrid. |
| `W-WEB-6` | `allowed-from` contains `0.0.0.0/0` or `::/0`. |
| `W-WEB-7` | `listen-address` holds an address on no interface in the allowed zones. |
| `W-WEB-8` | Web and api share a port and their `max-connections`, `per-source-max-connections`, `login-rate` or `request-log` differ (the shared socket takes the larger connection limits at accept, then each request is held to its own service's). The warning names each difference and is acknowledged by the commit that makes it; nothing is refused. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/service/web` | Read the object. `view=effective` adds managed and dynamic values, each with where it came from. |
| `PATCH` | `/rest/system/service/web` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/service/web` | Stage a whole-form save: fields left out go back to their defaults. |
| `GET` | `/rest/system/service/web/status` | Read the live status. |
| `POST` | `/rest/system/service/web/action/restart` | Run `restart`. |

### Changing a row

`PATCH /rest/system/service/web` with the `X-Flintwall-Candidate` header and only the fields to change. Every field here is required, fixed at creation or conditional, so there is no single field to show: send the ones you mean to change, in the same form as when creating.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `restart` {#rest-action-restart}

Takes no arguments: send no body, or `{}`.


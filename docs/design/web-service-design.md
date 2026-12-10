# The web service: audit and build design (batch M, item 4)

The audit and build design for `/system/service/web`, and `/system/service/api` beside it, which the catalogue gives the same settings (A-145, A-1362). This is what M8's web UI is served from: the HTTPS listener, its certificate, the plain-HTTP redirect, login with TOTP, sessions and cookies, and the limits in front of them. The UI itself is M8. The build is **one branch, `web-service`**: one Sonnet agent, one lab pass at the end.

## What was read

- The spec: [02-architecture.md](../spec/02-architecture.md) (`flintwall-web`, the API, the management plane), [06-webui.md](../spec/06-webui.md) (Live data, Security), [11-security.md](../spec/11-security.md) (Management plane, Auth), [08-os-platform.md](../spec/08-os-platform.md) (the failsafe), and in [settings/system.md](../spec/settings/system.md): `/system/service`, `/system/service/ssh`, `/system/service/web`, `/system/user`, `/system/user/settings`, `/system/user/session`, `/system/user/api-token`, `/system/certificate/management`.
- Decisions: A-128, A-145, A-181, A-311, A-312, A-322, A-416, A-475, A-502, A-806, A-827, A-839, A-1112, A-1241, A-1362.
- The code: `internal/api` (the socket server and its limits), `internal/commit/guard.go` and `totp.go` (sessions, second factor), `internal/login` (`CheckPassword`, lockout, source keys), `internal/compile/nft/compile.go` and `mgmtfrom.go` (the management rows), `internal/recon/fw/failsafe.go` and `simulate.go`, `internal/schema/all/ports.go` (E-PORT-1), `internal/recon/certificate` (management certificate, the ACME http-01 responder), `internal/schema/firewall/roles.go`, `internal/auth`, `image/fwplatform/firstconfig.go`, `internal/update/box/kernel.go`, `internal/schema/catalog/gaps.go`.
- Backend: Go `crypto/tls` and `net/http` as of the toolchain pinned in `go.mod` (go1.27.3). Facts used: `MinVersion`; `CipherSuites` applies to TLS 1.2 only and its order is ignored; `CurvePreferences`, with the hybrid `X25519MLKEM768` in Go's default set and order ignored; `GetCertificate` called per handshake when `Certificates` is empty; `InsecureCipherSuites`; `ClientAuth` and `ClientCAs`; session tickets on by default with automatic key rotation; no TLS 1.3 0-RTT in Go's server; `http.Server` `ReadHeaderTimeout`, `IdleTimeout`, `MaxHeaderBytes`; HTTP/2 on by default over TLS; `http.CrossOriginProtection` (Sec-Fetch-Site and Origin checks). Version-sensitive ones are marked (unverified on 1.27) where they matter.
- What mature appliance platforms commonly offer for their management web service, described generically: HTTPS port and listen interfaces, certificate choice, minimum TLS version and cipher list, an HTTP-to-HTTPS redirect, HSTS, a session timeout, login lockout and throttling, a Host-header check against DNS rebinding with extra allowed names, a referer or origin check, a login banner, an anti-lockout rule, client certificates, a connection limit, and an access log.

## Questions

The design below assumes every recommendation; a different answer changes only the part named.

| Id | Question | Recommendation | Changes if answered otherwise |
|---|---|---|---|
| WEB-1 | A-827 has `flintwall-web` check logins and write records the core trusts for `via=web`. But that process "holds no secrets" (02-architecture), and checking a password needs the argon2id hashes, which are root-only. Who checks the password? | **The core.** `flintwall-web` forwards the name, password, source and local address over its own socket; the core runs `login.CheckPassword` with channel `web`, applies lockout, opens the session with the record, and returns a session token. A-827's trust rule stays: only the web uid may say `via=web` and state a source. The web process never sees a hash | `flintwall-web` would need read access to the hash file, which puts every hash one web bug away from the network |
| WEB-2 | Build `/system/service/api` (network REST with bearer tokens) in the same branch? It shares the listener code, and only `web` is in A-1362's list | **Yes**, after batch M item 3 (`/system/user/api-token`) merges, as its tokens are the API's only credential. If item 3 hasn't merged when this branch starts, `api` is built with `enabled` refused (E-WEB-8) and stays in `gaps.go` | `api` stays a gap until M8 |
| WEB-3 | The failsafe keeps only sshd's ports (A-182). When the kernel refuses the core's firewall the core stays up, so the web service could still work. Keep it open too? | **Yes:** the HTTPS port only (never the redirect port), from the zones naming `web`, narrowed by `allowed-from` and `listen-address` as for ssh | An operator who uses only the web UI needs the console in that state |
| WEB-4 | The catalogue additions in the audit below (15 rows marked **missing**, and `tls-curves` and `hsts` from Later to MVP) | **Add all**, as the audit gives them | Each one dropped goes to Omitted with a reason |
| WEB-5 | Web sessions live in the core's memory and aren't replicated. After an HA failover, or a core restart, a web user logs in again (a CLI session over SSH ends the same way today) | **Accept for 1.0,** said in the login page's message ("your session ended: the box restarted or failed over") and in ha.md. Replication `Later` | Session replication over the sync link: tokens are secrets, so it needs the secret channel's design first |

## 1. The audit

**State:** **in** (in the catalogue and right), **in, wrong** (in the catalogue, but the text disagrees with what's built, the backend, or the rest of the spec), **missing** (needed, not in the catalogue), **omit** (left out, with the reason). "Both" means the row applies to `web` and `api`.

### Settings

| Setting | State | Applies to | Notes |
|---|---|---|---|
| enabled | in | both | `web: yes` holds only with a zone naming it (E-WEB-1) |
| port | in | both | Shared port with `api` means a shared listener; their listen fields must then agree (E-WEB-5) |
| listen-address | in, wrong | both | `<interface>@<pool>` isn't in ssh's built type (`system.AddressOrInterface`), and the two should be one type. Use ssh's: addresses or interface names, with ssh's rules for tentative and link-local IPv6 (A-185) and absent addresses (A-954) |
| address-family | **missing** | both | ssh has it (A-317). `any`, `inet`, `inet6` |
| allowed-from | in, wrong | both | Says only "source match in the management row". Must also be checked by the core on login (the row can lag an alias), with ssh's semantics: an alias is what it holds now, one with nothing lets nobody in (A-185) |
| max-sessions | in | web | Logged-in web sessions. On `api` it means nothing (a token isn't a session): remove it there |
| certificate | in, wrong | both | Default "first-boot self-signed" is gone: since A-322 it's `management`, the box CA's leaf. Takes `management` or a `/system/certificate` name |
| tls-version | in | both | 1.2, 1.3 |
| tls-ciphers | in | both | TLS 1.2 only; Go ignores the order |
| tls-curves | in, wrong | both | `Later` → **MVP**: ssh warns when post-quantum kex is left out, and Go's `CurvePreferences` is one field. Names as Go's `CurveID`, with `X25519MLKEM768` |
| client-ca | in | both | `Later`: mutual TLS. Stays Later |
| http-redirect | in, wrong | web | Must say that the port-80 listener also answers ACME http-01 while it's on (A-312, A-1534), and that it redirects only to a host that passes the Host check, never to the request's Host as given |
| http-port | in | web | Must differ from `port` (E-WEB-6) |
| hsts | in, wrong | web | `Later` → **MVP**, default `no`: one header. Never `includeSubDomains`, never `preload` |
| hsts-max-age | **missing** | web | Duration, 5m to 2y, default 1y |
| session-lifetime | in | web | Absolute, from login |
| allowed-hosts | **missing** | web | Extra names for the Host check (DNS rebinding). The box's own names and addresses are always in |
| max-connections | **missing** | both | Open TCP connections, all sources. Default 256 |
| per-source-max-connections | **missing** | both | Per source, IPv6 by `lockout-ipv6-prefix`. Default 32 |
| login-rate | **missing** | both | Failed logins (web) or failed bearer tokens (api) per source per minute before the next is refused unchecked, with 429. Default 10. Bounds argon2id's cost (64 MiB, about a second each) |
| request-log | **missing** | both | `none`, `refused`, `all`; default `refused`. To logd, topic `web` |

### Status (read-only)

| Field | State | Notes |
|---|---|---|
| state | in | `running`, `disabled`, `failed`, plus `starting` |
| listening-on | in | From `internal/listeners` (sock_diag), so it's the kernel's truth, per family |
| allowed-zones | in | `firewall.ZoneManagement` |
| active-sessions | in | `web` only |
| certificate-expires-after | in | From the certificate in use |
| effective-prefixes | **missing** | As ssh: what `allowed-from` leaves, or the whole zone |
| certificate-in-use | **missing** | Name, fingerprint (SHA-256), names. The operator checks the browser's warning against it on first use |
| effective-ciphers, effective-curves | **missing** | What Go will really offer, as defaults are Go's |
| effective-hosts | **missing** | `web`: every name and address the Host check accepts |
| urls | **missing** | `https://<address>:<port>/` per listening address and the host name: what the console and CLI login summary print on first boot |
| refused | **missing** | Counters since start: host, origin, rate, connection limit, TLS handshake, bad token |
| process | **missing** | `flintwall-web`'s pid, uid, start time, restarts |

### Actions

| Action | State | Notes |
|---|---|---|
| restart | **missing** | Restarts `flintwall-web`. Sessions live in the core, so a browser reconnects without logging in. Audited |
| kill a session | in | Is `/system/user/session kill`, which revokes the token. Nothing new here |

### Validation (catalogue's five rules)

| Rule | State | Notes |
|---|---|---|
| `enabled=yes` with no zone naming it needs `force` | in | E-WEB-1 |
| `http-redirect=yes` on `api` | in, wrong | `api` has no such field, so the schema refuses it; no rule needed |
| `tls-ciphers` unknown or insecure | in | E-WEB-2 |
| Two services on one port, except `web` and `api` | in, wrong | It's E-PORT-1 now, which says web and api join "when built" |
| `tls-version=1.2` with a non-AEAD suite | in | W-WEB-1 |

### Omitted

| Setting | State | Why |
|---|---|---|
| Disable the Host check | omit (new) | `allowed-hosts` covers a proxy's or a DNS alias's name; an off switch only reopens DNS rebinding |
| Disable the origin or referer check | omit (new) | CSRF protection isn't optional; a same-origin UI never needs it off |
| Custom response headers | omit (new) | The security headers are fixed (A-1532); others gain nothing an appliance UI needs |
| Trusted proxies, X-Forwarded-For | omit (new) | The source is the TCP peer. A proxy in front would make every login one source for lockout |
| HTTP compression | omit (new) | Off for responses carrying a session's data (BREACH). Static assets are precompressed at build time, which isn't a setting |
| Session tickets, ticket keys | omit (new) | Go's default rotation. A setting would only let forward secrecy be weakened |
| OCSP stapling | omit (new) | The box CA has no responder, and public CAs are dropping OCSP |
| Encrypted Client Hello | omit (new) | Hides the name from the network on the path, which a management LAN doesn't need. Later if asked |
| tls-max-version, TLS 1.0 and 1.1 | in (`tls-version=any`) | As the catalogue has it |
| HTTP/2 off, timeouts, header size | omit (new) | Constants, as A-1241 has the API's: ReadHeaderTimeout 10 s, TLS handshake 10 s, idle 2 m, MaxHeaderBytes 64 KiB, HTTP/2 streams 100 |
| reverse-proxy, proxy, UPnP, captive portal, VRF | in | As the catalogue has them |

### Counts

21 settings rows: **in** 8, **in, wrong** 6, **missing** 7. 11 omitted rows: **omit** 9 (all new), **in** 2. 12 status fields: **in** 5, **missing** 7. 2 actions: **in** 1, **missing** 1. 5 validation rules: **in** 3, **in, wrong** 2. In all: **19 in, 8 in-but-wrong, 15 missing, 9 omit**.

## 2. Fail-open and related findings in the built code

| # | Where | What | Kind | Fixed by |
|---|---|---|---|---|
| F1 | `internal/compile/nft/compile.go:1242`, used at `:1260` | **Fail-open.** A zone naming `web` gets `tcp dport { 80, 443 }` to the box, and `api` 443, fixed, with no service behind them. A zone with `role=management` names both by default (`roles.go:26`, A-839). So anything else listening on 80 or 443 on the box, such as DNS over HTTPS (`doh-port` defaults to 443) on that zone's address, or the ACME responder's `:80`, is reachable from that zone through the management row, which isn't the row meant to let it in. Port 80 is open though `http-redirect` defaults to `no` | fail-open | A-1530 |
| F2 | `internal/compile/nft/compile.go:1317` | Only `ssh` is narrowed by its service's `allowed-from`; `web` and `api` would be the whole zone | fail-open once built | A-1530 |
| F3 | `internal/recon/fw/simulate.go:571-572` | The simulator mirrors F1: it says 80 and 443 are reachable, so "show the kernel's truth" holds only by sharing the bug. It must follow the compiler | truth | A-1530 |
| F4 | `internal/schema/all/ports.go:103-124` | E-PORT-1 leaves out web and api, so a commit putting DoH and the web service both on 443 on one address passes and one of them fails to bind at apply | silent | A-1534 |
| F5 | `internal/recon/certificate/status.go:117-118` | The management certificate's `in-use-by` says "/system/service/web and /system/service/api, from M8: live", a consumer that doesn't exist | truth | Read the real services |
| F6 | `internal/recon/certificate/acme.go:823` | The http-01 responder binds `:80` on every address while a challenge is open. The firewall row limits it to `acme-http-zones`, so it's not open, but once the web service owns 80 the bind fails and every http-01 order fails (said, as "can't be listened on") | fails closed, breaks ACME | A-1534 |
| F7 | `internal/api/api.go:63-66` | `Serve` has no write timeout, justified by "a local socket". Reusing it for a TCP listener would let a slow reader hold connections open | latent | `flintwall-web` has its own server (A-1531) |
| F8 | `image/fwplatform/firstconfig.go:121` | First config grants the management zone `["ssh"]`; the catalogue says first boot enables SSH and web there | gap | Add `web` when it's built |
| F9 | `internal/update/box/kernel.go:63-80` | The update trial's "management" ports are sshd's only, so a release that breaks the web service passes the trial | silent | Read the web port too |
| F10 | `internal/recon/fw/failsafe.go:24-35` | The failsafe keeps ssh only. Fails closed for web; WEB-3 | fail-closed | WEB-3 |

`internal/commit/totp.go:162-170` (`channelOf`) maps any `via` but console and web to ssh, and `api.go:155` lets a client set only `via=cli`, and `api.go:439-440` clears a declared `via` on session start. So a local client can't claim `via=web` today; that has to stay true once web exists (test in T-WEB-7).

## 3. The build design

### The shape

| Piece | Runs as | Job |
|---|---|---|
| `flintwalld`, new subsystem `internal/recon/web` | root | Binds the listeners, writes the certificate and key to a tmpfs, starts and supervises `flintwall-web`, serves `web.sock`, enforces sessions, lockout, idle and lifetime, raises alarms, gives status |
| `flintwall-web` (`cmd/flintwall-web`, `internal/web`) | `flintweb`, a fixed uid (988), no capabilities, `no_new_privs`, no supplementary groups | TLS, the redirect and ACME tokens on port 80, Host and origin checks, headers, connection and login-rate limits, the login and second-factor pages, proxying `/rest/` and upgrades to `web.sock`, the request log |
| `/run/flintwall/web.sock` | root, mode 0660, group `flintweb` | The core's API for the web process only. The core checks `SO_PEERCRED`: uid `flintweb` or refused and logged. Routes: `POST /web/login`, `POST /web/logout`, `POST /web/report`, `GET /web/acme/<token>`, and `/rest/...` carrying `X-Flintwall-Web-Token` |
| `/run/flintwall/web/` | tmpfs, 0700 `flintweb` | `cert.pem` (chain) and `key.pem`, 0400, written atomically by the core (A-475's pattern). SIGHUP tells the web process to reload |

The web process holds no hashes and no tokens beyond the cookie in the request it's handling. A bug there gives an attacker what passes through it, not the box (02-architecture).

### Objects (`internal/schema/system/web.go`)

Two singletons, `WebService` (`/system/service/web`) and `APIService` (`/system/service/api`), built from one field list with the web-only fields left off `api`. HA scope `Node` for both (`internal/schema/ha/scope.go`), as ssh.

| Field | Type | Default | web | api | Help, as the user sees it (no ids) |
|---|---|---|---|---|---|
| enabled | bool | web yes, api no | x | x | Serve the web UI over HTTPS / Serve the REST API over HTTPS to bearer tokens. |
| port | int 1-65535 | 443 | x | x | The HTTPS port. The firewall's management row follows. |
| listen-address | set of `AddressOrInterface`, 32 | empty | x | x | as ssh |
| address-family | any, inet, inet6 | any | x | x | Which families it listens on. |
| allowed-from | set of `SourceOrAlias`, 64 | empty | x | x | as ssh |
| max-sessions | int 1-1000 | 20 | x | | Logged-in web sessions at once. |
| certificate | `management` or ref `/system/certificate` | management | x | x | The certificate served. management is the box CA's certificate for its names and addresses. A new one applies without a restart. |
| tls-version | 1.2, 1.3 | 1.2 | x | x | The lowest TLS version accepted. |
| tls-ciphers | list of Go TLS 1.2 suite names, 32 | empty (Go's default) | x | x | TLS 1.2 suites. TLS 1.3's aren't configurable. |
| tls-curves | list of Go curve names, 8 | empty (Go's default) | x | x | Key exchange groups. Order is ignored. |
| http-redirect | bool | no | x | | Listen on http-port only to redirect to HTTPS and answer ACME http-01. Never serves content. |
| http-port | int 1-65535 | 80 | x | | |
| hsts | bool | no | x | | Send Strict-Transport-Security. A browser then refuses a certificate it doesn't trust, with no way to click through. |
| hsts-max-age | duration 5m-2y | 1y | x | | |
| session-lifetime | duration 5m-7d | 12h | x | | The longest a login lasts. The idle limit is the user's inactivity-timeout. |
| allowed-hosts | set of DNS names or addresses, 32 | empty | x | | Extra names the browser may use for the box, beyond its own names and addresses. |
| max-connections | int 1-10000 | 256 | x | x | |
| per-source-max-connections | int 1-1000 | 32 | x | x | Per address, an IPv6 source by its lockout-ipv6-prefix. |
| login-rate | int 1-1000 per minute | 10 | x | x | Failed logins (web) or bearer tokens (api) per source per minute before more are refused unchecked. |
| request-log | none, refused, all | refused | x | x | Requests written to the log. |

Status as the audit's table. Action `restart`, needing `write` on the path (it changes no config, as `/system/service/ssh regenerate-host-keys`).

**Confirm (A-128, A-416).** `users.go`'s `sshReach` list gains, for both services: `enabled`, `port`, `listen-address`, `address-family`, `allowed-from`, `tls-version`; and for web `allowed-hosts`. W-FW-38's path check (A-181) uses the web session's `Local`, which the core takes from `/web/login`.

### Listeners, IPv4 and IPv6 (A-1531)

- The core binds. With `address-family=any` and no `listen-address`: `0.0.0.0:<port>` and `[::]:<port>` with `IPV6_V6ONLY`, two sockets, so `listening-on` shows each family and a family can go alone. With addresses: one socket each. An interface name follows its addresses as ssh's does: IPv6 only once not tentative, never link-local, with `web-listen-address-absent` when a literal address isn't on the box unless `ip-nonlocal-bind` (A-954).
- The sockets go to `flintwall-web` as `ExtraFiles` at start, with a manifest (fd, address, port, `https` or `redirect`) in an environment variable. A changed listener set restarts the web process (sessions survive: they're the core's); a change of anything else doesn't (don't disturb what didn't change).
- `web` and `api` on one port share each socket (E-WEB-5 makes their listen fields agree). A request with `Authorization: Bearer` is the api's, only when `api` is enabled; a cookie is the web's, only when `web` is. A request carrying both is refused (400).
- Sources are unmapped (`::ffff:192.0.2.10` is `192.0.2.10`) before every check, as `login.ParseSource` does.
- `urls` lists IPv6 addresses in brackets.

### Firewall (A-1530)

- `mgmtPorts`' fixed web and api entries go. `mgmtMatch` gives `web`: `tcp dport <port>`, plus `tcp dport <http-port>` only while `http-redirect=yes`; `api`: `tcp dport <port>`; nothing while the service is `enabled=no`.
- `sshFrom` becomes `serviceFrom(path)`, used for ssh, web and api: the same family split and alias handling, and an alias with no data lets nobody in.
- `simulate.go` follows the same functions, so it can't drift from the compiler (one place for the port, one for the source).
- Failsafe (WEB-3): `failsafeWays` adds web's HTTPS port with its zones, `listen-address` and `allowed-from`, as it does for ssh. Not port 80.
- `listen-address` doesn't change the row (as ssh: two independent layers).

### TLS and certificates

- `tls.Config{MinVersion, CipherSuites, CurvePreferences, GetCertificate, NextProtos: h2, http/1.1}`; `Certificates` empty. Never `InsecureSkipVerify`, never a `KeyLogWriter`.
- The core resolves `certificate` (`management` is `/system/certificate/management`'s current leaf), writes chain and key to the tmpfs and sends SIGHUP. The web process loads both, checks the key matches, then swaps an atomic pointer. A load that fails keeps the old pair and reports it in `/web/report`, which raises `web-certificate-unusable`.
- No certificate at all (the master key locked, say): the web process doesn't serve HTTPS, never a certificate it made itself and never plain HTTP. The service is `failed` with `web-certificate-unusable`, and SSH or the console is the way in.
- `/system/certificate` `in-use-by` lists the services that name the row (F5), "live".
- **ACME (A-1534).** While `http-redirect=yes` and a challenge is open, the redirect listener answers `GET /.well-known/acme-challenge/<token>` by asking the core (`GET /web/acme/<token>` over `web.sock`, which calls `ChallengeResponse`), and the core's own responder doesn't bind. Otherwise the core's responder binds as today. E-PORT-1 treats the responder as not a fixed listener.

### Login, TOTP and sessions (A-1532, WEB-1)

1. `POST /login` (form or JSON: name, password). The web process applies the login rate first, then calls `POST /web/login` with name, password, source, local address and port.
2. The core runs `login.CheckPassword` (channel `web`, lockout, `allowed-address`, the group's `login-channels` must have `web`), then the service's `allowed-from` (as ssh's Match does), then `max-sessions`. Refusal: the web process gets "login failed" only; the reason goes to the audit and log, so a wrong name, password and lockout look the same to the client, as over SSH.
3. Success: the core opens a session (`via=web`, `Recorded`, method `password`, source, local) with `SecondFactor` set as A-502 has it, makes a 256-bit token, keeps its SHA-256 with the session, and returns the token, a CSRF token and the second-factor state.
4. The web process sets `__Host-flintwall=<token>; Secure; HttpOnly; SameSite=Strict; Path=/`, no `Domain`, no `Max-Age` (a browser session cookie; the core holds the real limits).
5. While the second factor is wanted, the core refuses everything but `POST /rest/session/second-factor`, `enrol-totp`, `confirm-totp` and logout, as it does now. Codes, recovery codes, the per-user wait (A-808) and the 3-try end are unchanged.
6. Each later request: the web process sends `X-Flintwall-Web-Token`; the core finds the session by hash, else 401 and the web process clears the cookie. The core ignores `X-Flintwall-Session` and `X-Flintwall-Via` on `web.sock`.
7. **Idle and lifetime:** the core ends a web session after the user's `inactivity-timeout` without a request not marked `X-Flintwall-Background: 1` (the UI marks polling and subscriptions), when `inactivity-policy=logout`, and at `session-lifetime` regardless. Audited as `session.end` with the reason.
8. **Logout** ends the session in the core. `/system/user/session kill` revokes the token at once; the next request is 401.
9. **Safe mode:** the web process holds `GET /rest/session/attach` for a session only while that browser's live connection is open (the M8 WebSocket; until then, a held request the placeholder page keeps). A lost browser is a lost session, as A-128 needs.
10. `must-change-password` is refused at commit today (E-USER-3). When M7's password policy builds it, the web session must be gated the same way as the second factor; noted here so it isn't missed.

### Requests: Host, origin, headers (A-1532)

- **Host check** (web only): the Host, port stripped, IPv6 brackets removed, compared case-blind with `effective-hosts`: `/system/identity`'s name and name plus domain, the certificate's names, every listening address, every address on interfaces in the allowed zones, and `allowed-hosts`. Otherwise 421 and a `refused` count. The redirect listener applies the same check, and redirects to `https://<host>:<port><path>` only for a host that passes.
- **Origin:** `http.CrossOriginProtection` on every non-safe method (unverified on 1.27 by name; the rule is Sec-Fetch-Site same-origin or none, else Origin equal to the request's own), plus the session's CSRF token in `X-Flintwall-CSRF` on every non-safe method, compared in constant time. An upgrade request needs a same-origin Origin.
- **Headers on every response:** `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy` with every feature off, `Cache-Control: no-store` on everything but hashed static assets, and HSTS when on. No `Server` version.
- **Before a session:** only `/login`, `/logout`, the second-factor page, static assets and the redirect. `/rest/schema` and `/rest/openapi.json`, open on the local socket, need a session over the network.
- **Placeholder UI:** an embedded login page, second-factor and enrolment pages, and a signed-in page saying the web UI comes with M8, with the session's user, source and expiry and a logout button. No JavaScript beyond one same-origin file. `/system/note login-banner` is shown above the login form, through escaping.

### Limits (A-1533)

| Limit | Where | Over it |
|---|---|---|
| `max-connections`, `per-source-max-connections` | web process, at accept, before TLS | Connection closed, counted |
| TLS handshake 10 s, header 10 s, idle 2 m, header bytes 64 KiB, body 16 MiB as the API, HTTP/2 streams 100 | web process, constants | Closed or 413 |
| `login-rate` per source per minute (IPv6 by `lockout-ipv6-prefix`) | web process, before the core is asked | 429 with Retry-After, no argon2id run, counted |
| At most 2 password checks running at once, box-wide | core, `/web/login` | Waits up to 5 s, then 503 |
| Lockout (`lockout-threshold`, `-window`, `-duration`, `lockout-ipv6-prefix`) | core, `CheckPassword`, shared with SSH | "login failed" |

The rate limit is not the lockout: it caps cost, while lockout is per user and source and survives restarts.

### Audit, log and alarms

| What | Where |
|---|---|
| Login success and refusal, with reason, source and local address | audit `login`, `via=web` (as `recon/accounts` writes for SSH) |
| Session start, second factor, end (logout, idle, lifetime, killed, user disabled) | audit `session.start`, `login.second-factor`, `session.end` |
| `restart` | audit `web.restart` |
| A request on `web.sock` from another uid | audit `web.socket-refused`, and refused |
| Refused requests (host, origin, CSRF, rate, limit, token) | logd topic `web`, per `request-log`, and `refused` counters |
| Alarms, per service (`web-` and `api-`) | `<svc>-not-running` (error), `<svc>-listen-nothing` (error), `<svc>-listen-address-absent` (warning), `<svc>-certificate-unusable` (error). Each clears on the pass that no longer reports it (A-414) |

### Error and warning codes

| Code | Rule |
|---|---|
| E-WEB-1 | `enabled=yes` and no zone names the service; needs `force` |
| E-WEB-2 | A `tls-ciphers` entry isn't a Go suite name, or is in `tls.InsecureCipherSuites`; or a `tls-curves` entry isn't a curve Go knows |
| E-WEB-3 | `certificate` names no `/system/certificate` row, or one with no key, or a CA-only row |
| E-WEB-4 | `allowed-from` names an alias that doesn't exist |
| E-WEB-5 | `web` and `api` on one port with different `listen-address` or `address-family` |
| E-WEB-6 | `http-port` equals `port`, with `http-redirect=yes` |
| E-WEB-7 | An `allowed-hosts` entry is neither a DNS name nor an address |
| E-WEB-8 | `api` `enabled=yes` while no API tokens exist to authenticate it (only if WEB-2 builds api before item 3) |
| E-PORT-1 | Extended: web `port`, web `http-port` while `http-redirect=yes`, api `port` |
| W-WEB-1 | `tls-version=1.2` with a non-AEAD suite in `tls-ciphers` |
| W-WEB-2 | The allowed zones include a `wan` zone |
| W-WEB-3 | `hsts=yes` with the box CA's certificate |
| W-WEB-4 | `listen-address` names an interface no row defines |
| W-WEB-5 | `tls-curves` set and leaves out every post-quantum hybrid |
| W-WEB-6 | `allowed-from` contains `0.0.0.0/0` or `::/0` |
| W-WEB-7 | `listen-address` holds an address on no interface in the allowed zones |

Each has a test that triggers it and a near miss that doesn't (T-LINT-1/2). Messages say what's wrong and how to fix it, with no ids.

### Failure modes

| What fails | What happens | Where it's said |
|---|---|---|
| `flintwall-web` dies | Core restarts it, 1 s doubling to 1 m; sessions survive | `state`, `process.restarts`, `web-not-running` after 10 s down |
| No usable certificate | No HTTPS served, never plain or self-made | `web-certificate-unusable`, `state=failed` |
| Certificate reload fails | Old pair kept | `web-certificate-unusable` with the reason |
| A bind fails (address gone, port taken) | That socket is left out, the rest served | `listening-on`, `-listen-address-absent` or `-listen-nothing` |
| Core down | Web answers 503 for everything but static assets; no login possible | 503 page: "the box's core isn't running; use SSH or the console" |
| Alias in `allowed-from` empty or not ready | Nobody let in, by the row and by the core's login check | compile note, as ssh |
| `web.sock` peer not `flintweb` | Refused | audit `web.socket-refused` |
| Login rate or connection limit | 429 or closed | `refused` counters, logd |

### HA

Both objects `Node`, as ssh: each box has its own addresses and management certificate. Sessions aren't replicated (WEB-5). The virtual address may be in `listen-address` with `ip-nonlocal-bind`, as ssh.

### Image

`flintweb` user and group (uid and gid 988) in the image's account files, `/run/flintwall/web` created by the core. `flintwall-web` in the image, built static like the other binaries. First config adds `web` to the management zone (F8). The update trial reads web's port as management (F9).

### Files

New: `cmd/flintwall-web/main.go`; `internal/web/{server,tls,hosts,origin,headers,limits,proxy,login,acme,static}.go` with `static/`; `internal/recon/web/{web,listen,supervise,cert,status}.go`; `internal/api/websock.go` (the `web.sock` routes); `internal/schema/system/web.go`. Changed: `internal/compile/nft/{compile,mgmtfrom}.go`, `internal/recon/fw/{failsafe,simulate}.go`, `internal/schema/all/ports.go`, `internal/commit/{users,guard,totp}.go` (confirm list, web sessions, idle and lifetime, token lookup), `internal/recon/certificate/{status,acme}.go`, `internal/alarm/registry.go`, `internal/schema/ha/scope.go`, `internal/daemon/daemon.go`, `image/fwplatform/firstconfig.go`, `internal/update/box/kernel.go`, the image's account files, `internal/schema/catalog/gaps.go` (both entries go), and the docs: the catalogue section, 12-testing.md (T-WEB-1 to 10), 13-roadmap.md, 02-architecture.md (`web.sock`).

Order inside the branch: schema and lint, firewall and E-PORT-1 (F1 to F4 fixed first, with their tests), core subsystem and `web.sock`, the web process, ACME, the placeholder UI, image, lab.

### The test plan

**Unit tests**, each with its control:

| Test | Deny | Control |
|---|---|---|
| Firewall rows | zone without `web`: no row; `http-redirect=no`: no port 80; `enabled=no`: no row; `allowed-from` outside: no match; empty alias: no match | zone with `web`: row on `port`; `http-redirect=yes`: port 80; prefix inside: match. IPv4 and IPv6 each |
| Simulator agrees with the compiler | the same cases through `simulate` | |
| E-PORT-1 | web 443 and DoH 443 on one address | different addresses |
| Each E-WEB and W-WEB code | trigger | near miss |
| Host check | `evil.example`, `[2001:db8::99]` not ours | box name, `192.0.2.1`, `[2001:db8::1]:443`, an `allowed-hosts` name |
| Origin and CSRF | cross-site POST; same-site without token; wrong token | same-origin with token |
| Redirect | unknown Host gets no redirect | known Host gets 301 to https on `port` |
| Cookie | attributes exact | |
| Login | wrong password, wrong `login-channels`, outside `allowed-from`, over `max-sessions` | right password |
| Second factor | enrolled user: everything but the code refused | right code then allowed |
| Idle and lifetime (fake clock) | background-only requests: ends at timeout; lifetime ends an active one | a user request resets idle |
| `web.sock` peer | another uid refused, `X-Flintwall-Session` and `-Via` ignored there | `flintweb` uid accepted |
| Local socket can't claim web | `via=web` declared over the local socket gives a non-web session | |
| Login rate | 11th failure in a minute: 429, no hash run (counted by the stand-in `verifyPassword`) | another source accepted; IPv6 in another /64 accepted, same /64 refused |
| TLS config | `tls-version=1.3`: a 1.2 client refused; excluded suite refused | allowed version and suite accepted |
| Certificate swap | | new fingerprint served after SIGHUP, same pid, an open connection unaffected |
| Bad certificate | mismatched key: old pair kept, reported | |

**Break checks** (`test/lab/mutations/web.pl`): remove the Host check, the CSRF compare, the `SameSite`/`HttpOnly`/`Secure` attributes, the peer uid check, the login-rate check, the `allowed-from` narrowing in the row and in the login, the `http-redirect` gate on port 80, the `MinVersion`, the idle timer, the token-hash lookup (accept any token). Each must fail a test.

**Lab** (`test/net/web_linux_test.go`, net VM namespaces, both families in every test; T-WEB ids added to 12-testing.md):

| Id | What | Control |
|---|---|---|
| T-WEB-1 | From a zone not naming `web`: HTTPS dropped; from outside `allowed-from`: dropped; port 80 closed with `http-redirect=no`; a DoH listener on 443 on the LAN address not reachable from a zone that names only `web` (F1) | allowed zone and source: 200; `http-redirect=yes`: 301 |
| T-WEB-2 | `tls-version=1.3`: `openssl s_client -tls1_2` refused; TLS 1.1 always refused | `-tls1_3` and default client accepted; certificate renew changes the fingerprint live, same pid |
| T-WEB-3 | Lockout from source A after threshold; another address in A's /64 locked | another /64 and another IPv4 address log in |
| T-WEB-4 | TOTP user: REST refused before the code | after the code, allowed; a key-less SSH login still asks as before |
| T-WEB-5 | Cookie after logout, after `kill`, after idle: 401 | live session 200 |
| T-WEB-6 | Wrong Host 421; cross-origin POST 403 | right Host and origin 200 |
| T-WEB-7 | `flintwall-web`: uid `flintweb`, `CapEff` 0, can't open the secret store or `web.sock` as another uid | the process serves |
| T-WEB-8 | Kill `flintwall-web`: alarm after 10 s | restarted, the same cookie still works |
| T-WEB-9 | ACME http-01 with `http-redirect=yes`, against the test CA the certificate tests use | issued |
| T-WEB-10 | Failsafe (kernel refuses the ruleset): non-allowed zone still dropped | web's HTTPS port reachable from its zone |
| (api, if WEB-2) | cookie on api, bearer on web-only port: refused | bearer on api: 200 |

One OS-test run for the image (user, first-boot `urls` on the console and reachability on the management zone, IPv4 and IPv6).

## Decisions taken here

A-1530 to A-1534 in [14-decisions.md](../spec/14-decisions.md): the management row follows the services (F1 to F3); the process and listener shape; sessions, cookies and request checks; the limits; ACME on the shared port 80 and E-PORT-1.

## Also found

- `internal/schema/catalog/gaps.go` gives the web service's reason as "for the web UI (M8), which isn't started"; it's batch M item 4 now. The build branch removes the entry, so no separate fix.
- 11-security.md lists `login-channels` as a group permission; the built groups have `Channels` (`internal/auth/auth.go:60`). Same thing, two names; the group design (item 3) should settle the word.

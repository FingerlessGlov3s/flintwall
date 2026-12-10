# Secrets and users: audit and build design (batch M, item 3)

The audit and build design for `/system/secret`, `/system/user/group`, `/system/user/api-token` and `/system/logging/audit` (A-1362), the third area of the batch that gives every MVP object its schema and catalogue rows (A-1362). Written before any of this code. Shape as [system-state-design.md](system-state-design.md).

Decisions made here: A-1488 to A-1496. Open questions come first, as SECUSER-1 to SECUSER-9, each with a recommendation. The build is one change set with one lab pass at the end (section 4).

## 0. Open questions

Each has a recommendation; the build goes ahead on the recommendation unless it is overruled, and none blocks the build from starting.

| Id | Question | Recommendation |
|---|---|---|
| SECUSER-1 | API tokens are used over the network only once a TCP listener exists, which is `/system/service/api` and `web`, area 4. Pull a bare API listener into this build, or keep it in area 4? | **Keep it in area 4.** This build tests token use over real TCP on IPv4, IPv6 and IPv4-mapped sockets on a test VM through the same handler area 4 will mount; area 4's lab pass repeats T-TOKEN-2 from a remote host. Pulling the listener in drags TLS, certificates and port sharing into this build. |
| SECUSER-2 | A named secret can be pointed at by any field the writer can write, including ones that send it off the box (a feed's `url-auth` to a URL of the writer's choice). Scope it? | **Yes: `usable-by`, a required list of path prefixes** (such as `/container`), with no default. A field outside it is refused (E-SECRET-3). |
| SECUSER-3 | May a user make, rotate and revoke API tokens for their own account without `user-admin`? | **Yes**, own account only, within their own group (a token never exceeds its user anyway), and only if the group allows the `api` channel. Others' tokens need `user-admin`. |
| SECUSER-4 | A token's `scope` is path rules only, so today it would carry every permission of the user's group (commit, rollback, shell, backup-secrets, update, addon). Limit it? | **Yes: a `permissions` list on the token, default empty**, a subset of the group's (E-TOKEN-4). `shell` is never allowed on a token (E-TOKEN-5): a leaked token must not be root. |
| SECUSER-5 | A plain `/rollback` restores removed users, keys and old password hashes with no acknowledgement; A-347 asks for one only on a boot-environment activate. | **Same rule for `/rollback` and snapshot restore:** credential changes listed and needing `ack=auth` (W-USER-1). Automatic reverts (safe mode, confirm) are exempt. Token secrets never come back either way (A-1492). |
| SECUSER-6 | When `max-size` forces audit pruning before `retention`: prune or refuse? | **Prune the oldest segment, record it, raise `audit-pruned-early`.** Refusing would lock out every config change on a full log. |
| SECUSER-7 | `forward-action`'s transport. | **Allow any remote action, warn on UDP (W-AUDIT-2)**: each entry is one message holding the whole entry as JSON, with `seq` and `hash`, so a collector can check the chain; after an outage the core resends from the last forwarded entry. |
| SECUSER-8 | A local account that is neither root nor a Flintwall user gets read on the API socket (A-21, A-146). With groups of your own, keep that? | **Refuse it** (E-AUTH, audited `auth.refused`). The socket is 0660 to the users' group, so only a member of it that isn't a user could reach it, and that is a misconfiguration to show, not a reader to serve. |
| SECUSER-9 | The catalogue additions in this audit (the **missing** rows below). | **All MVP**, as listed in section 1, except `rate-limit` and `request-count` on tokens (stay Later) and `rename` on a secret (Later). |

## What was read

- Spec: `/system/user`, `/system/user/settings`, `/system/user/session`, `/system/user/group`, `/system/user/api-token`, `/system/service`, `/system/service/web`, `/system/logging/*`, `/system/secret`, `/system/shell` in [settings/system.md](../spec/settings/system.md); [03-config-and-commit.md](../spec/03-config-and-commit.md#secrets); T-SECRET-1 to 4 and T-LOGIN-1 to 6 in [12-testing.md](../spec/12-testing.md); A-21, A-124, A-125, A-138, A-146, A-311, A-347, A-502, A-141, A-793, A-794, A-806, A-1000, A-1111, A-1236, A-1003, A-1362, A-1418, A-1420; ADDON-PERM-1.
- Code: `internal/auth/auth.go`; `internal/commit/{users,engine,candidate,view,history,boot,reconcile,totp,pipeline}.go`; `internal/store/{secrets,audit,atomic}.go`; `internal/masterkey/masterkey.go`; `internal/api/{api,peer_linux}.go`; `internal/daemon/daemon.go`; `internal/recon/accounts/accounts.go`; `internal/login/cache.go`; `internal/schema/system/{user,masterkey,logging}.go`; `internal/schema/types.go` (`SecretType`); `internal/schema/ha/scope.go`; `internal/alarm/registry.go`; `internal/schema/catalog/gaps.go`.
- Backends and standards: Go `crypto/subtle`, `crypto/sha256`, `golang.org/x/crypto/argon2` and `chacha20poly1305` (as used); RFC 6750 (Bearer tokens: header form; the query-string form is refused here, as URLs end up in logs); RFC 9106 (argon2id parameters, already A-124's); RFC 5424 and RFC 5848 (syslog, and why a chain needs off-box copies); RFC 4291 section 2.5.5.2 (IPv4-mapped addresses) and RFC 4007 (zones on link-local sources).
- Common practice: role groups with per-area read and write and separate privileged rights, a check of "who can do what"; API keys per user with expiry, an address allow-list, last use, a visible key prefix, revoke and regenerate, and read-only keys; a named secret store referenced by services with a scope; an audit trail with retention, size cap, remote forwarding, filters, export and tamper evidence.

## 1. The audit

**State:** **in** (catalogue right), **in, wrong** (catalogue or code disagrees with what's built or safe), **missing**, **omit** (with reason). **Built** says what exists.

### /system/secret

| Row | State | Built | Notes |
|---|---|---|---|
| name | in | nothing | Key. Same rules as other names; immutable while referenced |
| value | in, wrong | nothing | "Never returned by any API" is untrue: `/export show-secrets` (A-141) and a backup with secrets carry it, by design. Text fixed to say so |
| value=auto | **missing** | | Generates 32 random bytes, base64url; shown once on the set reply, like a token |
| comment | in | | |
| usable-by | **missing** | | SECUSER-2. Required path prefixes; E-SECRET-3 outside them |
| how a field refers to one | in, wrong | | "A secret field ... works the same way with a generated name" is untrue: inline secrets are anonymous references, not rows here. A-1489 defines the reference |
| is-set | in | | |
| last-changed | in | | From the store file's `created` |
| referenced-by | in | | Path, row and field of each user in the running config |
| readable | **missing** | | Whether the master key opens it now; feeds E-SECRET-4 and the `secrets` alarm |
| held-by-history | **missing** | | Revisions still naming its old value, which keep it from collection |
| E: remove while referenced | in | | E-SECRET-2 |
| E: history-held value kept | in | the store's collector already keeps history's references | |
| E: value fails the referring field's own check | **missing** | | A WireGuard key field pointed at a 5-byte secret. E-SECRET-5, checked at commit, never quoting the value |
| HA scope | **missing** | | `Shared`: the replicator already carries secret values of shared rows |
| rename | omit | | Later (SECUSER-9): references are by name, a rename is remove and add |
| expiry, rotation reminder | omit | | Nothing on the box can rotate an outside credential; the owning service's own expiry (a certificate's) is where that lives |
| binary values | omit | | base64 at the application, as every consumer here takes text |

### /system/user/group

| Row | State | Built | Notes |
|---|---|---|---|
| name | in, wrong | built-ins only, in code | `full` and `read` must be reserved (E-GROUP-1); "M7" note stale |
| path-rules | in | `auth.Rule`, `Group.Check` | Longest prefix mentioning the verb wins; `!` revokes |
| commit, rollback, safe-mode, reboot, tools, backup-secrets, update | in | enforced in `commit` | |
| shell | in | enforced; login cache `Shell` | |
| capture | in | nothing to gate yet | Gate lands with `/tool/capture` (area 5) |
| user-admin | in, wrong | enforced for writes under `/system/user` | Doesn't stop a `user-admin` holder writing a group with more than they hold and joining it: an escalation to `full`. A-1491 |
| addon | in, wrong | `auth.AllPerms` lacks it, so a non-root `full` user is refused every addon action | ADDON-PERM-1; fixed here (one permission list, A-1490) |
| login-channels | in | built-ins only | |
| comment | in | | |
| totp-required | **missing** | user-level only | The user row's note says "on a group as well, once groups are built" |
| members (status) | in | | |
| builtin (status) | in, wrong | | Built-ins aren't config rows: shown by the `builtins` action and accepted by `group` |
| check (action) | in | `Decision.Rule` exists, no action | `user=`, `path=`, `verb=` or `permission=`: allowed, and the deciding rule |
| E: bad prefix; delete with members; commit without write, or rollback without commit | in | | E-GROUP-2, E-GROUP-3, E-GROUP-4 |
| W: write on `/system/user` without user-admin; shell=yes; capture=yes | in | | W-GROUP-1 to W-GROUP-3 |
| E: grants beyond the actor | **missing** | | A-1491, E-GROUP-5 |
| W: `api` channel with no read anywhere | **missing** | | A token for it could do nothing. W-GROUP-4 |
| Omitted: skin, other GUI and telnet policies, ftp, password policy | in | | |
| HA scope | **missing** | | `Shared`, like `/system/user` |

### /system/user/api-token

| Row | State | Built | Notes |
|---|---|---|---|
| name | in | nothing | Unique per user |
| user | in | | Immutable; a Flintwall user, never root (E-TOKEN-1) |
| scope | in | | Required; E-TOKEN-2 if beyond the group, never narrowed silently |
| permissions | **missing** | | SECUSER-4 |
| expires | in, wrong | | A duration counts from creation, kept as a date, so a later edit of another field doesn't move it. `never` W-TOKEN-1 |
| allowed-from | in | | Within the user's `allowed-address` (E-TOKEN-3); IPv4-mapped sources match as IPv4; a link-local entry needs its zone (`fe80::/64%lan0`) |
| rate-limit | in (Later) | | |
| comment, disabled | in | | |
| token (status) | in, wrong | | `is-set` plus why it doesn't work: `state` below |
| state (status) | **missing** | | active, disabled, expired, revoked, user-disabled, channel-refused, no-secret (a rollback past its rotation) |
| id (status) | **missing** | | The token's public part, `fwt_<id>`, to find it from a log line without the secret |
| created, expires-after, last-used, last-used-from | in | | Kept outside config (A-1492) so use doesn't make commits |
| refused-uses (status) | **missing** | | Right id, wrong secret, or from outside `allowed-from`: count and last source |
| request-count | in (Later) | | |
| create | in, wrong | | Not an action: adding the row generates the secret and the set reply shows it once |
| rotate | in | | New secret shown once; the old one retired at once, no commit (A-1492) |
| revoke | in, wrong | | "Deletes the token" would be undone by a rollback. Retires the secret at once; the row stays with `state=revoked` until removed |
| W at runtime: expiring within 14 days | in | | Alarm `token-expiring:<user>/<name>` |
| E: user's group lacks `api` | in | | E-TOKEN-6 |
| Refused uses and lockout | **missing** | | A-1492: per source, as password lockout |
| HA scope | **missing** | | `Shared`; the retired set travels with it (A-1492) |
| Omitted: OAuth clients | in | | |

### /system/logging/audit

| Row | State | Built | Notes |
|---|---|---|---|
| retention | in | nothing: the log is never pruned | Segments and an anchor, A-1493 |
| max-size | in | nothing | SECUSER-6 |
| forward-action | in, wrong | nothing | Transport, catch-up and status undefined. A-1494, SECUSER-7 |
| entry fields seq to hash | in, wrong | `store.AuditEntry` | They're a view's columns, not the object's status; `via` also has cli, addon, system |
| field, detail | **missing** | in the code | Written today, not in the catalogue |
| entries, first-seq, last-seq, size, oldest (status) | **missing** | | |
| chain, last-verified (status) | **missing** | the 6-hourly walk raises `integrity` | ok or the first break, and when |
| forwarded-seq, forward-state (status) | **missing** | | |
| verify | in | `GET /rest/audit/verify` only | CLI missing |
| export | in | nothing | `from=`, `to=` times; JSON lines; streamed like `/export` |
| print with `where` (user, event, path, result, via, time) | **missing** | API takes `after` and `limit` only; no CLI at all | |
| recorded events list | in, wrong | | No token or group events yet; "lockout" is a refused `login` with its reason; capture and clock set belong to areas 5 and 2 |
| E: forward-action not remote; W: none | in | | E-AUDIT-1, W-AUDIT-1 |
| fail closed when unwritable | in | `Append` and callers | Shell's exception is A-1003 |
| Omitted: disable; delete records | in | | |
| prune record and anchor | **missing** | | A-1493 |

### Counts

75 rows, several naming a group of catalogue lines. **37 in and right, 13 in but wrong, 22 missing, 3 omitted with a reason.** By object: `/system/secret` 18 (7 in, 2 wrong, 6 missing, 3 omit), `/system/user/group` 19 (11, 4, 4, 0), `/system/user/api-token` 22 (12, 4, 6, 0), `/system/logging/audit` 16 (7, 3, 6, 0). The wrong ones that matter most are `revoke` (undone by a rollback) and `user-admin` (an escalation to `full`); the code's fail-open findings are below.

## 2. Fail-open and silent findings in the built code

| # | Where | What | Fix |
|---|---|---|---|
| F-1 | `internal/commit/candidate.go:729-749`, with `view.go:20` | **Fail-open.** An operator's `{"secret-ref": ...}` write is checked only for the reference existing in the store. Reads return every secret field's `ref` (`view.go:20`), as do the JSON export and `secret.write` audit entries (`candidate.go:727`). So anyone who can write one secret field that leaves the box (a blocklist's or alias feed's `url-auth`, an SNMP or backup credential) can point it at any reference they can read, a user's password hash, a WireGuard key or the backup passphrase, and the box sends that value to them. Latent today, as only `full` writes and it holds `backup-secrets`; live the day groups of your own exist, which this build adds. Addons were closed by A-793; operators weren't | A-1488: a reference is bound to its path and field |
| F-2 | `internal/daemon/daemon.go:154-155` | **Silent.** When the integrity walk itself fails (the audit or commit log can't be read), the error goes to the system log only: no alarm, so nobody is told the chains are no longer checked | A-1495: alarm `integrity-unchecked` |
| F-3 | `internal/store/secrets.go:268-271`, `283-288` | **Silent.** `CheckKey` and `Opens` decrypt one secret, picked at random by map order. A store where the key opens one file but another is damaged reports fine, and the damage shows only when a commit or apply needs that value | A-1495: check all at boot and on `recover`; name the unreadable and their referrers |
| F-4 | `internal/store/secrets.go:67-91`, `internal/masterkey/masterkey.go:159-165` | **Silent.** A master key file readable by group or others is used with no word | A-1495: alarm `master-key-exposed`; the key is still used (the box must come up) |
| F-5 | `internal/commit/users.go:40-43` | **Fail-open (narrow).** A socket peer is matched to a Flintwall user by name, not uid. A user whose name is one of the image's accounts (A-1236, alarmed) lends their group to any process of that system account that can reach the socket | A-1496: match uid from the allocation too |
| F-6 | `internal/commit/users.go:67`, `internal/api/peer_linux.go:46` | **Open by design (A-21).** Any other local account gets read | SECUSER-8 |
| F-7 | `internal/daemon/daemon.go:189-196` | **Window.** The socket is created at the umask's mode and chmodded after, so for a moment any local account can connect (and gets read, F-6) | A-1496: create it under a 0117 umask, or in a 0750 directory |
| F-8 | `internal/auth/auth.go:81-82` | **Fails closed, wrong.** `auth.AllPerms` lacks `addon`: a non-root `full` user is refused addons. Two permission lists (`auth`, `commit`) drift | A-1490: one list (ADDON-PERM-1) |
| F-9 | `internal/schema/system/user.go:153,161,162,183-184`; `internal/recon/accounts/accounts.go:523` | **Not said out loud.** `set-password`, `expire-password` (no handler: `ErrNoAction`), `must-change-password` (refused, E-USER-3) and `password-changed` (always empty) are MVP rows that aren't built and aren't in `gaps.go`; their help says "Built in M7" | Build them here (step 8); help text loses the milestone |
| F-10 | `internal/store/audit.go` (no pruning) | **Fails closed eventually.** The log only grows; a full dataset refuses every config change | A-1493 |

## 3. The build design

### Objects and where they live

| Piece | What | Where |
|---|---|---|
| Permission list | One list of permissions with help text, used by `auth`, `commit`, the schema's enum and the catalogue test | `internal/auth` |
| Groups | `/system/user/group` schema; `auth.Resolve(cfg, name)` returns a built-in or a configured group; `ActorFor`, the login cache, token checks call it | `internal/schema/system/group.go`, `internal/auth`, `internal/commit/users.go`, `internal/recon/accounts` |
| Named secrets | `/system/secret` schema; `secret-name` references; resolution at apply | `internal/schema/system/secret.go`, `internal/schema/types.go`, `internal/commit/candidate.go`, `pipeline.go` |
| Tokens | `/system/user/api-token` schema; token state file; `Engine.TokenActor`; `api.Bearer` handler | `internal/schema/system/token.go`, `internal/commit/token.go`, `internal/api/bearer.go` |
| Audit | Segments, anchor, pruning, forwarding, filters, export; `/system/logging/audit` singleton; CLI `print`, `verify`, `export` | `internal/store/audit.go`, `internal/commit/audit.go`, `internal/schema/system/logging.go`, `internal/cli` |

### Secret references (A-1488, A-1489)

- **Bound references (A-1488).** An operator's `{"secret-ref": R}` on path P, field F is taken only if R is F's value at P in the running config, a retained revision, or one of the actor's own candidates. Otherwise E-SECRET-1, "a stored secret can be reused only by the field it was written for: give the value, or name a /system/secret". Row copy, re-import of this box's export and undoing an edit keep working (same path and field). A password's hashed reference therefore can't reach a non-hashed field, and nothing can reach another object's secret.
- **Named secrets (A-1489).** A secret field takes `{"secret-name": "N"}` (API) or `field=secret-name:N` (CLI). Config stores `secret-name:N`, so history holds a name, never a value. At apply the core resolves N to the `/system/secret` row's `value` reference in the **same** revision, so a rollback brings the matching value with it. Changing N's value is a change to every referrer: the commit preview lists them under "affected by /system/secret N", and each referrer's subsystem gets the new value as it would a direct edit (a container restarts, a feed refetches). E-SECRET-3 if the field's path is outside `usable-by` (SECUSER-2), E-SECRET-5 if the value fails the field's `Check`, E-SECRET-6 for a hashed field (passwords), which never takes a named secret. Allowed where `SecretType.Hash == nil`.
- **Never in logs, exports or the API:** reads give `is-set`, `ref` (bound, so harmless) and `secret-name`; error messages never quote a value (`03-config-and-commit`); audit entries for `/system/secret` give `(set)`, `(changed)`; `/export` text form gives `secret-name:N` and leaves N's value out; `show-secrets` and a backup with secrets carry N's value like any other.

### Groups (A-1490, A-1491)

- **Schema.** Collection keyed by `name`, the catalogue's fields, plus `totp-required`. `permissions` is one `Set` field of the auth list's names (commit, rollback, safe-mode, shell, tools, capture, reboot, user-admin, backup-secrets, addon, update), not one boolean per permission: a new permission is one line in `auth`, and the catalogue keeps its rows as the list's values. `/system/user` `group` becomes "a built-in or a configured group" (E-USER-5 if neither).
- **Built-ins** `full` and `read` stay in code, reserved (E-GROUP-1), listed by the `builtins` action with their rules, and visible in `check`.
- **One evaluation.** `auth.Resolve` is the only way from a name to a `Group`; `ActorFor`, the login cache (`Shell`, `Channels`, `ReadLog`, `SecondFactor`), `TokenActor` and `check` all use it. A user whose group vanished resolves to nothing: no channels, no access (as today for an unknown built-in).
- **Live.** A group change applies at the next request in open sessions (as A-146), and rewrites the login cache in the same commit. A change that takes `shell` away ends that group's open shells (as `kill`).
- **No escalation (A-1491).** An actor that isn't root may not commit a group with a path verb or permission it doesn't hold itself, put a user (themselves included) in such a group, or give a group `user-admin` unless it holds every permission. E-GROUP-5 names the permission or rule. `full` users and root are unaffected.
- **Permissions:** read and write under `/system/user/group` need `user-admin` (existing `Check` rule). `check` is read.
- **Audit:** candidate edits and commits as today; `check` isn't audited (a read).

### API tokens (A-1492)

- **Format.** `fwt_<id>_<secret>`: `id` 16 base32 characters (public, the row's `id` status), `secret` 43 base64url characters (256 bits from `crypto/rand`). Stored: SHA-256 of the secret, in the secret store, as the row's write-only hashed field `secret` (`SecretType{Hash, Verify, Generate, AutoOnAdd}`; reads give `is-set` only), so it replicates on a pair with the row. A slow hash buys nothing on 256 random bits.
- **Shown once.** Adding a row, or `rotate`, returns the token in that reply and nowhere else: not in the commit, the audit entry (which has `id` only), the candidate, or a later read.
- **Retired set.** `rotate` and `revoke` put the old secret's reference in `secrets/retired.json` at once, synced, with no commit; the replicator sends the set, merged by union, so the peer retires it too. A token whose reference is retired never authenticates, whatever config says, so a rollback can't bring a revoked or rotated token back (`state=no-secret` or `revoked`; `rotate` to use it again). The collector drops a retired reference only once no retained revision names it.
- **Use.** `Authorization: Bearer fwt_...` only; a token in a query string or a cookie is refused (E-AUTH) and counted as refused. `TokenActor(token, source, local)`: parse; find the row by `id`; constant-time compare of SHA-256; then check, in order and each refusal with its own reason in the audit: retired, disabled, expired, user disabled, group lacks `api`, source outside `allowed-from` (an IPv4-mapped source as IPv4; a link-local source matched with its zone), source locked out. Effective rights: the intersection of `scope` with the group's path rules, and `permissions` with the group's permissions (SECUSER-4). Actor gets `Via=api`, `Token=<user>/<name>`, `Source`. No second factor (a token is a key, A-311).
- **Refusals and lockout.** A refused use waits a second before answering, counts toward `lockout-threshold` per source (IPv6 by `lockout-ipv6-prefix`) in a counter of its own, and a locked source is refused unchecked. An unknown `id` counts against the source only. Audited as `token.refused` with id, source and reason, at most one entry per source per minute plus a count, so a flood can't fill the log.
- **Use state** (`last-used`, `last-used-from`, `refused-uses`) in `config/state/tokens.json`, written at most every 10 s, never a commit.
- **Self-service** (SECUSER-3): adding, rotating and revoking a token of your own needs no `user-admin`, so `/system/user/api-token` writes are checked by row (`user` = actor) before the path rule's `user-admin` clause.
- **Alarms:** `token-expiring:<user>/<name>` (warning, 14 days), `token-expired:<user>/<name>` (warning, until disabled or removed).
- **Audit:** `token.create`, `token.rotate`, `token.revoke` (id, user, scope, permissions, expires; never the secret), `token.refused`; every request made with a token carries `token-name`.
- **Where it's served.** `api.Bearer(engine)` is an `http.Handler` wrapper that area 4 mounts on its listener. This build tests it on real TCP sockets (SECUSER-1).

### Audit log (A-1493, A-1494)

- **Segments.** `audit.log` becomes `audit/<first-seq>.log`, a new segment at 16 MiB. The current file is renamed to the first segment at upgrade, its chain untouched.
- **Anchor and pruning.** `audit/anchor.json` holds the first kept entry's `seq` and `prev-hash`. Pruning: append `audit.prune` (removed range, its last hash, reason `retention` or `max-size`), write the new anchor atomically, then remove the old segments; an interrupted prune finishes from the anchor at open. `Verify` starts from the anchor and checks that the `audit.prune` entry agrees with it, so a cut that isn't recorded is a break. Housekeeping runs hourly. A `max-size` prune before `retention` raises `audit-pruned-early` (SECUSER-6).
- **Forwarding.** After each append, the entry goes to `flintwall-logd` addressed to the `forward-action` directly (not through rules, so no rule can drop it), as JSON with topic `audit`. The core keeps `forwarded-seq` in `config/state/audit-forward.json`; while logd is unreachable it holds, and resends from there after (catch-up, oldest first, 1000 a second). `audit-forward-behind` when more than 1000 entries or 10 minutes behind. `forward-action=none` W-AUDIT-1; a UDP action W-AUDIT-2.
- **Reading.** API `GET /rest/audit` gains `user`, `event`, `path` (prefix), `result`, `via`, `from`, `to`; CLI `/system/logging/audit print [where ...]`, `verify`, `export from= to=` (JSON lines, streamed). Read needs read on `/system/logging/audit`, and A-794's per-path filter stays.
- **Status:** `entries`, `first-seq`, `last-seq`, `size`, `oldest`, `chain` (`ok` or the first break), `last-verified`, `forwarded-seq`, `forward-state` (`off`, `current`, `behind`, `unreachable`).

### Smaller fixes in the same build

- **A-1495:** F-2 alarm `integrity-unchecked`; F-3 `CheckKey` decrypts every secret at boot and after `recover`, and the `secrets` alarm names each unreadable reference with its referrers (`/system/secret readable` too); F-4 alarm `master-key-exposed` for a key file, sealed file or recovery file that isn't 0600 and root's.
- **A-1496:** F-5 uid match; F-7 socket mode at creation.
- **F-9:** `set-password` (asks with no echo, enforces the policy, `password-changed` set), `expire-password`, `must-change-password` enforced at the next interactive login as A-502's `enrol` is (the session is held to `set-password` on its own row), E-USER-3 removed, and the "M7" help text gone.

### HA

`/system/secret`, `/system/user/group`, `/system/user/api-token` are `Shared` in `scope.go` (the test refuses an unreviewed object). The retired set rides the replicator's payload. `/system/logging/audit` is `Node`: each box keeps its own log and forwards it. Token use state is per box.

### Error, warning and alarm codes

New, each with a test that triggers it and a near-miss that doesn't: E-SECRET-1 to 6; E-GROUP-1 to 5, W-GROUP-1 to 4; E-TOKEN-1 to 6, W-TOKEN-1 (`never`), W-TOKEN-2 (a token for a group with `backup-secrets`, say so); E-AUDIT-1, W-AUDIT-1, W-AUDIT-2; E-USER-5, W-USER-1 (SECUSER-5); E-AUTH (exists, new uses). Alarms, registered in `internal/alarm`: `integrity-unchecked` (error), `master-key-exposed` (error), `audit-pruned-early` (warning), `audit-forward-behind` (warning), `token-expiring:` (warning), `token-expired:` (warning), `user-without-group` (warning). No message, help or alarm text carries an internal id (`test/repo/noids_test.go`).

### Failure modes

| Failure | What happens | Seen as |
|---|---|---|
| Master key locked | Token checks can't verify: every token refused (fail closed); console and key logins unaffected | `master-key-locked`, `token.refused` reason `secrets locked` |
| Token state file unwritable | Use still allowed (it's a counter), refusals still counted in memory | `audit` alarm path for the record; status `last-used` stale with a note |
| Retired set unwritable | `rotate` and `revoke` fail and say why; the old secret keeps working until one succeeds, and the reply says so | The action's error, audited `failed` |
| Audit log unwritable | Config changes refused (as today); token use refused too, as each use is audited | `audit` |
| logd down with `forward-action` set | Entries held, resent after | `audit-forward-behind` |
| A group removed under a member | Refused (E-GROUP-3); via rollback it applies and the members resolve to nothing | `user-without-group` warning alarm |
| A named secret unreadable | Its referrers fail to apply as a missing secret does today | `secrets` alarm naming it |

### The test plan

**Unit, any OS** (break checks in `test/lab/mutations/secusers.pl`; each test fails with its part removed):

- F-1: a group with write on `/ip/dns/blocklist` only points `url-auth` at a user's password reference: refused (E-SECRET-1). Controls: copying a blocklist row with its own reference, and re-importing this box's JSON export, both commit. Break check: remove the binding, the refusal test fails.
- Named secrets: rollback across a value change applies the old value (read back from the apply's input); `usable-by` refuses and allows; E-SECRET-5 with a 5-byte value for a WireGuard key; remove while referenced refused. Search the commit log, audit log, JSON and text export, every read and the error bodies for the planted value: zero hits (T-SECRET-1's search); control: `show-secrets` has it once.
- Groups: `Check` table tests for nested prefixes and `!`; a custom group's login cache entry (`Shell`, `Channels`, `ReadLog`); escalation refused for each permission and a wider rule (control: equal rights commit); a group change seen by an open session's next request; `check` agrees with what a real request does, for 50 random user, path, verb triples.
- Tokens: format and parse; constant-time compare path (no early return on prefix); every refusal reason, each with a positive control; IPv4, IPv6, IPv4-mapped and a link-local source with and without zone against `allowed-from`; lockout per IPv4 address and per IPv6 /64 (control: a different /64 isn't locked); retired after rotate and revoke survives a rollback (control: an unrelated rollback keeps a live token working); the secret absent from every read, the commit and the audit entry.
- Audit: segments roll; prune writes the record and anchor and `Verify` passes (control: delete a segment by hand, `Verify` breaks at it); interrupted prune completes at open; forward catch-up resends exactly the missing range to a fake logd; filters; F-2's alarm with an unreadable segment.
- F-3, F-4, F-5, F-7, F-8, F-9 each with its control.

**Lab, net VM** (real core, namespaces, documentation addresses `192.0.2.0/24`, `198.51.100.0/24`, `2001:db8::/32`):

- **T-TOKEN-1** (new): tokens through `api.Bearer` on real TCP sockets bound on `192.0.2.1`, `2001:db8::1` and a dual-stack `[::]` socket reached by IPv4 (mapped). A `read`-group token reads `/rest/firewall/zone` from `192.0.2.10` and `2001:db8::10`; from `198.51.100.10` and `2001:db8:1::10` (outside `allowed-from`) refused, each with a positive control from inside. Write with read scope refused; with a write scope and `commit` permission, a change committed and audited with `token-name`. Five wrong secrets from `2001:db8:1::/64` lock that /64; `2001:db8:2::10` still works. Rotate: the old token refused within one request, the new works; rollback past the rotation: the old token still refused. Read every value the test claims from the API reply and the audit entry, not the HTTP status alone.
- **T-AUDIT-1** (new): `forward-action` to a syslog TCP receiver at `2001:db8::53` and another at `192.0.2.53`: 100 changes give 100 lines each, in order, whose `hash` chain verifies on the receiver; receiver down for 30 s then up: the gap resent, none twice, `audit-forward-behind` raised and cleared. Control: `forward-action=none` sends nothing.

**OS tests, OS-test VM** (real image, sshd, PAM, console):

- **T-GROUP-1** (new): a group `ops` with `/firewall:read,write`, `commit`, channels `ssh`, and a user in it. Over SSH on IPv4 and IPv6: commits a firewall change; refused on `/interface`; refused `/system/shell`; console login refused (channel). Change the group to drop `ssh`: the next login refused. Control: a `full` user does all of it.
- **T-USER-1** (new, F-9): `expire-password`, then SSH login on each family is held to `set-password`; after it, works; `password-changed` read back.

**Every surface search** (T-SECRET-1, extended): plant a named secret, a token and a password; search config, history, `/log`, the audit log, exports, backups without secrets, every API reply and the core's dumps. Zero hits outside `show-secrets` and a backup with secrets.

## 4. The build

One change set, committed per step, one lab pass at the end. Removes `/system/secret`, `/system/user/group`, `/system/user/api-token`, `/system/logging/audit` from `gaps.go`.

| Step | Builds | Tests |
|---|---|---|
| 1 | F-1 binding (A-1488); F-8 one permission list (A-1490 part); F-2, F-3, F-4 (A-1495); F-5, F-7 (A-1496) | Unit, break checks |
| 2 | `/system/user/group`: schema, `auth.Resolve`, `ActorFor`, login cache, `builtins`, `check`, escalation (A-1491), `totp-required` | Unit |
| 3 | `/system/secret`, `secret-name` references, `usable-by`, E-SECRET-2 to 6 (A-1489) | Unit, the surface search |
| 4 | `/system/user/api-token`, retired set and its replication, `TokenActor`, `api.Bearer`, lockout, alarms (A-1492) | Unit |
| 5 | Audit segments, anchor, pruning, filters, CLI, export, status (A-1493) | Unit |
| 6 | Audit forwarding (A-1494) | Unit with a fake logd |
| 7 | HA scope rows; catalogue rows per SECUSER-9; settings docs; `gaps.go` | `TestSchemaMatchesCatalogue`, scope test |
| 8 | F-9 password policy rows | Unit |
| 9 | One lab pass: T-TOKEN-1, T-AUDIT-1 (net VM), T-GROUP-1, T-USER-1 (OS-test VM), the surface search | Lab |

Steps 2 to 6 touch separate files after step 1 and can be committed in any order. Step 8 is the one to drop to a follow-up if the build runs long; its rows then go into `gaps.go` with that reason.

## Also found

- TOTP enrolments aren't config and aren't replicated, so on a pair a user enrolled on one box has no TOTP on the other, and a password login there asks to enrol. Not this area's; the HA area should decide (replicate with the secrets payload, as the retired set does).
- `GET /rest/audit/verify` answers `ok` from the audit chain alone while the same walk may have found the commit log cut (`TailMissing`); harmless as the daemon's walk raises `integrity`, but the reply should carry both.
- ADDON-PERM-1 is closed by step 1.

# Sessions, the terminal and the web sandbox

Design for one of the five changes that made the backend ready for M8. [README.md](README.md) lists them.

Owner's answers: A-3489 (the terminal), A-3490 (sessions not bound to an address), A-3500 (the web sandbox before the UI ships), A-3501 (sessions survive a planned restart). Design decisions: A-3467, A-3468, A-3469, A-3470, A-3471.

Related, not in this change: the lockout check knowing only SSH is a core fix. A-3490 changes which address `endStaleWebSessions` ends a session by; see [Address](#a-sessions-address-a-3490-a-3468).

## The half session: 403, and the cookie (A-3467)

Today `internal/api/api.go` answers a session that owes its second factor `401 E-SECOND-FACTOR` (`serve`, the `SecondFactor` check), and `internal/web/server.go` `serveREST` clears the cookie on any 401. A page script that asks for anything first logs a TOTP user out and leaves the session in the core.

Change:

1. The core answers a session that owes its second factor `403 E-SECOND-FACTOR`, as it answers must-change `403 E-USER-6`. The other 401 of that family, a local peer with no session whose user needs one (the `UserNeedsSession` check), becomes 403 too.
2. After this, the core sends 401 only for "no identity": `E-AUTH` (can't tell who, log in first) and `E-SESSION` (no such session). `TestUnauthorisedMeansNoSession` (new, `internal/api`) reads every `writeProblem(w, http.StatusUnauthorized, ...)` in the package's non-test source and fails on any code but those two, with a control fixture that holds a third.
3. `serveREST` keeps clearing the cookie on 401, which now means only that. No change of rule in the web process; the test in the web package pins it: a 403 from the core leaves the cookie.
4. `GET /rest/session` and `DELETE /rest/session` are allowed to a half session (`secondFactorAllowed`, `changePasswordAllowed`), so the page can learn what it owes and log out.
5. The generated documents (`/rest/schema`, `/rest/schema/<path>`, `/rest/openapi.json`, and `/rest/codes` once the renames change adds it) are answered before identity only on the local socket. A request that came through the web socket (`webActorKey` in its context) reaches them after the second-factor and must-change checks. On the local socket the socket's mode bits still decide.

## `GET /rest/session` (A-3467)

Today `GET` is 405. It answers the caller's own facts. Every request kind has an answer: a web session, a CLI session, a bearer token (no session: the token's actor), a local peer with no session.

```json
{
  "id": "<session id, absent for a token>",
  "user": "alice",
  "group": "operators",
  "via": "web",
  "source": "2001:db8:10::25",
  "login-source": "192.0.2.25",
  "local": "198.51.100.1:443",
  "second-factor": "done",
  "must-change": false,
  "started": "2026-11-24T09:00:00Z",
  "expires": "2026-11-24T21:00:00Z",
  "idle-limit": 600,
  "idle-left": 412,
  "idle-policy": "logout",
  "commit-mode": "staged",
  "safe-mode": {"held": true, "mine": false, "holder": "bob"},
  "permissions": ["read", "commit", "tools"],
  "access": {"/interface": "write", "/firewall/rule": "write", "/system/user": "read", "/system/backup": "none"},
  "csrf": "<the session's CSRF token, web sessions only>"
}
```

- Field kinds follow [typed-status.md](typed-status.md#the-vocabulary-a-3462): times RFC 3339 UTC, timespans integer seconds. A field that does not apply is absent (no `idle-*` for a token).
- `permissions` are the group's permission flags, the same words `commit.Perm` uses.
- `access` is, for every registered object path, the most the actor may do there by its permissions and path rules: `none`, `read` or `write`. It is computed with the same `a.require` and `a.Allow` calls a request makes, so it cannot disagree with them. 193 paths, cheap. An action's own need comes from its declaration ([actions-jobs.md](actions-jobs.md#1-an-actions-declaration-a-3472)), checked against `permissions` and `access` by the UI.
- `csrf` is only in a web session's answer. Same-origin is safe: the cookie is `SameSite=Strict`, and another origin can't read the answer.
- A half session (second factor owed, or must-change) gets only `id`, `user`, `via`, `second-factor`, `must-change`, `expires` and `csrf`.
- `/web/session` (the web process's own route on the core's socket, `websock.go`) is left as is for the server-rendered login pages.

Code: a new `commit.Engine.SessionSelf(a Actor) SessionSelf` in `internal/commit/sessionself.go`; the route in `onSession` (after the seam commit, `internal/api/session.go`).

## A session's address (A-3490, A-3468)

A web session is not bound to the address it logged in from. Each request:

- The actor's `Source` is the request's own (`X-Flintwall-Web-Source`, which the web process sets from the connection), unmapped and without a zone, not the session's. The audit records it. `websock.go` `rest()` sets `a.Source` from the header (it uses `v.Source` today).
- The session records `LoginSource` (fixed) and `Source` (the last request's, updated on every request that passes, background or not).
- The user's `allowed-address` is checked on every request, with `login.InPrefixes` on the user row's value from the running config, as `login.CheckPassword` checks it at login; and the web service's `allowed-from` with `WebServiceFrom("web", src)`. A request from a source either refuses is answered `403 E-SOURCE-1` "this session can't be used from this address", is audited (`session.refused-source`, at most once a minute per session and address), and does **not** end the session: moving back to an allowed network carries on. IPv6: the check is on the full address, as the login's is; the audit's per-address rate uses the /64, as the web process's limits do.
- `endStaleWebSessions` (`internal/commit/websessionend.go`) ends a session by its `Source` (the last request's), not its login address. If the core fixes have changed that function first, this change rebases onto it and keeps both changes.
- The session list (`/system/user/session`) shows `source` (last) and `login-source`.

The bearer path already uses the request's source and is unchanged.

## A session's clock (A-3468)

`expireWebSessions` compares wall-clock `Started` and `LastActive` with `e.now()`. It moves to the elapsed clock candidates and the confirm timer use (`e.elapsed()`, `dueAfter`): `Session` gains `startedAt` and `activeAt` (unexported, elapsed marks), set where `Started` and `LastActive` are set, and the lifetime and idle checks read only those. `Started` and `LastActive` stay for display. A clock step changes nothing about when a session ends.

The same loop publishes on the engine's bus, for the event socket of the UI-state change: `session.idle-warning` a minute before a web session's idle limit (A-320's warning; `User` and the session id in the event), and `session.end` with the reason when it ends. `e.Publish` exists; the event's `Path`/`User` fields are added by the UI-state change (README: if this change merges first, it sets the user in `Detail` and the UI-state change moves it).

## Sessions across a planned restart (A-3501, A-3469)

An addon install, upgrade or removal that changes objects restarts the core by design (A-666, `cmd/flintwalld/addon.go`, `noteRestart` then `a.restart()`). Web sessions are in memory, so everyone is logged out.

- **Save.** Just before the planned restart, `noteRestart`'s caller calls `e.SaveWebSessions()` and then `e.Publish("control-plane.restart", "an addon's objects changed")` (the event socket of the UI-state change forwards it). The file is `/run/flintwall/web-sessions.json`, root `0600`, written with `store.WriteNew` to a temporary name and renamed, synced. `/run` is a tmpfs, so a reboot never sees it.
- **Contents.** `{"version": 1, "boot-id": "<from /proc/sys/kernel/random/boot_id>", "written": <CLOCK_BOOTTIME in ns>, "sessions": [...]}`, each session: token hash (the SHA-256 the core keeps; never the token), CSRF token, id, user, user row id, group, login source, last source, local, auth method, second-factor state and tries, must-change, commit mode, the age since start and since last activity (elapsed, in ms). Nothing else: no candidate (candidates are the user's and on disk already), no safe-mode attachment, no job.
- **Load.** At start, before the API serves, `e.LoadWebSessions()`: open the file, **remove it at once** whatever follows, then use it only if the version is 1, the boot id is this boot's and `now(CLOCK_BOOTTIME) - written` is at most 120 s. Each session is restored only if its user row still exists with the same id and name, its group still has the web channel, its last source still passes `allowed-address` and `allowed-from`, and its lifetime has not passed counting the downtime. Restored: audited `session.restore`; dropped: audited `session.end` with the reason. The elapsed marks are rebuilt from the saved ages plus the downtime.
- **A crash** writes no file: every web user logs in again, as now. A file left by a planned restart that never happened is refused by the time check, and removed.
- Safe mode held by a web session follows today's rule for a core restart; this change does not change it (the guard's own state file decides).

## The terminal (A-3489, A-3470)

The terminal window is the CLI, run by the core as the user's own account, under a child of the web session, handed the session's candidate. A root shell inside it only with `web-shell` (A-328).

- **Route.** `GET /rest/terminal?rows=&cols=&term=&candidate=` with a WebSocket upgrade (`golang.org/x/net/websocket`, as the addon event socket uses), registered in the seam commit's route table from `internal/api/terminal.go`. Only a web session with its second factor done and no must-change; a token or a CLI session gets `403 E-TERM-1`. The web process passes the upgrade with its Origin check (`internal/web/request.go`, as today for `websocket`), and counts it as held-open (below).
- **What runs.** `e.OpenTerminal(a Actor, rows, cols int, term, candidate string)` in `internal/commit/terminal.go` (new): makes a child session with `childSession(a, a.Session, "terminal")`, then starts `/usr/bin/flint` on a PTY the core holds, with the user's uid and gid (`eff.ID(schema.PoolUID, rowID)` and the group's gid, as `ActorFor` matches them), no supplementary groups, `no_new_privs`, and an environment of `FLINTWALL_SESSION=<child id>`, `FLINTWALL_CANDIDATE=<candidate, if given and the user's own>`, `TERM`, `HOME` the user's own home from `home-dir`, checked to be the user's before use and left alone at the end, so history persists (A-3510, A-3630; with no user homes, one under the shell's home base as `OpenShell` makes, removed at the end), `PATH=/usr/bin:/bin`. It reuses `internal/shell`'s PTY start with a new option for the program, the credentials and the environment (`shell.Options` gains `Program`, `UID`, `GID`, `Env`), so the hang-up, drain and kill behaviour is the root shell's.
- **The session on the local socket.** The CLI (`internal/cli/cli.go`, where it `POST`s `/rest/session` at start) uses `FLINTWALL_SESSION` when set and makes no session of its own; it ends with the terminal. The core accepts a `terminal` session's id on the local socket only from a peer whose pid is the started process's and whose uid is the user's (`internal/api/api.go` `serve`, beside the web-session refusal). Its `Via` is `terminal`, so the line that refuses a `web` session's id there does not catch it, and its parent is the web session.
- **Who it is.** Every request the CLI makes is the user's own, with the group's rights, audited with the child session id and `via: terminal`; the child records its parent, so the audit links them. Second factor: the child inherits `done` from the parent.
- **Safe mode** from the terminal is refused (`E-TERM-2` "safe mode is the web UI's own switch"): a child that ends with its window must not hold the box's guard. The top bar's switch is the one.
- **The root shell.** `webShellGate` (`internal/commit/shell.go`) refuses the root shell to `via == "web"` unless `web-shell` is on. It is extended to any session whose chain of parents reaches a web session, so `/system/shell` typed in the terminal is held by `web-shell` too. `TestTerminalRootShellNeedsWebShell` is this rule's test, with `web-shell=yes` as its positive control.
- **Relay.** Binary WebSocket frames from the browser are keys; text frames are JSON control messages, `{"type":"resize","rows":40,"cols":120}`. From the core, binary frames are output, and a last text frame `{"type":"exit","code":0}` before the close. Input counts as the web session's activity (`Touch` of the parent).
- **Limits.** At most four terminals per web session (`E-TERM-3` past it). Ending the web session ends the child, which hangs up the CLI (the child-session rule of `endSessionLocked`).
- **Audit.** `terminal.start` and `terminal.end` (with the run's length) under the child id, as `shell.start`/`shell.end` are.
- `onShellOpen` (`internal/api/shell.go`) now asks for `Upgrade: flintwall-shell` before it starts a shell (the stray-POST note).

## The web sandbox (A-3500, A-3471)

`flintwall-web` runs as the web account with no capabilities, `Pdeathsig` and `no_new_privs`. Before the UI ships it also gets:

- **Landlock** (built in `cmd/flintwall-web`, new `sandbox_linux.go`, before it reads any network byte): file access read-only to the TLS directory and the web process's own files it reads at start, read-write to its web directory, nothing else; on ABI 4 and later, TCP bind and connect refused (its listeners are inherited at fd 3 onward, and it reaches the core over a Unix socket). The Landlock rule set comes from the start spec the core already passes. An ABI below 4 refuses to start, with an alarm (`web-sandbox`), as an addon is refused (`sandbox.LandlockRefusal`). The kernel is pinned at 6.18, which has ABI 6.
- **seccomp**: `sandbox.Install(sandbox.Profile{ThreadsOnly: true, OwnTgid: <its pid>, Drop: [execve, execveat, ...]})` from `internal/addon/sandbox` (the image-fetch child already uses a `Profile`, A-2665), refusing every call outside the allowlist with `EPERM`. Sockets: Unix stream (to the core) only; `socket()` of any other family refused. If `Profile` needs a field to refuse internet-family sockets, it is added in a new file of that package (`profile_web.go`), not by editing `seccomp.go` (wave 2's `p7-addon` owns that file).
- **Not dumpable** (`PR_SET_DUMPABLE 0`): no core dump and no ptrace by another process of the web account.
- **No private mount namespace.** Landlock's read-only allowlist covers what a mount namespace would hide, and building one needs privileges the process gives up before it runs any code of its own. Recorded in A-3471.

`docs/spec/11-security.md` is corrected now by this design: the threat table's line and the process-hardening row say what the process has, what it holds (the TLS key, and every password, cookie and token passing through it), and that seccomp and Landlock are owed before the UI ships.

## Serving the UI

The web process (`internal/web`) gets the server side of the bundle, empty until M8 puts files in it:

- `internal/web/bundle.go` (new): an `embed.FS` at `internal/web/ui/` (a placeholder `index.html` until M8), served for `GET`/`HEAD` of any path not under `/rest/`, `/login`, `/logout` and the server-rendered pages; a path with no file serves `index.html` (deep links).
- Content types by extension; files whose name holds a content hash (`name.<8+ hex>.js`) get `Cache-Control: public, max-age=31536000, immutable`; everything else keeps `no-store`.
- Pre-compressed copies (`.br`, `.gz`) made at build are served when the client accepts them, with `Vary: Accept-Encoding`. The web process compresses nothing at run time.
- The Content Security Policy gains `connect-src 'self'` for the event and terminal sockets, and the change checks, in headless Edge through the `flintwall-browser` skill, that a `wss:` URL of the same host is allowed by `'self'`; if it is not, the policy names `wss://<host>` from the Host check's own value.
- The Host check covers all of it, as now.

## Web process limits for sockets

`internal/web/limits.go`: `/rest/events` and `/rest/terminal` are held-open routes. A web session's sockets are counted per session (at most 4 event sockets, see [events-ui-state.md](events-ui-state.md#limits), and 4 terminals) and not against the per-source `maxHeldOpen` of 16, so two administrators behind one address don't starve each other. The per-source connection share (256 box-wide, `perSourceShare`) is unchanged. Whether Go's server carries a WebSocket over HTTP/2 or needs its own HTTP/1.1 connection is checked with a test against the real server (`internal/web/e2e_test.go` style) and written down.

## Tests

IPv4 and IPv6 in every test that has an address: a web session logged in over IPv4 and used over IPv6 and the other way.

- `internal/api` (extend `p2auth_test.go` or new `halfsession_test.go`): a half session asks `/rest/status`: `403`, and the second factor then succeeds on the same session. Control: a dead token is `401`. `TestUnauthorisedMeansNoSession`.
- `internal/web` (extend `server_test.go`): with the fake core answering `403 E-SECOND-FACTOR` the response keeps the cookie; with `401` it clears it.
- `GET /rest/session` (`internal/api/session_test.go`, new): a web session gets its CSRF token and a `POST` with it passes, and one with another session's token fails (control); a CLI session and a bearer token get their facts and no `csrf`; `access` agrees with a real `GET` and `PATCH` on three paths for a group with path rules (one allowed, one read-only, one refused), each checked by making the request, not by reading the rule.
- Half session and the documents: `GET /rest/schema` through the web socket before the code is `403`; on the local socket it is `200` (control).
- Address: a request from a source outside the user's `allowed-address` is `403 E-SOURCE-1`, the next from inside passes on the same cookie; the audit has the request's address, not the login's; `endStaleWebSessions` ends by the last source (a session that moved inside the allowed prefix survives a narrowing that excludes its login address).
- Clock: a test clock stepped back an hour and forward a day; the session ends at its elapsed idle limit both times (`internal/commit/websession_clock_test.go`).
- Planned restart (`internal/commit/websession_restart_test.go`): save, new engine, load: the cookie's next request is served; the file is gone after load; a file with another boot id, one older than 120 s, a removed user and a user moved to a group without web are each refused (each beside a passing case). The CSRF token is the same after.
- Terminal (`internal/commit/terminal_test.go` with a fake program; `internal/api/terminal_test.go` for the relay): resize reaches the PTY; the CLI's session id is refused from another pid (control: the started pid passes); safe mode from the terminal is refused; ending the web session ends the program; root shell needs `web-shell`.
- Sandbox: the `flintwall-web` binary on a lab VM (net VM, either): it cannot open `/etc/shadow`, `/var/lib/flintwall` or the core's API socket path for writing, cannot `connect()` a TCP socket, cannot `execve`; it still serves a login over IPv4 and IPv6 (positive control). As a Go test under `test/net` (`TestWebSandbox`), run by the coordinator.
- Break checks: answer a half session 401 again (the half-session test fails); take the source from the session again (the address test fails); drop the pid check on a terminal session (the terminal test fails); remove the Landlock call (`TestWebSandbox` fails).

Lab: the half-session row (a TOTP user, a browser script that fetches `/rest/status` before the code, both families) in headless Edge with `flintwall-browser`; the restart row (a web session with a staged candidate, an addon install that declares an object, the cookie's next answer and the candidate after); `TestWebSandbox`.

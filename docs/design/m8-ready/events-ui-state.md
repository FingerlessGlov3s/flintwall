# Events, UI state, sections and wording

Design for one of the five changes that made the backend ready for M8. [README.md](README.md) lists them.

Owner's answers: A-3487 (a WebSocket for events, notices, candidate changes and the heartbeat's ping; status polled by the browser, measured), A-3492 (the UI's own state is a separate unaudited personal object), A-3496 (schema groups are sections of the General tab, with a group order and an advanced mark), A-3497 (help keeps naming CLI commands; commit and confirm messages get a neutral form), A-3498 (a credential in a webhook URL is the user's risk). Design decisions: A-3478, A-3479, A-3480.

## 1. The event socket (A-3487, A-3478)

### Route

`GET /rest/events` with a WebSocket upgrade (`golang.org/x/net/websocket`, as `internal/addon/apisock/events.go` uses), root `events` in the seam commit's route table, code in `internal/api/events.go` and `internal/commit/eventhub.go` (both new). For a session (web or CLI) that may read; a bearer token is `403 E-EVENTS-2` (a token's requests each stand alone). The web process passes the upgrade with its Origin check and counts it as the session change sets out.

### Messages

JSON text frames. From the core:

| `type` | When | Body | To whom |
|---|---|---|---|
| `hello` | first, on open | `seq` (the last sequence number), `instance` (random, made at core start), `build` (the image's version), `schema-version` | the socket |
| `alarm` | an alarm raised, cleared or changed | `op`, `alarm` (the row `/rest/alarm` gives) | those `AlarmsFor` would show it to |
| `commit` | a commit applied, failed, reverted, confirmed; a confirm timer started or expired | `revision`, `user`, `result`, `confirm-by` (time) | everyone who may read |
| `candidate` | a change staged, undone, discarded, rebased, committed | `id`, `pending`, `base`, `session` (which session changed it) | the candidate's user only |
| `safe-mode` | on, off, takeover, revert, the guard's state | `state`, `holder`, `commits` | everyone who may read |
| `session` | `ending` (a minute before the idle limit, A-320), `ended` (with the reason), then the socket closes | `op`, `in`, `reason` | that session only |
| `job` | progress (at most once a second a job), end | `op`, `job` | the job's user only |
| `notice` | the control plane is about to restart, an update has been staged, other one-off messages the UI shows as a toast | `level`, `text`, `path` | everyone who may read |
| `event` | any other bus event (PPP and DHCP client changes, link changes) | `kind`, `time`, `path`, `detail` | those who may read `path` |
| `ping` | every 10 s | `t` | the socket |
| `gap` | the socket fell behind, or a resume is too old | `missed` | the socket |

Every message but `hello`, `ping` and `gap` has a `seq`, one counter for the core's life. From the client: `{"type":"pong","t":…}` and, as the first message only, `{"type":"resume","instance":"…","after":<seq>}`.

Status was first left off the socket and polled (below); since A-4720 the live reads are pushed on it as well, with the protocol in [the status push](#the-status-push-a-4720-a-4730-to-a-4738). A client may also send `subscribe`, `unsubscribe` and `resync` there.

### Where the events come from

The bus (`internal/commit/events.go`) carries `Event{Kind, Time, Detail}` with a 64-deep channel a subscriber. It gains `Path`, `User` (an event for one user only) and `Data map[string]any`, all optional, and `SubscribeN(n)`. The hub subscribes once with a depth of 1,024 and fans out. New publishers, each one line beside the code that does the thing:

- alarms: `raiseAlarmFrom` and the clear path in `internal/commit/boot.go`;
- commits and the confirm timer: `internal/commit/pipeline.go` and the confirm code;
- candidates: `internal/commit/candidate.go`, after each change, with `User` set;
- safe mode: `internal/commit/guard.go`;
- jobs: the actions change publishes `job.progress` and `job.end` with `User` set;
- sessions: the session change publishes `session.idle-warning` and `session.end` from `websession.go`, and `control-plane.restart` before a planned restart.

The hub maps a bus kind to a message type by a table in `eventhub.go`; an unknown kind is an `event`.

### Resume and loss

The hub keeps the last 1,024 messages. A `resume` whose `instance` is this core's and whose `after` is still in the ring gets the missed messages (filtered for the actor) before anything new; otherwise `gap` with `missed` (unknown is `-1`), and the client reads the status, alarms, candidates and jobs again. A socket's own queue holds 256 messages; past that it is emptied and sends `gap`. A different `instance` tells the UI the core restarted.

### The safe-mode heartbeat

While the socket's session holds safe mode, the open socket is the attachment the CLI's held `GET /rest/session/attach` is: the hub calls `e.Attach(a)` when safe mode is taken (or when a socket opens on a session that holds it) and releases it when the socket closes or two `ping`s in a row get no `pong` (20 s). The guard's grace then starts as it does for the CLI. With several sockets in one session (tabs, pop-outs), the grace starts when the last one goes. `POST /rest/safe-mode/heartbeat` stays for a client with no socket. This answers P7-17-3's third point: a path that dies without a reset ends the attachment in 20 s, not when TCP keepalive gives up.

### Limits

At most 4 event sockets a session (`429 E-EVENTS-1` past it) and 64 on the box. A socket counts against nothing else in the core. The web process's side is the session change's.

### Status, polled by the browser (now the fallback, A-4720)

The UI polls `GET /rest/<path>?view=status&fields=<the columns shown>` with `X-Flintwall-Background: 1`, at most once a second a visible window, and not at all for a hidden or minimised one. `fields` is the actions change's paging contract. `docs/spec/06-webui.md` "Live data" says so (this design branch has written it).

**Measured, by the budget.** The spec's budget is under 1% of a core for five open windows on the reference hardware. `test/lab/measure-status-poll.sh` (new): five pollers, each a different object (`/interface`, `/firewall/connection` with `limit=200`, `/routing/bgp/session`, `/ip/dhcp-server/active`, `/system/resource`), once a second, through the web port over IPv4 and then IPv6, for 10 minutes, reading the core's CPU from `/proc/<pid>/stat` before and after. It is run on the reference box (or the closest lab VM, said as such), after the netdev fixes's P7-04b-4 fix is in. The result is recorded with the numbers. Over budget: the owner is told, with which object costs most, before status moves into the core (A-3487: only if the budget is missed).

### The status push (A-4720, A-4730 to A-4738)

Polling could not meet the five-window budget on the reference hardware (each request costs the box about 7.5 ms there before anything is read), so the live reads moved onto this socket. Code: `internal/commit/pushhub.go` (the registry), `pushdiff.go` (the patch), `internal/api/push.go` (what may be pushed, and the read), `internal/api/events.go` (the messages), `ui/src/api/push.ts` and `useLive.ts` (the page).

From the client:

| `type` | Body | What it does |
|---|---|---|
| `subscribe` | `subs`: `[{id, kind, path, query, every}]` | `kind` `status` (default) or `log`; `path` after `/rest`; `query` the read's query; `every` the most often, in seconds (1 to 60), the window wants it. The same `id` again with the same read changes only its interval; with another read it replaces it |
| `unsubscribe` | `ids` | ends those subscriptions |
| `resync` | `ids` | sends their whole answer again (a page that saw a gap in `n`) |

From the core:

| `type` | Body | When |
|---|---|---|
| `hello` | `push`: `["status","log"]` | what this socket pushes; `log` only where the box has logd. A hello with none: the page polls |
| `status` | `id`, `n`, `gen`, `at`, and one of `full` (the REST answer), `patch` (A-4731), `error` (`{status, problem}`); `ended` | the first answer, each change, a refusal. `n` counts the subscription's frames from 1 with no gap; `ended` means the subscription is over (a refusal the read would give again: 400, 401, 403, 404, 405; an answer over 4 MiB; a cap) |
| `log` | `id`, `n`, and `live: true`, or `rows` (oldest first) with `skipped` and `withheld`, or `error` | the follow started (the page reads what came before it once), new lines, a burst cut to its newest 500, lines withheld from this user, the follow ended (it is started again) |

The registry keys a watcher by the rights it reads with (a session user's group and what the running config makes of it, and the permissions; anyone else's own name), the path and the query. A watcher is computed once each interval for all its subscribers, by the API's own GET handlers in the core, as an actor with those rights, so every withheld and permission rule of the read holds; a changed answer is diffed and encoded once. Each subscription holds at most one thing to send (the next patch, or the whole answer), which later answers collapse into, so a slow page never holds the registry. Rights are read again after every commit, and a subscription moves to the watcher of its new rights, or ends with the read's refusal. Caps: 64 subscriptions a socket, 128 a session, 256 watchers and 16 log follows on the box (`E-EVENTS-3`); a read that cannot be pushed is refused with `E-EVENTS-4`, and the page polls it.

The log's tail is one follow of logd a filter (the query of `/log` less `since`, `until`, `after`, `limit`), from a second before it starts; lines are sent four times a second, as `/log`'s rows, a container's lines withheld from a user without backup-secrets. The page keeps a line once, by its id, whichever of its read and the push brought it.

### Build id

`/rest/status` gains `build` (the image's version) and `instance`; the socket's `hello` carries both. The OpenAPI document (`internal/api/openapi.go`, owned here) adds every route these changes make and the ones that were missing: `/rest/session` (GET), `/rest/session/watch`, `/rest/candidate/{id}/undo` and `/redo`, `/rest/system/shell/open`, `/rest/terminal`, `/rest/events`, `/rest/job…`, `/rest/download/{ticket}`, `/rest/codes`, `?view=kernel` and the paging parameters, `if-revision`, the `X-Flintwall-CSRF` and `X-Flintwall-Background` headers, `/rest/discard`'s body. Control answers get a schema each (session, candidate, diff, status, report, job, file, page) instead of a bare `object`. `info.version` becomes the build. This change merges after the session change and the actions change, so their routes exist to describe.

## 2. The UI's own state (A-3492, A-3479)

- **A new personal object**, `/system/user/ui-state` (declared in `internal/schema/system/platform.go` beside `Preferences`; title "Web UI state"). `Personal: true` and a new `Object.Unaudited bool` (served `unaudited`), which only a personal object may set.
- **Fields**, group `Web UI`: `layout` (`String(262144)`: the last layout, the UI's own JSON, opaque to the core), `menu-state` (moved here from preferences, `List(String(256), 256)`), `favourites` (`List(String(256), 64)`, pinned windows), `recent` (`List(String(256), 32)`), `columns` (`List(String(4096), 256)`, `<window>=<col>,<col>` per window type), `dashboard` (`String(65536)`, the UI's own JSON).
- **Storage** (`internal/commit/uistate.go`, new): one file a user, `ui-state/<user row id>.json` in the state directory, written whole and atomically, under a lock for that user only (a `sync.Map` of mutexes). Keyed by row id, so a rename keeps it and a new user of an old name starts empty. No audit entry. At most 1 MiB a user (`400 E-UISTATE-1`). `dropRemovedUsersPersonal` removes a removed user's file.
- **The route** is the personal one that exists (`PATCH`/`GET /rest/system/user/ui-state`, `internal/api/personal.go`); `SetPersonal` and `Personal` send an `Unaudited` object to `uistate.go`.
- **Preferences stay as they are** (one file, audited), less `menu-state`, which moves: at start, a stored `menu-state` in `preferences.json` is copied to that user's `ui-state` file and taken out of `preferences.json`, once, audited as `preferences.moved` (one line a user). Preferences gain `language` (`Enum("en")`, default `en`; the spec's translation layer), which a user sets on purpose and is audited like the rest.
- **Not in backups.** `restore-personal` restores preferences and TOTP enrolments as now; UI state is not in the backup file. Not replicated to an HA peer, as preferences are not.
- **Measure** (the "medium until measured"): `internal/commit/uistate_measure_test.go`: 200 writes of `layout` by one user while four others hold full files: time each, and count audit entries (0). And the same 200 writes to `preferences` `views` before the change, for the record. The numbers go in the results note.

## 3. Sections, advanced fields, conditions, parents (A-3480)

`internal/schema/object.go` is this change's after the seam commit.

- **Group order.** `Object.Groups []string`: the order of its groups. Groups not named follow in order of first appearance. `NewRegistry` sorts an object's fields by group order, keeping declaration order inside a group, so a group is one run (86 objects interleave today). The uniform `disabled` goes first in `General`, `comment` last. Served: `ObjectMeta.groups` (the resolved order, every group). The UI shows tabs General, Status, Traffic, Log, and the groups as sections of General in this order (A-3496); `docs/spec/06-webui.md`'s object window line says so (written by this design branch).
- **Advanced.** `Field.Advanced bool`, served `advanced`. The UI hides advanced fields behind "Show advanced" in each section.
- **The data** lives in one table, `internal/schema/all/sections.go` (new): `groupOrder map[string][]string` and `advanced map[string][]string`, applied to the object copies in `RegistryWith` before `NewRegistry`. A path or a field name in the table that doesn't exist fails the registry build. This keeps the schema packages' declarations untouched (see README: the renames change and the typed-status change edit them).
- **Which objects.** Group order is written for every object with six or more groups (about 30; the coder lists them with the dump), by this rule: identity and on/off first, then what a new user must set (addresses, peers, the link), then behaviour, then timers and limits, then compatibility and debugging last. Advanced is written for the objects of the spec's first windows: `/interface` and its kinds, `/ip/address`, `/firewall/rule`, `/firewall/nat`, `/firewall/zone`, `/ip/dhcp-server` and `/network`, `/ip/dns`, `/routing/bgp/peer`, `/routing/ospf/interface`, `/interface/wireguard` and `/peer`, `/interface/pppoe-client`. Rule: a field is advanced when nearly every box keeps its default **and** it is a protocol timer, a buffer or queue size, a kernel tuning knob, or a compatibility or interoperability switch. The rest come with M8's windows, by the same rule.
- **Conditions**. `When` gains `IsNot []any`; `Field.When` stays one condition, and a new `Field.WhenAll []When` holds several that must all hold. Served as `when: [{"field", "is", "is-not"}]` (an array), replacing `when-field`/`when-is` (no client reads them yet). Filled for the discriminated objects P7-18-6 names: `/system/trigger/action` (`type`), `/routing/check` (`type`), `/firewall/alias-list` (`type`), `/interface/bond` (`mode`), `/firewall/ct-timeout-policy` (`protocol`), and the protocol-dependent matches of `/firewall/rule`, `/firewall/nat`, `/firewall/mangle` (ports, ICMP type, TCP flags). These declarations are in the schema packages (the renames change' and the typed-status change' files too): this change merges before them and they rebase. A `When` makes setting the field on a row where it doesn't apply an error; where `Validate` accepted that before, the change is listed in the results note (an accepted and ignored setting was a fault, R-08). The other 94 fields with a prose condition come with M8's windows; the list is in the results note.
- **Parents.** `Object.Parent string`: the field of a child object that names its parent's row (`/interface/wireguard/peer` → `interface`), served as `parent: {"path", "field"}`. In the same table file (`parents map[string]string`), for every object whose path extends another object's path and that has a field naming the parent (a `Ref` to it, or its name).
- **`keep-default`** (the `FieldMeta` half, as `fieldMeta` is in this change's `object.go`): `KeepDefault` is served as `keep-default`, so a form knows a value equal to the default is stored and means something.
- **Titles.** `/container/settings` becomes "Container settings"; the two lease histories "DHCP client lease history" and "DHCP server lease history". `TestTitlesUnique` (new, `internal/schema/all`).
- **Menu order and icons** are the UI's own (06-webui's menu), not schema data (A-3480).

## 4. Wording (A-3497) and webhooks (A-3498)

- **Commit and confirm.** About 39 messages tell the user to run `/commit` or `/confirm`. Each is reworded to name the act, not the command: "commit the candidate", "confirm the commit within the window". Found with `git grep -n -E '"[^"]*/(commit|confirm)\b'` over non-test Go, less routes. Messages that name an argument (`force=yes`, `acknowledge=...`) and help texts that name CLI commands are kept (A-3497: the UI teaches the CLI). Several of these strings are in files the session change and the actions change own (`internal/api/*.go`): this sweep is the last commit of the branch, made after rebasing on both.
- **Internal ids in user text.** `image/fwplatform/answer.go:270` ("(A-460)" in an installer error) and `image/overlay/etc/init.d/fw-mounts:54` and `:71` ("(A-453)" in boot log lines): the ids move to comments. The repo test that holds this (A-1440) is extended to `image/` Go strings and the init scripts' `echo`/`logger` lines.
- **Webhook URL and headers** (A-3498): nothing is refused. The help of `url` and `headers` (`internal/schema/system/trigger.go`) says that a token in the URL or a header is shown in reads, diffs, history, exports and support bundles, and that `auth` is a secret field for an `Authorization` header.

## Tests

IPv4 and IPv6 wherever there is an address; each deny with its allow.

- Event socket (`internal/api/events_test.go`, `internal/commit/eventhub_test.go`): `hello` first; an alarm raised reaches a reader and not a user whose path rules hide it (control: a user who may see it gets it); a candidate change reaches its user only; resume within the ring replays, outside it gets `gap`; a socket that stops reading gets `gap` and the hub does not block a commit (a commit completes with a stuck socket); the fifth socket of a session is 429; a token is 403.
- Heartbeat: a session holding safe mode with a socket; the socket stops answering pings: the guard's grace starts within 25 s (test clock); a second socket keeps it attached until it goes too. Over a real connection in the lab: a drop rule with no reset on the web port (IPv4, then IPv6): the grace starts within 30 s.
- UI state (`internal/commit/uistate_test.go`): a write is not audited (count before and after), a preferences write still is (control); a renamed user keeps their state, a new user of a removed user's name starts empty; the 1 MiB limit; `menu-state` moved once and only once (start twice).
- Sections (`internal/schema/all/sections_test.go`): every object's served fields come in one run per group, in the served `groups` order; `disabled` is first in General; every name in the table exists (a planted bad name fails the build: the control); titles unique; `When` served and enforced for the discriminated objects (a TCP-flag match on a UDP rule is refused, on a TCP rule accepted).
- Wording: the extended id test, with a planted id in a test fixture as its control.
- OpenAPI (`internal/api/openapi_test.go`, extend): every route the server answers has a path in the document (the test walks the route table and the fixed routes).
- Break checks: publish nothing on a candidate change (the candidate event test fails); never release the attachment on missed pings (the heartbeat test fails); audit UI-state writes (the not-audited test fails); stop sorting fields by group (the sections test fails).

Lab: `measure-status-poll.sh` and the heartbeat drop test above; the five-users row (five users near their limits, 200 writes, time and audit growth).

# Actions as data, errors, jobs, files and paging

Design for one of the five changes that made the backend ready for M8. [README.md](README.md) lists them.

Owner's answers: A-3488 (a job object), A-3491 (show-only actions need only read and are not audited, by a declared mark; `show-client-config` needs secrets; the generated-file check), A-3499 (one streamed download route, one file result type). Design decisions: A-3472 to A-3477.

The order inside this change: 1 and 2 first (the declaration and the show-only marks), then 6 (files, as the upload refusal is a fault), then 3, 4, 5, 7.

## 1. An action's declaration (A-3472)

After the seam commit, `schema.Action` and `ActionMeta` live in `internal/schema/action.go`, which this change owns.

```go
type Action struct {
	Name string
	Help string
	Args []Field

	// Needs is the permission the action needs on its path: read, write, commit, tools, capture,
	// update, backup-secrets, addon, rollback, user-admin, shell, reboot. Empty is commit.
	Needs string
	// Also are further permissions: each on Path (the action's own when empty), always, or only
	// when the argument When is set to something other than no, false, 0 or empty.
	Also []Need
	// OwnRow lets a user run it on their own row without Needs, as set-password and the TOTP
	// actions allow.
	OwnRow bool
	// ReadOnly: it changes nothing on the box. It needs read on the path by the path rules (a GET's
	// verb), not write, and it is not audited unless Audited.
	ReadOnly bool
	// Audited: on the audit record even though ReadOnly, as a certificate export with a passphrase is.
	Audited bool
	// Impact: "" (no disturbance), "disrupts" (traffic or a session drops: a reset, a restart, a
	// failover) or "destroys" (data goes: wipe, purge, delete, restore over). A client asks before
	// either.
	Impact string
	// Scope: "row" (needs a selector), "object" (refuses one) or "either".
	Scope string
	// Run: "" (the request waits for the answer), "stream" (lines as they come, ?stream=1) or "job".
	Run string
	// Cancel: a job or stream can be stopped part way.
	Cancel bool
	// Upload: takes a file in chunks, with the arguments internal/upload reads.
	Upload bool
	// Result: "" (an object), "file" (one file, see section 6), "candidate" (stages into a
	// candidate, and answers its id).
	Result string
}

type Need struct{ Perm, When, Path string }
```

`ActionMeta` serves every field (`needs`, `also`, `own-row`, `read-only`, `audited`, `impact`, `scope`, `run`, `cancel`, `upload`, `result`), all `omitempty` except `needs` and `scope`, which are always given.

`NewRegistry` refuses (through a check function in `action.go` that the seam commit has `add` call): an unknown `Needs`, `Impact`, `Scope`, `Run` or `Result` word; `Scope` empty; `Upload` without the chunk arguments; `Result: "candidate"` without a `candidate` argument; `Cancel` with `Run` empty. `schema.Perms` (the list of permission words) is in `action.go`; a test in `internal/commit` holds it equal to the `Perm` constants.

### The engine reads it

`RunAction` (`internal/commit/reconcile.go`): `readOnlyAction`, the path cases for `update`, `/system/health`, `tool.Paths`, `tool.CapturePaths`, the boot-environment `rollback`, the certificate export's and backup download's `backup-secrets`, the master key, `addon` and the addon `logs` exception, and `candidateStagers` are all deleted. In their place, one function, `actionNeeds(o, decl, args) []need`, builds the list from `Needs`, `Also` and `OwnRow`, and the verb for the path rules is `read` when `ReadOnly`, else `write`. Audit: `!ReadOnly || Audited`. Staging: `Result == "candidate"`.

The actions the engine runs itself before the generic path (`/system/shell command`, the personal object's, `/system/reboot`, the audit log's, the token's, the group's, the user's password and TOTP actions, `/system/user/session kill`, `/system/allocation purge`, `/system/health`, `/system/drift repair`) keep their handlers; their declarations must say what those handlers check, and `TestActionNeedsAsDeclared` (below) proves they do.

### The CLI reads it

| Today, by name | From the declaration |
|---|---|
| `internal/cli/stream.go` `streams()`: `/tool/*` and `run` | `Run == "stream"` |
| `internal/cli/upload.go`: three paths whose `upload` reads stdin | `Upload` |
| `objcmds.go:431`: the first word is a row unless it holds `=` | `Scope`: `object` never takes a row word; `row` always does |
| `objcmds.go:493`: an argument named `candidate` is filled in | `Result == "candidate"` |
| `objcmds.go:509`: asks before `/system/reboot` | asks before any `Impact` of `disrupts` or `destroys`, on a terminal only, as reboot does now; `force` (or a script) does not ask |
| `objcmds.go:574`: support-bundle's base64 `data` | `Result == "file"` (section 6) |
| `Run == "job"` | section 4 |

### Every declaration

All 328 actions get `Scope` and, where it isn't `commit`, `Needs`; the others get what applies. The coder fills them from the code they replace (the deleted name lists are the source for `Needs`, `Also` and `ReadOnly`) and from reading each action's handler for `Impact`, `Scope`, `Run` and `Result`. `Impact` rule: `destroys` for remove, delete, wipe, destroy, purge, flush (of stored data, not a cache), clear (of data), restore, uninstall, revert, rollback, forget; `disrupts` for reset, restart, reboot, shutdown, failover, kill, stop (of a service or session), reconnect, renew where the address can change, activate, release, flush of a cache that traffic uses (DNS, neighbours, FDB, flowtable), reattach. The heuristic count is 118; the coder reads each.

## 2. Show-only actions (A-3491, A-3473)

`ReadOnly: true` with `Needs: "read"` for every action that only shows state. The 22 names on the old list keep it (each checked: it really changes nothing). Added (the actions found to be show-only, and the rest of the dump's show-only actions):

| Object | Actions |
|---|---|
| `/routing/ospf/instance` | `show-lsdb`, `show-state`, `show-topology` |
| `/routing/ospf/area` | `show-lsdb` |
| `/routing/ospf/interface` | `show-neighbors` |
| `/routing/ospf/neighbor` | `show-lsdb` |
| `/routing/bgp/instance`, `/routing/bgp/peer`, `/routing/bird` | `show-config` |
| `/routing/bird` | `configure-check` |
| `/routing/bfd/session` | `show-sessions` |
| `/routing/filter` | `show-compiled`, `test` |
| `/routing/table` | `show-routes` |
| `/routing/route`, `/routing/rule` | `lookup` (already by name) |
| `/firewall/connection-log` | `stats` |
| `/system/disk` | `history` |
| `/system/disk/device` | `smart-report` |
| `/system/logging/action` | `show` |
| `/system/ha/sync` | `dump-caches`, if its handler writes nothing (the coder reads it; if it writes a file, it is not read-only) |
| `/ip/dns/access` | `check` |
| `/system/user/group` | `check` (its handler; declare it) |
| `/system/trigger` | `test` |
| `/system/backup`, `/system/backup/target` | `list` (already by name) |
| `/ip/mdns-relay` | `browse` (sends queries but changes nothing) |

Not read-only, because they act outside the box: every `test` that sends something (`/system/notification`, `/system/logging/action`, `/ip/dns/forward`, `/container/registry`, `/system/backup/target`, `/system/certificate/dns-update`), `/system/trigger fire`, `/system/disk/device smart-test`.

**The two with secrets**, by A-3491:

- `/interface/wireguard/peer show-client-config`: `ReadOnly`, `Needs: "read"`, `Also: [{Perm: "backup-secrets"}]`, `Audited`. It shows a client file with a private key.
- **The generated-file check**, done for this design at `a683236a` and recorded in A-3473:
  - `show-config` of `/routing/bgp/instance`, `/routing/bgp/peer` and `/routing/bird` (`internal/recon/bird/status.go`, `Action`, `name == "show-config"`) shows the generated model (`m.Global`, `m.Filters`, `m.Protocols`, `m.Sessions`). The generator writes every secret as a placeholder, `"{{<secret ref>}}"` (`internal/bird/conf/conf.go`, `gen.secret`): BGP's MD5 `password` (`bgp.go:213`), TCP-AO keys' `secret` (`bgp.go:379`), OSPF's `password` (`ospf.go:249`, `:259`, `:470`) and the RPKI transport's (`ospf.go:577`). The model is kept before the placeholders are filled, and `maskSecrets` replaces each `password "..."` and `secret "..."` again. So the text shown never holds a password. **Stays at `read`.** `/routing/filter show-compiled` shows filters only: `read`. The branch adds a test that runs `show-config` on a peer with a password and a TCP-AO key and fails if the secret's value (from the test's secret store) is anywhere in the answer, with a control that the placeholder's masked form is there.
  - `/container logs` shows the container's own output (`cmd/flintwall-ctr`, the `logs` op reads the recent-output file). It is not a generated file, and the box passes secret values into a container's environment, which a program may print. The condition of A-3491 cannot be met, so it does **not** stay at `read`: `ReadOnly`, `Needs: "read"`, `Also: [{Perm: "backup-secrets"}]`, `Audited`, as `show-client-config`.
  - `/system/addon logs` keeps reading `/log`'s permission (`Also: [{Perm: "read", Path: "/log"}]`).

## 3. Errors tied to a field, and true HTTP codes (A-3474)

Today every error from a subsystem's action is `500 E-ACTION` with its text.

- New in `internal/recon/actionerr.go`: `type ArgError struct{ Arg, Code, Msg string }` (the caller's argument is wrong: 400, `Field` = `Arg`), `type StateError struct{ Code, Msg string }` (refused by the state of the box or the row: 409), `type UnavailableError struct{ Code, Msg string }` (what it needs is not running: 503), with constructors `recon.BadArg(arg, code, format, ...)`, `recon.Refused(code, format, ...)`, `recon.Unavailable(code, format, ...)`. `recon.ErrNoAction` stays (400 `E-ACTION`, "not implemented").
- `RunAction` maps them to `commit.Error` with `ErrInvalid`/`ErrConflict`/a new `ErrUnavailable` kind (503 in `errProblems`), the problem's `Field` and `Code` set, `Rule` `argument`/`state`/`unavailable`, and the message through `hideSecretText` as now. A plain error stays `500 E-ACTION`, and is now also logged at error with the path and action (it is a fault).
- The engine's own argument refusals put the name in `Field` and leave it out of the message: `E-TYPE` (`Field: k`, message the type's rule), `E-REQUIRED` (`Field: name`, "must be set"), `E-UNKNOWN` (`Field: k`, "this action has no such argument"). `refuse` gains a sibling, `refuseField(kind, code, rule, path, field, msg)`; the other `refuse` calls in `internal/commit` whose message starts with a field's name are moved to it (the coder lists them with `git grep -n 'refuse(.*+": "'`).
- Subsystems: each `Action` handler's errors about an argument become `BadArg`, about state `Refused`, about a missing daemon `Unavailable`. Done in this change for every handler under `internal/recon` (one commit per package): the rule is "if the message names an argument the caller sent, it is `BadArg`; if the caller could make it succeed by changing the box first, `Refused`; if it would succeed later on its own, `Unavailable`; else leave it". The ones P7-18-4 names first: backup `restore-preview` with a wrong passphrase (`BadArg("passphrase", "E-BACKUP-…")`), "file must be given", "data must be base64", an upload's header refusal (`BadArg("data", "E-ADDON-3", ...)`), "no BGP session for", "BIRD isn't running" (`Unavailable`).
- Views: a view's error about a query parameter is a `BadArg` and goes back as 400 with `Field` the parameter (`commit.ViewRows`); `/log` refuses an unreadable `after`, `severity`, `since` or `limit` that way (`internal/recon/logging/logging.go`), never reads from the start.
- A body over the cap is `413 E-BODY-2` "the request body is more than 16 MiB" (`readObject` checks `*http.MaxBytesError`), and the stray `": "` at the start of `detail` goes.

## 4. The job object (A-3488, A-3475)

A job is a long action that runs whoever listens: started by a request, watched, cancelled, and fetched after a reconnect or from another login.

- **Model** (`internal/commit/jobs.go`, new): `Job{ID, Path, Selector, Action, User, Session, Via, State, Started, Ended, Progress, Lines, Result, Problems}`. `State`: `running`, `done`, `failed`, `cancelled`. `Progress{Done, Total int64; Unit, Text string}`. `Lines`: the last 200 lines the action emitted.
- **Start.** An action declared `Run: "job"` is started by the same `POST .../action/<name>`; the answer is `202` with `{"job": <job>}` and `Location: /rest/job/<id>`. The permission check, argument check and audit entry happen before the answer, as for any action. The run uses a context from the engine's own lifetime (not the request's), with `WithActionEnv`, `recon.WithStream` collecting lines into the job, and `recon.WithReport`, new in `internal/recon/job.go`: `recon.Report(ctx, done, total, unit, text)` is how a subsystem says how far it is (a no-op with nobody listening). The subsystems that already loop over something measurable report: update download and install, backup create and restores, image pull and load, container install, addon install, disk scrub/trim/replace/attach (from ZFS's own progress), support bundle.
- **Routes** (`internal/api/jobs.go`, registered in the seam commit's route table, root `job`): `GET /rest/job` (the caller's user's jobs, newest first; root on the local socket sees all), `GET /rest/job/<id>`, `GET /rest/job/<id>/watch` (NDJSON: `{"progress": …}` and `{"text": …}` lines as they come, then `{"job": <final>}`; a held-open route), `POST /rest/job/<id>/cancel` (`409 E-JOB-3` if not `Cancel`; else the run's context is cancelled with `recon.ErrStopped`, and it ends as on an interrupt), `DELETE /rest/job/<id>` (forget a finished one).
- **Who sees one.** The user who started it, from any of their sessions (so a new login after a dropped page finds it), and root on the local socket. Anyone else: `404 E-JOB-2`. Events: `e.Publish("job.progress", <id>)` at most once a second a job and `e.Publish("job.end", <id>)`; the event socket of the UI-state change sends them to that user only.
- **Kept.** Finished jobs for 1 hour on the elapsed clock, at most 50 a user and 500 in all (the oldest finished goes first). Running jobs at most 8 a user and 32 in all: `429 E-JOB-1`. A result holding `revealed` keeps it until the first `GET` by its user, then the key is replaced by `"revealed-taken": true`.
- **A core restart** loses jobs, as they are in memory: `GET` after a restart is `404 E-JOB-2` "no such job: the control plane may have restarted since". The subsystems that keep their own state (the update's) still show the outcome in their status.
- **The CLI.** An action with `Run: "job"` starts the job and watches it, printing progress on one line and the lines as they come. Ctrl-C detaches: "the job carries on; `/job watch <id>` or `/job cancel <id>`". A new root command `/job` (`print`, `watch`, `cancel`, `remove`) in `internal/cli/rootcmds.go`. An SSH session that drops leaves the job running.
- **Which actions are jobs.** Rule: an action whose run can take over ten seconds on a working box, or waits on a network transfer or a disk. The list to confirm by reading each: `/system/update` `install`, `self-test`; `/system/backup` `create`, `run-now`, `restore-datasets`; `/system/backup/target run-now`; `/container/image` `pull`, `load`; `/container/settings` `install`, `update`, `uninstall`, `rollback`; `/container update`; `/system/addon` `install`, `upgrade`, `revert`, `uninstall`; `/system/disk` `attach`, `replace`, `wipe`, `scrub`, `trim`, `sync-esp`, `check-esp`; `/system/disk/device smart-test`; `/system/snapshot restore`; `/system/ha` `pair`, `update-pair`, `resync-config`; `/interface/usb-tether pair`; `/firewall/ip-database update`; `/ip/dns/blocklist fetch-now`; `/system/certificate renew`, `/system/certificate/management renew`; `/system/health support-bundle`. Tool runs stay streams. The ones that today detach with `context.WithoutCancel` (update install, the disk actions) keep their behaviour and become visible.

## 5. Paging, sorting, totals (A-3477)

One contract for every list.

- **Query parameters**, for a view, a config collection, `?view=status` and `?view=effective`: `limit` (1 to 10,000), `after` (the opaque `next` of the page before), `sort` (one field or status field the object declares sortable; `-name` for descending), `fields` (a comma list of the columns wanted; the row's identity is always sent), and the object's own filters.
- **Defaults.** A view answers at most 1,000 rows when no `limit` is given; a config collection and a status listing answer all, as now, unless `limit` is given. `/rest/history` defaults to 200, as `/rest/audit` does.
- **Answer**: `{"rows": [...], "more": true, "next": "<cursor>", "total": 25000}`. `next` only when `more`. `total` only where it costs nothing extra (an in-memory list); a streamed view leaves it out.
- **Cursor**: base64url of `{"v":1,"sort":"<sort>","key":[<the sort value>,<the row's identity>]}`. The order is the sort key, then the identity, so it is total. `after` is compared by value, never by finding the row again, so a row that went between two pages skips nothing (the cause). A cursor made for another sort is `400 E-PAGE-1`.
- **Declared on the object.** The seam commit adds to `schema.Object` `Query []Field` (a view's filter parameters, served as `query`) and `ViewKey string` (the field that is a row's identity in a view, served as `view-key`), and a `Sort []string` (sortable fields, served as `sort`). This change fills them for every view; a view with no `ViewKey` cannot be paged and the registry refuses it once this change is done. The filter help in each view's help text ("Filter with ?src-address=...") is replaced by the declaration.
- **Server side.** `internal/paging` (new): `Query` parsing, the cursor, `Page(rows, q, key)` for a list held in memory, and `Top(q, limit)` (a bounded heap) for a view that reads a stream. `commit.ViewRows` pages any view's full answer itself; a view that implements the new `recon.PagedViewSource` (`ViewPage(ctx, path, query, q paging.Query) (paging.Result, error)`) pages itself.
- **The route view first** (`internal/recon/netdev/routeview_linux.go`): reads the kernel's dump as a stream and keeps the page with `paging.Top`, so memory is the page, not the table, and the 50,000-route refusal goes for a paged read (an unpaged read keeps it). Then connections (`internal/recon/fw/views.go`), the active leases of both DHCP servers (`internal/recon/dhcpd/status.go`; if `p7-dns-dhcp` has fixed P7-07-14 its own way, this replaces it with the shared cursor), `/log` (by id), `/rest/audit`, `/rest/history`.
- **One row of a view**: `GET /rest/<view>/<key>` passes the key to the view (`query["view-key"]`), which answers that row or nothing; no walk of the whole view, and views whose rows have no `name` work. `404` when there is none.
- **`where`** stays in the CLI for M8: the UI filters by the declared query parameters. A server-side `where` is not built (A-3477).
- **`fields`** cuts what is encoded: a list of 300 interfaces without the rate history is the cheap poll the UI wants. It does not change what a producer computes; the rate-history fix in the netdev code does that.

## 6. One download route, and the backup upload (A-3499, A-2714)

**Upload, the fault, first.** `/system/backup upload` takes the whole file as base64 in one body, and every body is capped at 16 MiB, so a backup over about 12 MiB can't be put on a box. It moves to the chunked form the update, addon and container uploads use (`internal/upload`): arguments `file`, `offset`, `data`, `done`, `sha256`; a `upload.Dir` for backups with `backup.ReadHeader` as its head check; the size limit `backup.MaxSize` (384 MiB); on `done`, the file is put in the backup directory with `store.WriteNew` semantics (refused if one of that name is there). `Upload: true`, so the CLI sends standard input in chunks. The schema's `data` argument loses its 512 MiB maximum (one chunk's limit applies). The help and A-2714 are corrected; BACKUP-STREAM-1 is closed by section 6.

**One file result type.** An action declared `Result: "file"` returns `out["file"] = &recon.File{Name, Size, SHA256, ContentType, Open func() (io.ReadCloser, error), Secret bool}` (new, `internal/recon/file.go`). `RunAction` takes it out, registers a download ticket, and answers:

```json
{"file": {"name": "box-2026-11-24.fwbak", "size": 31457280, "sha256": "…", "content-type": "application/octet-stream",
          "href": "/rest/download/<ticket>", "expires": "2026-11-24T10:10:00Z"}}
```

**The route** (`internal/api/download.go`, root `download`): `GET /rest/download/<ticket>` streams the file: `Content-Type`, `Content-Length`, `Content-Disposition: attachment; filename="<name>"` (the name held to `[A-Za-z0-9._-]`, at most 128), `X-Content-SHA256`, `Cache-Control: no-store`. It copies from `Open()` in 64 KiB reads: the core never holds the file. The ticket is 32 random bytes, base64url, kept in memory, good for 10 minutes and three starts, only for the session (or token) that ran the action, gone when that session ends. `404 E-FILE-1` otherwise. Audited `file.download` with the name, size and how it ended. No `Range` in M8.

**Which actions.** Every action whose answer is a file to keep: `/system/backup download`, `/tool/capture download`, `/system/health support-bundle`, `/firewall/connection-log export`, `/ip/dhcp-server/lease export`, `/ipv6/dhcp-server/lease export`, `/ip/dns/static export`, `/system/logging/audit export`, `/system/certificate export`, `/system/certificate/authority export`, `/system/certificate/management export`, `/routing/table mrt-dump`. The coder confirms each (a base64 `data` or a text meant to be saved), and the backup download's 384 MiB refusal goes, as nothing is held in memory now.

**The web process** passes the body as it comes (its reverse proxy streams; the response has no size cap); the session change owns `internal/web`, and nothing there needs to change. **The CLI** fetches the `href` and writes it to `to=<file>` (a CLI word, like `json`), default the file's own name in the current directory, refusing to overwrite without `force`, and checks the SHA-256 after.

## 7. Small API fixes

- The API half of the `suggest` and `shown` description (`internal/api/api.go` `encodeEffective`): `shown` for `list<ref>` fields, read from the view the request reads (the candidate's when it names one, else the running config), and only for a target path the actor may read.

## Tests

IPv4 and IPv6 wherever an address is in play; each deny with its allow beside it.

- `TestActionNeedsAsDeclared` (`internal/commit`, new): for every action in the product registry, run it as an actor with exactly what the declaration needs (it must not be refused for permission) and with each needed permission taken away in turn (it must be refused, `E-PERM`), against a graph of fake subsystems; `OwnRow` actions on the actor's own row and another's. The test is the repo test that holds declaration and engine together; its control is a planted declaration that says `read` for an action whose handler checks `commit`.
- `TestReadOnlyActionsAreNotAudited` and the converse: an audit entry count before and after each, for each kind.
- `TestShowConfigHasNoSecret` (`internal/recon/bird`): as section 2.
- The CLI (`internal/cli`): stream, upload, scope, candidate and confirm read from a fake schema with an action that has each mark and one that has none.
- Errors: `restore-preview` with a wrong passphrase is 400 with `field: passphrase`; a missing required argument is 400 with `field` set and the name not in the message; a daemon not running is 503; a plain error is 500 and logged. `/log?after=x` is 400 (control: `after=0` is 200). A 17 MiB body is 413.
- Jobs (`internal/commit/jobs_test.go`, `internal/api/jobs_test.go`): a job outlives its request; its progress and lines are read by `GET` and by `watch`; cancel stops a cancellable job and refuses another; another user gets 404; the limits answer 429; a `revealed` result is given once.
- Paging (`internal/paging`, `internal/commit/viewrows_page_test.go`): 25,000 rows read in pages of 1,000 by cursor return each row once, in a stable order, `more` on every page but the last; rows removed between pages skip nothing else; IPv6 rows among them sort as addresses, not text; a cursor with another sort is 400. The route view on a lab VM with 200,000 routes in a table (IPv4 and IPv6, loaded with `ip route` batch), read in pages: the core's memory stays within a few MiB of its baseline, and every route is read once (`test/net/routeview_paging_linux_test.go`).
- Files: a 20 MiB backup made on a box, downloaded and uploaded again under another name, through the API and the CLI (`internal/recon/backup`, with the fake store; and once in the lab through the web port); the download's peak memory in the core stays under 16 MiB above baseline (lab, a 300 MiB backup on a 4 GiB VM: the P7-17-7 lab row). A ticket from another session is 404 (control: the same ticket from its own session works).
- Break checks: put the old name list back for one action (`TestActionNeedsAsDeclared` fails); drop `Field` from `E-REQUIRED` (the error test fails); compare the cursor by finding the row (the removed-row paging test fails); read the backup into memory in `download` (the memory test fails).

Lab: the paging route test, the 20 MiB and 300 MiB backup round trip, and the read-only group row (a user in a read-only group runs each `show-*` of OSPF, BGP and BFD; a user with `commit` runs each ten times and the audit count does not move).

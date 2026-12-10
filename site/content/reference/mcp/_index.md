---
title: "MCP tools"
description: "The MCP endpoint's tools, their arguments and the REST routes they run, and the routes no tool serves."
generated: true
---

An AI client can manage the box through the MCP endpoint, with an API token. Each tool runs the [REST API](../rest/) as that token, so it can do what the token may and nothing more, and every change is audited under the token's name. Read the box's [settings reference](../objects/) for what each object and field means.

The MCP endpoint is at `/mcp` on the API service, when the service's `mcp` setting is on. It speaks MCP protocol revision 2026-07-28, statelessly: every request carries an API token as a bearer token, and every tool runs the REST API as that token. A tool the token can never use is not listed.

Tools that apply a change ask the user to confirm through the client first. A client that cannot ask gets an error result, and nothing is applied.

Requests are held to the API service's own limits, as REST requests are: `login-rate` for bad tokens from one source, and `token-request-rate` and `token-request-burst` for each valid token, REST and MCP counted together. Over either, the answer is HTTP 429 with `Retry-After`, before any tool runs.

| Tool | What it does | Needs | Hints | Asks to confirm |
|---|---|---|---|---|
| `fw_action` | Run an action | read | destructive | for actions that disrupt or destroy |
| `fw_add` | Stage a new row | write |  | no |
| `fw_alarms` | Alarms | read | read-only, idempotent | no |
| `fw_audit` | Audit log | read | read-only, idempotent | no |
| `fw_candidate_create` | Start a candidate | write |  | no |
| `fw_candidates` | Candidates | write | read-only, idempotent | no |
| `fw_commit` | Commit a candidate | commit | destructive | unless dry-run |
| `fw_commit_confirm` | Keep a timed commit | commit | idempotent | no |
| `fw_delete` | Stage removing a row | write | destructive, idempotent | yes |
| `fw_diff` | Pending changes | write | read-only, idempotent | no |
| `fw_discard` | Discard staged changes | write | destructive, idempotent | no |
| `fw_export` | Export configuration | read | read-only, idempotent | no |
| `fw_get` | Read configuration or status | read | read-only, idempotent | no |
| `fw_history` | Commit history | read | read-only, idempotent | no |
| `fw_import` | Load configuration text | write | destructive, idempotent | no |
| `fw_job` | Jobs | read | read-only, idempotent | no |
| `fw_job_cancel` | Cancel a job | read | destructive, idempotent | no |
| `fw_move` | Stage a new position | write | idempotent | no |
| `fw_rebase` | Rebase a candidate | write | destructive | no |
| `fw_rollback` | Roll back | rollback | destructive | unless dry-run |
| `fw_safe_mode` | Safe mode | safe-mode | destructive | all but heartbeat |
| `fw_schema` | Schema | read | read-only, idempotent | no |
| `fw_set` | Stage a change | write | idempotent | no |
| `fw_status` | Box status | read | read-only, idempotent | no |
| `fw_traffic` | Traffic history | read | read-only, idempotent | no |
| `fw_undo` | Undo a staged change | write |  | no |
| `fw_validate` | Check a candidate | commit | read-only, idempotent | no |
| `fw_whoami` | Who am I | read | read-only, idempotent | no |

## fw_action

Run an action an object declares, on a row or on the whole path: 335 actions on 130 objects, 88 of them read-only. They are not staged: an action acts when it runs. fw_schema lists each object's actions with their help, arguments and impact; 76 disrupt traffic or a session and 55 destroy data, and those ask the user to confirm first. A long action answers with a job, which fw_job reads. An action that makes a file (a backup, a capture, a list) cannot hand it over here, because MCP carries no downloads: its answer says so in a note, and the user fetches the file in the web UI or the CLI.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `action` | string | yes | The action's name, as fw_schema lists it. |
| `args` | object |  | The action's arguments, by name. |
| `path` | string | yes | An object path, such as /firewall/filter. fw_schema lists them, with each one's fields, kinds and actions. |
| `selector` | string |  | The row it runs on, for an action on a row. Leave out for an action on the whole path. |

REST: `POST /rest/{object}/action/{action}`, `POST /rest/{object}/{selector}/action/{action}`.

## fw_add

Stage a new row in a list, in a candidate. Required fields are in fw_schema. For an ordered list (a rule list), before or after places it next to another row; by default it goes at the end.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `after` | string |  | Place it after this row (ordered lists). |
| `before` | string |  | Place it before this row (ordered lists). |
| `candidate` | string | yes | The candidate handle fw_candidate_create returned. Every change is staged in a candidate, and nothing reaches the box until fw_commit. |
| `fields` | object | yes | The new row's fields. |
| `path` | string | yes | An object path, such as /firewall/filter. fw_schema lists them, with each one's fields, kinds and actions. |

REST: `POST /rest/{object}`.

## fw_alarms

Problems that need an operator, newest first, and their counts by severity.

No arguments.

REST: `GET /rest/alarm`.

## fw_audit

The audit log: who did what, from where, by which channel and token, filtered and paged; or verify, a check of its hash chain.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `after` | integer |  | The sequence number the last page ended at. |
| `event` | string |  | Only this event. |
| `from` | string |  | From this time (RFC 3339). |
| `limit` | integer |  | The most entries in the answer. |
| `path` | string |  | Only under this object path. |
| `result` | string |  | Only this result, such as success or refused. |
| `to` | string |  | Up to this time (RFC 3339). |
| `user` | string |  | Only this user's. |
| `verify` | boolean |  | Check the audit chain. |
| `via` | string |  | Only this channel: console, cli, web, api or system. |

REST: `GET /rest/audit`, `GET /rest/audit/verify`.

## fw_candidate_create

Start a candidate and return its handle. Pass the handle as candidate to every tool that stages, checks or commits a change. There are no sessions: the handle is the only thing that ties the calls together.

No arguments.

REST: `POST /rest/candidate`.

## fw_candidates

This caller's candidates, or one by its handle: its base revision, how many rows it changes, undo depth and digest.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `candidate` | string |  | One candidate's handle. Leave out to list them all. |

REST: `GET /rest/candidate`, `GET /rest/candidate/{id}`.

## fw_commit

Validate, apply and verify a candidate. dry-run stops before apply and is the way to preview. A real commit always asks the user to confirm, showing the changes, their impact and the warnings being acknowledged; a client that cannot ask leaves the change staged for the user to review and commit in the web UI. max-impact refuses a commit that would disturb more than a class (live, peer, flap, restart, recreate), and confirm starts a timer after which the box rolls back unless fw_commit_confirm is called.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `acknowledge` | array |  | The codes of warnings the user has accepted, such as W-FW-01. |
| `candidate` | string | yes | The candidate handle fw_candidate_create returned. Every change is staged in a candidate, and nothing reaches the box until fw_commit. |
| `confirm` | string |  | A confirm timer, such as 5m: the box rolls back unless fw_commit_confirm is called in time. |
| `dry-run` | boolean |  | Check and plan only; apply nothing. |
| `max-impact` | live, peer, flap, restart, recreate |  | Refuse a commit that would disturb more than this. |
| `message` | string |  | What the change is for, kept in the history. |

REST: `POST /rest/commit`.

## fw_commit_confirm

Accept a commit made with a confirm timer, so it is not rolled back. Only once the box has been checked and still answers.

No arguments.

REST: `POST /rest/commit/confirm`.

## fw_delete

Stage removing one row, in a candidate. Refused while something refers to it. Asks the user to confirm first when the client can ask.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `candidate` | string | yes | The candidate handle fw_candidate_create returned. Every change is staged in a candidate, and nothing reaches the box until fw_commit. |
| `path` | string | yes | An object path, such as /firewall/filter. fw_schema lists them, with each one's fields, kinds and actions. |
| `selector` | string | yes | A row: its permanent id, or the value of the object's key field (fw_schema names it). Leave out for a singleton. |

REST: `DELETE /rest/{object}/{selector}`.

## fw_diff

What committing a candidate would change: each row added, changed or removed, its fields' old and new values and the impact class of each, and any conflict with a commit made since. With from, the difference between that revision and the candidate (or the running config).

| Argument | Type | Required | What it is |
|---|---|---|---|
| `candidate` | string |  | The candidate handle fw_candidate_create returned. Every change is staged in a candidate, and nothing reaches the box until fw_commit. |
| `from` | integer |  | A revision to compare against instead of the running config. |

REST: `GET /rest/diff`.

## fw_discard

Drop a candidate's staged changes: with no path the whole candidate goes; with a path only the changes under it, or to one row with selector.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `candidate` | string | yes | The candidate handle fw_candidate_create returned. Every change is staged in a candidate, and nothing reaches the box until fw_commit. |
| `path` | string |  | An object path, such as /firewall/filter. fw_schema lists them, with each one's fields, kinds and actions. |
| `selector` | string |  | With path, one row. |

REST: `POST /rest/discard`, `DELETE /rest/candidate/{id}`.

## fw_export

The configuration as CLI commands, secrets left out: the running config, or a candidate's view, or only what is under a path.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `candidate` | string |  | Export this candidate's view instead of the running config. |
| `path` | string |  | An object path, such as /firewall/filter. fw_schema lists them, with each one's fields, kinds and actions. |
| `verbose` | boolean |  | Show every field, defaults too. |

REST: `GET /rest/export`.

## fw_get

Read an object: a list (paged), one row, or a singleton; from the running config, or a candidate's view with candidate. view effective adds managed and computed values with where each came from, status gives live status from the kernel and daemons, and kernel the kernel's own table where the object has one. A read-only view (fw_schema says view) lists its rows, and query filters it with the view's own words.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `after` | string |  | The next cursor of the page before. |
| `candidate` | string |  | Read this candidate's view instead of the running config. |
| `fields` | array |  | The columns to send; the row's key is always sent. |
| `limit` | integer |  | The most rows in the answer. With it the answer is a page: send its next as after for the page that follows. |
| `path` | string | yes | An object path, such as /firewall/filter. fw_schema lists them, with each one's fields, kinds and actions. |
| `query` | object |  | A read-only view's filters, by name, as fw_schema lists them under query. |
| `selector` | string |  | A row: its permanent id, or the value of the object's key field (fw_schema names it). Leave out for a singleton. |
| `sort` | string |  | A field to order by, with a leading - for the other way. |
| `view` | config, effective, status, kernel |  | config (default), effective, status or kernel. |

REST: `GET /rest/{object}`, `GET /rest/{object}/{selector}`, `GET /rest/{object}/status`, `GET /rest/{object}/{selector}/status`.

## fw_history

The commits, newest first (paged; session narrows to one session's), or one revision with its diff (rev), or the difference between two revisions (from and to), or a check of the hash chains (verify).

| Argument | Type | Required | What it is |
|---|---|---|---|
| `after` | integer |  | The revision the last page ended at. |
| `from` | integer |  | With to: compare two revisions. |
| `limit` | integer |  | The most commits in the answer. |
| `rev` | integer |  | One revision. |
| `session` | string |  | Only this session's commits. |
| `to` | integer |  | With from: compare two revisions. |
| `verify` | boolean |  | Check the commit and audit hash chains. |

REST: `GET /rest/history`, `GET /rest/history/{rev}`, `GET /rest/history/diff`, `GET /rest/history/verify`.

## fw_import

Load configuration text, in the form fw_export gives, into a candidate. merge adds to what the candidate holds; replace (the default) makes the candidate exactly the text. Nothing is applied: review with fw_diff and commit as any change.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `candidate` | string | yes | The candidate handle fw_candidate_create returned. Every change is staged in a candidate, and nothing reaches the box until fw_commit. |
| `mode` | replace, merge |  | replace (default) or merge. |
| `text` | string | yes | The configuration, as CLI commands. |

REST: `POST /rest/import`.

## fw_job

This caller's long actions, newest first, or one by id: its state, progress, last lines and, once done, its result.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `id` | string |  | One job's id. Leave out to list them. |

REST: `GET /rest/job`, `GET /rest/job/{id}`.

## fw_job_cancel

Ask a running job to stop. Only a job that says cancellable can be.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `id` | string | yes | The job's id. |

REST: `POST /rest/job/{id}/cancel`.

## fw_move

Stage moving one row of an ordered list (a rule list) before or after another, in a candidate. Order decides which rule matches first.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `after` | string |  | Move it after this row. |
| `before` | string |  | Move it before this row. |
| `candidate` | string | yes | The candidate handle fw_candidate_create returned. Every change is staged in a candidate, and nothing reaches the box until fw_commit. |
| `path` | string | yes | An object path, such as /firewall/filter. fw_schema lists them, with each one's fields, kinds and actions. |
| `selector` | string | yes | A row: its permanent id, or the value of the object's key field (fw_schema names it). Leave out for a singleton. |

REST: `POST /rest/{object}/{selector}/move`.

## fw_rebase

Move a candidate onto the running revision after someone else committed. Where both changed the same field, resolve says whose wins: ours (the candidate's) or theirs (the running config's).

| Argument | Type | Required | What it is |
|---|---|---|---|
| `candidate` | string | yes | The candidate handle fw_candidate_create returned. Every change is staged in a candidate, and nothing reaches the box until fw_commit. |
| `resolve` | ours, theirs |  | Whose change wins a conflict. |

REST: `POST /rest/candidate/{id}/rebase`.

## fw_rollback

A new commit with an earlier revision's content (to), or with what ran before a session's first commit (session). dry-run previews it. A real rollback always asks the user to confirm.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `acknowledge` | array |  | The codes of warnings the user has accepted. |
| `dry-run` | boolean |  | Preview only. |
| `message` | string |  | Why, kept in the history. |
| `session` | string |  | Undo every commit this session made. |
| `to` | integer |  | The revision to go back to. |

REST: `POST /rest/rollback`.

## fw_safe_mode

Safe mode holds every commit made while it is on, and rolls them all back unless the holder keeps it alive. on starts it (with a timeout), off keeps what was committed, discard rolls it all back, takeover moves it to this caller, heartbeat keeps it alive. Everything but heartbeat asks the user to confirm first. fw_status shows who holds it.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `action` | on, off, discard, takeover, heartbeat | yes | What to do. |
| `timeout` | string |  | With on: how long without a heartbeat before it rolls back, such as 5m. |

REST: `POST /rest/safe-mode`, `POST /rest/safe-mode/heartbeat`.

## fw_schema

The live schema: with no path, the 201 object paths with their titles, kinds and one line of help (search narrows them); with a path, that object's fields (type, range, default, impact class, help), status fields and actions (arguments, permissions, impact, and the hints each would carry). Read it before any change: every other tool takes the paths and field names it gives.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `path` | string |  | An object path, such as /firewall/filter. fw_schema lists them, with each one's fields, kinds and actions. |
| `search` | string |  | Words to look for in object paths, titles and help, when no path is given. |

REST: `GET /rest/schema`, `GET /rest/schema/{path}`.

## fw_set

Stage changes to one row, or to a singleton, in a candidate: only the fields given change. replace true is a whole-form save, where fields left out go back to their defaults. Field names, types and ranges are in fw_schema; a value that breaks a rule is refused with the field and the rule.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `candidate` | string | yes | The candidate handle fw_candidate_create returned. Every change is staged in a candidate, and nothing reaches the box until fw_commit. |
| `fields` | object | yes | Field names to their new values, as fw_schema types them. |
| `path` | string | yes | An object path, such as /firewall/filter. fw_schema lists them, with each one's fields, kinds and actions. |
| `replace` | boolean |  | A whole-form save: fields left out go back to their defaults. |
| `selector` | string |  | A row: its permanent id, or the value of the object's key field (fw_schema names it). Leave out for a singleton. |

REST: `PATCH /rest/{object}`, `PUT /rest/{object}`, `PATCH /rest/{object}/{selector}`, `PUT /rest/{object}/{selector}`.

## fw_status

The running revision, safe mode and a pending confirm timer, the alarms and notices, and the build and core instance. Never waits on a commit in progress.

No arguments.

REST: `GET /rest/status`.

## fw_traffic

One interface's traffic over time, from the box's own store: average and peak bit/s each way. The row must be in the running config under path.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `name` | string | yes | The interface's name. |
| `path` | string | yes | An object path, such as /firewall/filter. fw_schema lists them, with each one's fields, kinds and actions. |
| `range` | 1h, 24h, 7d, 30d | yes | How far back. |

REST: `GET /rest/metrics/traffic`.

## fw_undo

Take back the last staged change in a candidate, or with redo put back the change an undo took back. Only staged changes: after a commit, use fw_rollback.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `candidate` | string | yes | The candidate handle fw_candidate_create returned. Every change is staged in a candidate, and nothing reaches the box until fw_commit. |
| `redo` | boolean |  | Redo instead of undo. |

REST: `POST /rest/candidate/{id}/undo`, `POST /rest/candidate/{id}/redo`.

## fw_validate

Check a candidate as a whole, as a commit would, and apply nothing: required fields, the rules between fields and objects, and the plan with its impact. Warnings listed here must be acknowledged, after asking the user, for a commit to go ahead.

| Argument | Type | Required | What it is |
|---|---|---|---|
| `candidate` | string | yes | The candidate handle fw_candidate_create returned. Every change is staged in a candidate, and nothing reaches the box until fw_commit. |

REST: `GET /rest/validate`.

## fw_whoami

This caller's own facts: the user, the API token's name, the channel and source address, and what the token may do.

No arguments.

REST: `GET /rest/session`.

## REST routes with no tool

| Route | Why |
|---|---|
| `DELETE /rest/job/{id}` | Housekeeping of a finished job, which expires by itself. |
| `DELETE /rest/managed/{path}` | The managed layer is written by its owner, an addon or a subsystem, not by an operator's token. |
| `DELETE /rest/session` | A token makes no sessions: each request stands alone. |
| `GET /rest/codes` | Served as the flintwall://docs/codes resource. |
| `GET /rest/download/{ticket}` | A file, streamed as bytes to the session that asked for it. |
| `GET /rest/events` | A WebSocket of pushed events; this endpoint is stateless and holds nothing open. Poll fw_status and fw_alarms. |
| `GET /rest/job/{id}/watch` | Held open until a job ends; poll fw_job instead. |
| `GET /rest/openapi.json` | The REST API's own description for REST clients; tools/list and fw_schema describe this endpoint. |
| `GET /rest/safe-mode` | fw_status carries the same facts: who holds safe mode, and a pending confirm timer. |
| `GET /rest/session/attach` | Holds safe mode alive while a connection stays open; this endpoint holds nothing open. Use fw_safe_mode heartbeat. |
| `GET /rest/session/watch` | Held open until a session ends; a token has no session. |
| `GET /rest/terminal` | A terminal over a WebSocket, for a web session only. |
| `PATCH /rest/managed/{path}` | The managed layer is written by its owner, an addon or a subsystem, not by an operator's token. |
| `PATCH /rest/session` | A session's own commit mode; a token has no session, and every change here is staged. |
| `POST /rest/export` | An export with secrets sealed under a passphrase: a backup for a person to keep, not for an assistant. |
| `POST /rest/managed/{path}` | The managed layer is written by its owner, an addon or a subsystem, not by an operator's token. |
| `POST /rest/session` | A token makes no sessions: each request stands alone. |
| `POST /rest/session/second-factor` | A second factor belongs to a person's login, not a token. |
| `POST /rest/stream/{name}/interrupt` | Stops a streamed run; this endpoint does not stream. |
| `POST /rest/system/shell/open` | A root shell takes over the connection, and the shell permission is never given to a token. |

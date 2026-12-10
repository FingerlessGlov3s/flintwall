---
title: "User groups"
description: "Groups of your own: path rules, permissions and the channels a member may log in on."
object: "/system/user/group"
generated: true
---

Path: `/system/user/group`

Groups of your own: path rules, permissions and the channels a member may log in on. A user's group names one of these, or a built-in: full (everything) and read (read everywhere, over ssh and the API). A change applies at the next request, in open sessions too.

Any number of rows. A row is named by `name`.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `name` | text, up to 32 characters |  | live | **required** The group's name, which a user's group names. full and read are the built-in groups' and can't be used. |
| `comment` | text, up to 256 characters |  | live | A note for whoever reads this next. |

### Access {#group-access}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `path-rules` | list of text, up to 256 characters, no repeats, at most 128 |  | live | \<path-prefix>:\<verbs>, such as /firewall:read,write. The longest prefix that mentions the verb decides, a ! before a verb takes it away at that prefix, and a path no rule covers is refused. read never returns a secret's value. Some settings ask more than a write on their path: the SSH service's CA and revoked keys and HA pairing need a group that holds everything, the backups' secrets need backup-secrets, addon trust needs addon, and changing when a trigger's hold or kill acts needs write on what it acts on. |
| `permissions` | list of one of commit, rollback, safe-mode, shell, tools, capture, reboot, user-admin, backup-secrets, addon, update, dns-raw, no repeats, at most 12 |  | live | What a member may do beyond path rules. commit: may apply the candidate configuration. rollback: may roll back to an earlier revision. safe-mode: may enter safe mode. shell: may open a root shell on the box. Path rules do not limit it. tools: may run the diagnostic tools: ping, traceroute, DNS lookup and the like. capture: may capture traffic, which exposes its contents. reboot: may reboot the box. user-admin: may change users, groups and API tokens. backup-secrets: may export secrets under a passphrase. addon: may install, upgrade, revert, remove, restart and clear addons. update: may install, keep, revert, retry and cancel an update. dns-raw: may set the resolver's custom text, which can make it do anything its account can. Path rules do not limit it. |

### Login {#group-login}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `login-channels` | list of one of console, ssh, web, api, no repeats, at most 4 | `["console","ssh","web"]` | live | Where a member may log in. api is needed for API tokens. |
| `totp-required` | yes or no | `false` | live | Every member must give a TOTP code on a password login, and enrol first if they have not. A user's own totp-required is also honoured. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `members` | text, up to 1024 characters | The users in this group. |
| `builtin` | yes or no | Always no for a row; the built-in groups are listed by the builtins action. |

## Actions

### `builtins` {#action-builtins}

Lists the built-in groups with their rules, permissions and channels.

### `check` {#action-check}

Says whether a user may do something, and the rule that decides it: give user and path with verb, or user and permission.

Arguments:

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `user` | text, up to 32 characters |  | live | **required** The user to check. |
| `path` | text, up to 256 characters |  | live | A path, with verb. |
| `verb` | one of read, write | `read` | live | read or write, for path. |
| `permission` | one of commit, rollback, safe-mode, shell, tools, capture, reboot, user-admin, backup-secrets, addon, update, dns-raw |  | live | A permission to check instead of a path. |

## Errors and warnings

Codes that refuse a commit (`E-`) or warn about it (`W-`).

| Code | Message |
|---|---|
| `E-GROUP-1` | is a built-in group's name: pick another |
| `E-GROUP-2` | {prefix} is not a path of this box: a rule's prefix must be a path, such as /firewall or /interface |
| `E-GROUP-3` | group {name} has members ({users}): move them to another group first |
| `E-GROUP-4` | commit needs write on at least one path, or it has nothing to commit |
| `E-GROUP-5` | A commit would give a group, or a user, more than the committer holds. |
| `E-USER-5` | is neither a built-in group (full, read) nor a group of /system/user/group: add the group first, or move its members before removing it |
| `W-GROUP-1` | `write` on `/system/user` without `user-admin`, which has no effect. |
| `W-GROUP-2` | `shell`, because a real shell bypasses path rules. |
| `W-GROUP-3` | `capture`, because capture exposes traffic contents. |
| `W-GROUP-5` | dns-raw is root on the box through the resolver's custom text, whatever the path rules say |
| `W-GROUP-4` | The `api` channel with no rule giving read anywhere, so a token for the group could do nothing. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/user/group` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/user/group` | Stage a new row. |
| `GET` | `/rest/system/user/group/{selector}` | Read one row. |
| `PATCH` | `/rest/system/user/group/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/user/group/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/user/group/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/user/group/{selector}/status` | Read the row's live status. |
| `POST` | `/rest/system/user/group/{selector}/action/builtins` | Run `builtins`. |
| `POST` | `/rest/system/user/group/{selector}/action/check` | Run `check`. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/user/group/01JD3G6A1R5M8X0P4C2KWYE7FH`. A row can also be selected by its `name`: `/rest/system/user/group/example`. Send a slash in a selector as `%2F`.

### Creating a row

`POST /rest/system/user/group` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "name": "example"
}
```

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/user/group/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `builtins` {#rest-action-builtins}

Takes no arguments: send no body, or `{}`.

#### `check` {#rest-action-check}

The arguments in the Actions section above are accepted; the required ones are shown.

```json
{
  "user": "example"
}
```


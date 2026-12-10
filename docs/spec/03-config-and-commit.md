# Configuration, commit and safe mode

How configuration is stored and changed, and how a change reaches the kernel. Implements R-01 to R-09, R-40 to R-43 and R-60.

## Layers

There are four kinds of state, and every value on screen belongs to exactly one.

| Layer | Written by | Stored | Reverted by rollback? | Example |
|---|---|---|---|---|
| **Running config** | Operators, through commit | Commit log | Yes | A tunnel's MTU |
| **Managed** | Addons and built-in owners, through the managed API | Managed store | No | An addon-owned tunnel's current peer |
| **Dynamic** | Subsystems at runtime | Rebuilt at runtime, some persisted | No | A DHCP lease's DNS record, a PPP address, a BGP route |
| **Status** | Read from the kernel and daemons | Never stored | No | Last handshake, bytes, negotiated speed |

Effective state = running config + managed + dynamic. The UI and CLI show which layer each value came from. A value's source is called its **provenance**: `config`, `default`, `managed:<owner>` or `dynamic:<owner>`.

## Object model

Everything configurable is an object at a path, and every object type is defined once in the schema registry ([02-architecture.md](02-architecture.md)).

- **Identity:** each object has a permanent `id` (ULID), and usually a unique `name`. References are stored by `id` and shown by `name`, so renames need no cascade.
- **Uniform fields:** every row of a collection has `comment` and `disabled`. This is why "disable one peer" can't be forgotten. A singleton such as `/system/identity` has neither, as disabling the box's name would mean nothing. A singleton that runs something, a service or a component, has `disabled` of its own, with a default that says whether it runs unasked: `/system/service/ssh` runs, and `/system/snmp` does not until `disabled=no` is set.
- **Sparse storage:** only fields the operator set are stored. Defaults come from the schema. When a release changes a default, a migration pins the old value on existing objects, so upgrades don't change behaviour silently.
- **Ordered collections:** rules and similar objects sort by a fractional position key, so two sessions inserting rules merge cleanly without renumbering. Keys carry a random tail, so two sessions choosing one gap still get a defined order.
- **References are checked:** removing an object that something references is an error listing the referrers.
- **Strict parsing:** unknown fields are errors everywhere (R-06). So is a repeated key in a JSON document.
- **Status values are typed:** each status field declares a kind (a gauge, a counter, an id, a length of time, a time, a state with its tones, an address, a bool or text) and, for numbers, a unit, so a client formats, sorts and colours from the schema. A value the core was given that does not fit the declared type is removed from the answer and its field is named in `status-faults` next to `status`; a value that is not known is left out of the map, never `""` or `0`. An id is a number that names something (a session, a process, a user, a tunnel, an AS) and is never summed or charted. A value that could not be read is left out, so a trigger on it holds its state and says why (`unread-conditions`), and an alarm whose source could not be read stays as it was, marked as not read since. A time is RFC 3339 in UTC, a length of time is a whole number of seconds (or `unlimited`), and text that came from outside the box is marked `untrusted` in the schema.
- **One form for each address:** addresses, prefixes and ranges accept every valid spelling and store one canonical form, RFC 5952, so `2001:DB8::1` and `2001:db8:0::1` are never a diff or a merge conflict (D-76). An IPv4-mapped address stays mapped. A zone such as `fe80::1%eth0` is refused, except in a type that allows it. A port is always joined as `[addr]:port`.

## Candidates

- Each session has its own candidate: a set of edits against a base revision. A candidate survives a dropped connection and a daemon restart, and can be reattached by its owner for 7 days, or discarded.
- A candidate is kept on disk as a journal: its first record is the whole candidate, each edit appends the rows it changed with the digest after it, and the file is rewritten as one record once it has grown by its own size, so an edit costs what it touched, not the candidate's size (A-2093, A-2096). After a power cut every edit that was reported saved is there; only a torn last record is dropped (A-2094). The digest a client sees depends on the changes alone and is kept up to date edit by edit (A-2095).
- A session edits what it can see, which is the merged view, so its base moves up to the running revision on each edit, if nothing conflicts. A value it has just looked at and changed isn't later reported as a conflict with itself. Where there is a conflict the base stays, and `/rebase` resolves it, with the candidate's values or the newer commit's (A-22).
- A save that changes nothing stages nothing: setting a field to the value it already has, including its default, is not an edit (R-04). So a default can't be pinned by setting it. A migration pins one when a release changes it.
- The prompt and the UI's commit bar show the pending count.
- `/diff` shows object-level changes, with the disruption each will cause.
- Changes are staged, and nothing applies until `/commit` (D-05), unless the session has turned on [auto-commit](#auto-commit), which commits for it after each change, through the same pipeline (D-05).

## The commit pipeline

Dry run and commit run the same pipeline. Dry run stops before step 7.

```mermaid
flowchart TD
  A[1 Merge candidate on latest running] --> B[2 Schema validation]
  B --> C[3 Cross-object validation and lint]
  C --> D[4 Compile to desired state per subsystem]
  D --> E[5 Plan: diff desired against actual]
  E --> F[6 Daemon checks: nft -c, unbound-checkconf, bird -p]
  F --> G[7 Write commit record, set guard]
  G --> H[8 Apply plan in dependency order]
  H --> I[9 Verify by reading the kernel back]
  I -->|ok| J[10 Mark applied, publish events]
  H -->|failure| K[Revert to previous revision]
  I -->|mismatch on a must-hold item| K
```

| Step | Notes |
|---|---|
| 1 Merge | Three-way merge at field level. Two sessions changing different fields of one object merge. The same field in both is a conflict, listed with both values. A commit can say what it looked at: `"expect-digest"` (the candidate's digest, which every report carries as `digest`) and `"expect-revision"` (the running revision, a report's `latest`) in the body of `POST /rest/commit`, and `"expect-revision"` in `POST /rest/rollback`. They are compared here, inside the commit: the revision once the commit lock is held, the digest under the candidate's lock in the same step that marks it as being committed, after which no edit is taken. A difference refuses the commit with nothing applied, E-COMMIT-2 (the candidate) or E-COMMIT-3 (the running configuration). Left out, nothing is compared (A-5720). |
| 2 Schema | Types, ranges, required fields, per-object rules. |
| 3 Cross-object | Errors block. Warnings need an explicit `/commit acknowledge=...` or a checkbox in the UI. Lint rules are listed in [04-firewall.md](04-firewall.md). |
| 4 Compile | Pure function from config + managed state to desired state. No side effects, so it can run in tests and for previews. |
| 5 Plan | Compares desired with what the kernel actually has, and produces operations. If nothing differs for a subsystem, it's not touched (R-01). The plan is what the preview shows. A commit given `max-impact` (`/commit max-impact=live`, or `"max-impact"` in the body of `POST /rest/commit`) is held to it here, under the commit lock: if the plan it makes now has a step in a class above the limit, the commit is refused before step 7, E-COMMIT-1, with the plan in the report and nothing applied (A-4420). |
| 6 Checks | Uses each daemon's own validator on generated files in a temporary directory. |
| 7 Record | Commit record written and fsynced before any change, so a crash mid-apply can be finished or reverted on boot. |
| 8 Apply | See below. Each operation is idempotent. |
| 9 Verify | Reads back what was applied. Must-hold items include routes, terminal blackholes, rules, the firewall and tunnel state. A failure here reverts. |
| 10 Done | Publishes events for addons and subscribers. |

A commit normally takes well under a second, because only differences are applied.

### Apply order

**Created in fail-closed order, removed in reverse.** The rule is that nothing should ever be briefly more open than either the old or the new config.

1. Sysctls that tighten behaviour
2. Firewall sets and chains (they match by interface name, so they can load before a new interface exists)
3. Link layer: ethernet, bond, bridge, VRF, VLAN
4. Tunnels and PPP: WireGuard, GRE, PPPoE, L2TP
5. Addresses
6. Routing tables, with terminal blackholes first
7. Routes
8. Routing rules, last, so a rule never points at an empty table
9. Marks in the firewall that drive those rules (a second small firewall transaction, if needed)
10. Shapers
11. Routing daemon (BIRD reconfigure, which is graceful)
12. DHCP, RA, DNS, NTP, SNMP
13. Management services, last, so a bad change is more likely to leave you connected for the revert
14. Sysctls that loosen behaviour

### Impact classes

Each schema field declares its impact, and the preview adds them up.

| Class | Meaning | Example |
|---|---|---|
| `live` | No disturbance | Firewall rule, route, WireGuard MTU |
| `peer` | Affects one peer or session | Changing one WireGuard peer's keys |
| `flap` | This object goes down briefly | Ethernet speed, PPP user |
| `restart` | A daemon restarts | A setting BIRD can't reload |
| `recreate` | The interface is destroyed and made again | VLAN id |

## Auto-commit

For initial setup, and for people who don't want to stage, a session can commit as it goes (D-05), and keeps everything the commit log gives: validation, atomic apply, rollback, audit and replication.

- **Per session.** A session turns it on with `/commit auto=on`, and off with `/commit auto=off`, and the web UI has a toggle from M8. The user preference `commit-mode`, `staged` by default, decides how that user's interactive sessions start. A script always starts staged, whoever runs it, so a preference can't change what a script means, and it turns auto on only by saying `/commit auto=on` itself (A-370). Changing the preference doesn't change sessions already open. Other admins' sessions are never affected.
- **The core holds the mode** on the session, set with `PATCH /rest/session`, and `/system/user/session` shows it as `commit-mode`. Only the session itself sets it, and `auto` needs the `commit` permission (A-373). The client drives the commits, as only it knows where one command ends.
- **After each command that changes the candidate,** the client commits it, through the normal pipeline, with the command as the message and secret values replaced as in CLI history. A change is told by the candidate's `digest`, a hash of its staged changes, before and after the command, so a read, or a set to the value already there, commits nothing. Turning auto on commits nothing by itself (A-374).
- **Not valid yet:** it stays staged, with one line saying why, and isn't an error. The next command that makes the candidate valid commits everything staged since, in one commit whose message is those commands in order, joined by `; ` (A-372).
- **What `/commit` would ask, it still asks.** A change that needs a confirm (A-128) is refused for one, a new warning needs acknowledging, and a held guard refuses it, exactly as for `/commit`, and the change stays staged. `/commit confirm=` or `/commit acknowledge=` then commits it, and that commit is marked auto too, carrying the staged commands as its message (A-372, A-375).
- **Marked and grouped.** Every candidate commit a session makes while in auto mode has `auto` in its record, beside the session's id, which every commit already carries. `/history` groups consecutive auto commits of one session under a line naming the session and how to undo it (A-376).
- **With safe mode,** each command is a commit counted against the checkpoint, so everything applies as it's typed, and losing the session reverts the whole run (D-02).

## History and rollback

- Commits are numbered, with a parent, author, session, source (CLI, UI, API, safe-mode revert, migration), timestamp, message, diff and full snapshot. A commit made in [auto-commit](#auto-commit) is marked `auto`. Secrets appear only as references (R-60).
- `/history` lists commits, `/history session=<id>` one session's, and `/history diff from=120 to=124` compares any two. REST lists them flat, with `auto` and `session` on each, and takes `?session=`.
- `/rollback to=120` creates a **new** commit whose content equals revision 120, and it goes through the normal pipeline. History is never rewritten.
- `/rollback session=<id>` undoes everything a session committed, auto or not, in one step: a new commit, through the same pipeline, whose content is what ran before the session's first applied commit (A-371). If any other commit applied after that first one, it's refused, E-ROLLBACK-SESSION, naming those commits, as undoing the session would undo them too: `/rollback to=` does that knowingly. A safe-mode or confirm revert that went back no further than the run's start isn't another's commit, as it only undid the run's own, and a commit that never applied ran nothing. The check runs under the commit lock, so nothing can land between it and the rollback. `check` says which commits it would undo.
- A commit that fails after its record is written stays in history, marked `reverted`, with the reason. It never became running, so the next commit's parent is what was running before it. A safe-mode or confirm revert is a new commit, because the revisions it undoes did run.
- Rollback doesn't touch managed or dynamic state (D-03). A rollback to last week won't restore last week's VPN server.
- If a rollback would refer to something that no longer exists, such as an uninstalled addon's object, the pipeline reports it as a normal validation error.

### Storage

- Plain, canonical JSON files on their own ZFS dataset: one file per commit, an fsync plus atomic rename per write. They can be inspected from a rescue shell without any tooling, which matters when things are broken.
- A commit's record is immutable, and how it ended is a second file beside it. Running is the newest revision whose outcome is `applied`. A commit with no outcome is in flight, and at most one can be.
- A hash chain links commits, covering both files, so tampering or corruption is detectable. The newest outcome and record have no successor to protect them, so the audit log, which records each commit's hash, covers that gap. Pruning leaves an anchor, so the chain stays checkable.
- The dataset is also snapshotted on a schedule as a backstop, though rollback doesn't depend on that.

## Safe mode

Off by default. When on, losing your session undoes your work.

**Turn on:** Ctrl-X in the CLI, `/safe-mode on`, or the toggle in the UI's top bar. Only in an interactive session: a script's session ends with the script, so safe mode there would revert every time, and `/safe-mode on` without a terminal is refused, naming `confirm=`.
**While on:** the prompt shows `<SAFE 2>` with the number of commits made, and the UI's top bar stays highlighted.

### Behaviour

| Event | What happens |
|---|---|
| Turn on | Records a checkpoint: the current revision and the owner session. |
| Commit while on | Normal commit, counted against the checkpoint. In [auto-commit](#auto-commit), that's each command that changes something. |
| Turn off, keep | Ctrl-X, `/safe-mode off`, or the UI's button. Everything stays. |
| Turn off, discard | `/safe-mode discard`. Reverts to the checkpoint now. |
| Session lost | After `grace` (default 30 s, range 10 s to 10 min), reverts **every commit since the checkpoint** (D-02). |
| Power loss or crash while on | At boot, the checkpoint is applied before any interface comes up. |
| Another admin commits while on | Refused, with who holds safe mode and since when. There is one guard on the box, because reverting across someone else's commit would be unsafe. |
| Takeover | An admin with the `safe-mode` permission can take over a guard. Ownership moves to them, and it's logged. |
| Revert fails | Retries with a full, non-differential apply of the checkpoint. If that fails too, it loads a minimal firewall that keeps management reachable from the management zone, raises an alarm and stays there. |

The audit log and the `system` log topic record each event.

### How session loss is detected

A dead link doesn't close a TCP connection on its own, so liveness has to be active.

| Surface | Detection | Time to detect |
|---|---|---|
| SSH CLI | sshd `ClientAliveInterval 5`, `ClientAliveCountMax 3` ends the session, closing the CLI's socket to the daemon. Applied globally, from `/system/service/ssh` `client-alive-interval` and `client-alive-count-max`, whose defaults these are, and whose count starts at 1, as 0 turns termination off (A-134). | About 15 s + grace |
| Web UI | WebSocket heartbeat every 2 s. | Grace |
| Web terminal | The same WebSocket | Grace |
| REST API | No session to watch, so safe mode needs a client heartbeat call, or use `confirm`. | Grace |
| Serial console | Can't detect a dropped cable. Safe mode on serial must have a timer: Ctrl-X there turns it on with 5 minutes, and `/safe-mode on timeout=` sets another. Each key pressed restarts the timer, as input proves the console path still works (A-140). | Timer |

A heartbeat only counts from the owner's session. A second open browser tab doesn't keep the guard alive unless it's the same session, so one still-working path can't hide a problem on another. **That can still happen:** if you hold safe mode from a host on a path your change doesn't affect, it won't revert even if you've broken things for others. The commit preview's path check, below, is the other half of this.

### Timed confirm

`/commit confirm=5m` is the same mechanism with a timer in place of a session. It reverts that one commit unless `/confirm` arrives in time (A-136). It works with or without safe mode, and it's the right tool for changes made through automation.

The confirm timer, safe mode's timeout and grace, and a candidate's idle time count time passed, not the wall clock: a clock set back or forward meanwhile, as a first time sync does, neither delays nor hastens a revert (A-2931).

- The time starts once the commit is in effect, so a slow apply doesn't use up the window. The guard is on disk from before the apply, so a crash during it is covered.
- The same user can confirm from any session, since the session that made the commit may be what the change just broke.
- While one is pending, no other commit can be made, by anyone, and safe mode can't be turned on. Reverting it across a newer commit would be unsafe (A-19).
- A crash or power cut with one pending reverts it at boot, even if there was time left: nobody has vouched for it, and it might be what's keeping you out (A-18).
- The CLI shows a pending confirm in the prompt of every session of the user who made it, as `<CONFIRM 4m12s>`, with a notice a minute before it runs out.

### Commits that need a confirm

A commit that changes how management is reached is refused without `confirm=`, so a wrong one reverts by itself rather than losing a box that may have no console (A-121, A-128). Safe mode doesn't stand in for it. Such a commit is one that changes any of these, between running and the candidate:

- an address on any interface in a zone that grants a management service, or that interface's zone membership
- a zone's `interfaces`, `management` or `management-src-alias`, where the zone grants a management service before or after
- `/system/service/ssh` `disabled`, `port`, `listen-address`, `allowed-from`, `password-auth`, `password-auth-from`, `address-family` (A-317) or `root-login` (A-300), and the same on `web` and `api` when they're built. Only a change of effective value counts: setting an unset field to its default isn't one (A-416)
- `/ip/settings management-from`, who keeps the management port's address and default routes (A-5134)
- a default route (`dst-address` of length 0) added, removed or changed whose gateway is on, or names, an interface in a zone that grants a management service: it is the way back to a management client beyond that gateway (A-5134); and one whose gateway no address in the config places on an interface, as on a box updated with `management-from=boot`, whose port's address is not a row, as it may leave by the management port
- a `/routing/check` that such a default route names, changed in anything but timing and thresholds (its targets, type, port, path, source, what it sends, or `disabled`): editing a check's targets can take the way back out for a probe cycle (A-5341)
- the committing user's own `allowed-address`
- or that raises W-FW-38, the lockout check below, whatever it touches

The refusal, E-CONFIRM-1, names which of these the commit touches and the command to use. A dry run reports the same, so `/commit check` says in advance. A revert, a rollback and a boot's restore aren't held to it: they're the way back. The first config isn't either, as it's what makes management reachable.

### Recovery after a crash

Boot picks one target revision first, and then applies only that. The API opens afterwards, so no request can arrive during recovery.

| What boot finds | What it does |
|---|---|
| A commit in flight, no guard | Finishes it: it passed validation and was meant to happen (A-17) |
| The same commit, interrupted twice already | Marks it `interrupted` and restores the previous revision, as it may be what's killing the daemon |
| A commit in flight, with the decision to revert recorded | Carries on reverting. It failed, and won't be retried |
| A commit in flight under safe mode, or with a confirm timer | Marks it `interrupted`. It isn't finished, because a guard means it isn't trusted yet |
| A revert commit in flight | Finishes it: it's the way back to safety |
| Safe mode on | Applies the checkpoint, as a new commit if it isn't already running. Nothing in between reaches the kernel, even for a moment |
| A confirm timer pending | Restores the revision before that commit |
| A smaller revert in flight under safe mode | Marks it `interrupted`, and goes to the checkpoint. A confirm revert goes to an intermediate revision, which must not reach the kernel on the way |

Whatever else it did, boot then makes the kernel match running. After power loss the kernel is empty and everything is created. If restoring fails it follows the same steps as a failed revert: a full, non-differential apply, then the failsafe and an alarm. An alarm survives restarts, and the next commit that applies clears it (A-20).

If a guard's revert fails, the guard stays on disk, marked as failed. Nothing retries while the box runs, and it holds nobody back, but the next boot tries the checkpoint again rather than applying the revision it was meant to undo (A-25). A commit that applies ends it, as an operator has then taken charge of what's running.

An interrupted prune is finished when the log is next opened, from the anchor it wrote first. If the master key can't open the secrets on disk, as when a box is restored without its key, boot raises an alarm and carries on, as a firewall with a bad key still has to come up.

### Lockout check at commit

Commit preview simulates the session's own connection against the compiled rules and routes: source, destination, port, and interface.

```text
warning[W-FW-38]: this commit blocks your current session
  admin ssh from 192.0.2.10 to 198.51.100.1:22 via ether2
  zone MGMT -> self: rule "mgmt-ssh" removed, default-action=drop
  Turn on safe mode, or acknowledge to continue.
```

This doesn't replace safe mode, since a simulation can't see everything, but it catches the common mistake before anything is applied.

It follows the session's own path, from its source to the box's address and port it reached, as sshd gives them, through each kind of change that can cut it (A-181):

- **the firewall:** the session as a new connection on the interface that holds that address, through the firewall's simulator
- **the address:** the address is gone from the box, or on another interface
- **the route back:** where a reply goes, by policy rules and then the table they lead to, is somewhere else, such as a blackhole or another interface
- **the service:** sshd would no longer take a login like this one, by port, `listen-address`, `address-family`, `allowed-from`, or the session's own way in: a password session and `password-auth` or `password-auth-from`, a key session and `pubkey-auth`

Each compares running with the candidate, and speaks only when running lets the session through and the candidate doesn't. A commit that raises it needs a confirm (A-128), and with `confirm=` the warning needs no acknowledge as well (A-180). T-SAFE-8 tests each kind with a near miss, on both families.

## The managed layer

An addon, or a built-in subsystem, can own fields on an object without commits (D-03). Full addon model: [07-addons.md](07-addons.md).

- **Claims:** an owner claims named fields on a named object, such as `/interface/wireguard/vpn1` with `address` and `peer`. A claim needs an operator-committed grant, usually from the addon's own config.
- **Writes:** `PATCH /rest/managed/...` with the owner's token. Each write is one atomic transaction, validated by the same rules, and reconciled only for the affected objects. It never touches anyone's candidate or the commit log.
- **Reads:** the object looks normal. Claimed fields show their value and a `managed by vpn-addon` badge, and operators can't edit them. Unclaimed fields such as `mtu`, `comment` and zone membership stay operator-owned.
- **Durability:** the managed store persists, so state survives reboot, commit and rollback.
- **Removal:** a claim's `on-release` says whether the value clears or stays when the owner is disabled.
- **Audit:** each write goes in the audit log.
- **Conflicts:** an operator commit can't change a claimed field. Trying to is a validation error naming the owner. A rollback isn't held to this: it can't disturb the managed value, which wins whatever config says.
- **Overlay claims:** a claim can instead hold the effective value while leaving the field editable. The operator's edit goes to config, the preview says it's held, and it takes effect when the owner lets go. This is how a [trigger](15-triggers.md) holds `disabled`.
- **Published rows:** an owner granted it can publish whole rows, such as addon routes or dynamic list entries. They appear beside configured rows, showing the owner, and the reconciler treats them like any other.
- **Grants come from rows:** an object type declares which claims a committed row grants. A disabled row grants nothing, and removing it ends the claim.

Built-in subsystems use the same mechanism: a DHCP client owns its interface's address, a PPP client owns its session address, and a [trigger](15-triggers.md) holds an object's effective `disabled` state while it's active.

A certificate the core makes or renews, by its own CA or by ACME, is a runtime value in the dynamic layer rather than a managed write, as nothing an operator committed grants it: the row's `certificate` and `private-key`, provenance `dynamic:certificate`, with the key in the secret store. Secrets the dynamic layer refers to are kept through garbage collection like those of commits and the managed store (A-471).

## User preferences

A user's views, menu state, density, theme and saved searches aren't configuration. They don't go through commit, aren't in history or rollback, and can't affect traffic. `commit-mode` is one: it decides how the user's interactive sessions commit, and what they commit still goes through the pipeline. They're stored per user on the state dataset, travel in backups, and are removed with the user.

## Secrets

- A secret field holds a reference such as `secret:01J9...`, never the value, in config, history, logs and exports (R-60). The one exception is the output of `/export show-secrets`, which the owner asked for so a config can be copied between boxes (A-141).
- Values are written through the normal set command, and the store replaces them with a reference before the candidate is saved. A value equal to the current one is no change. A new value gets a new reference, so a commit in history always finds the value it was made with.
- Reads return `is-set`, the reference, and, where it makes sense, a safe fingerprint, such as a WireGuard public key. A form can send that object straight back, and it means no change.
- Error responses don't repeat what was typed as a string, on any field, in case it's a secret typed into the wrong place.
- Store: one file per secret, encrypted with XChaCha20-Poly1305 under a master key. The key is sealed to the TPM if present, otherwise it's a root-only key file (D-14). See [11-security.md](11-security.md).
- The JSON export omits secrets unless given a passphrase, in which case they're included encrypted under it. The CLI form never carries them (A-141). Without one, the file keeps the references, so re-importing on the same box is no change. On another box, those show as needing re-entry, and a commit is refused until they're set.
- `/export show-secrets` writes the CLI form with the secret values in the clear, with no passphrase, so a config can be pasted into another box, or replace this one, and so an operator can encrypt the file with their own tools over SSH (A-141). It needs the `backup-secrets` permission, is audited without its values, and is never the default. It covers the secret fields in config. A user's password goes as its stored argon2id hash, read back as that hash, so a restore keeps the login; an API token's secret is carried as its stored sha256 (64 lowercase hex digits), which is no bearer credential and can't be reversed, so a restored token keeps working with its original secret (A-5712). Certificate keys, the box CA and the master key stay under a passphrase. [05-cli](05-cli.md#export-and-import) has a table of what each form carries.
- Unreferenced secrets are removed only when no commit in the retained history refers to them, so rollback can't end up missing a key. When history is pruned, the secrets it alone used go with it.

## Import, export and restore

- `/export` produces CLI commands that recreate the config, in dependency order, so a config can be read, diffed and replayed. It starts with a `#` header naming the schema version, box, revision and time, so an import from an older release can run migrations. It holds running config only, or the candidate with `candidate`, and never managed or dynamic rows. It's the one text export: `/system/backup export-text` calls it (A-141).
- `/export json` gives the canonical form, the only one that can carry secrets.
- An export is **declarative** (A-127). Importing a whole-config export makes the candidate equal to the file. Rows are matched by their key, or by content and order for a type with no key, so an unchanged row keeps its id, and re-importing on the same box is an empty `/diff`. An export of a subtree replaces only that subtree. `mode=merge` adds and sets without removing, for snippets, and a file without an export's header can only be merged, as replacing with it would remove everything it doesn't name (A-148). Pasting an export at the prompt runs it line by line instead, as typing it would.
- A JSON import or a backup restore keeps the box's own ids the same way: a row of the same id, the same key, or for a type with no key the same fields, takes the box's id, and every reference in the file to it is rewritten to match. So a file from before a row was deleted and made again, or from another install, changes the rows it names rather than removing and adding them, and re-importing the box's own export is an empty `/diff`. A row whose field that can only be set when it is added differs keeps the file's id, and is removed and added (A-5748).
- Import and restore load into a candidate, so they get the same diff, validation and preview as anything else. Each row they change is held to what a direct edit of it asks (the group's write rule, a secret reference's binding to its field, immutability), and the write rule is asked again at commit. They cover only what their actor can read or what the file names, so a reader of part of the config can import their own export and change nothing (A-2890 to A-2892). A JSON import's `secrets` block needs `backup-secrets`, and an entry whose reference is already in the store is left as it is, whatever its value, unless the actor reads every path (A-2893).
- Backups are files sealed under a passphrase, holding the config as `/export` gives it, the users' preferences and, with secrets, the secrets and TOTP enrolments. They hold no commit log, no audit log and no managed store, and never the master key (A-503). [/system/backup](settings/system.md#systembackup) has the file, the targets and the restore.
- Node-specific fields are marked in the schema, for restoring to different hardware and for HA.

## Config schema migrations

- Each release can carry migrations from older schema versions, and they're pure functions from old to new with tests.
- Migrations run on a copy when a new boot environment is prepared, never in place ([09-updates.md](09-updates.md)). The old boot environment keeps its own copy of the config, so falling back is safe.
- Reading an older snapshot from history or a backup runs the same migrations in memory, so a rollback across an upgrade means what it says. The stored file is never changed.
- A migration that can't be automatic stops the update before reboot, and says why.
- Version 3 (A-3465) is the vocabulary: one word for no limit (`unlimited`) and one for nothing (`none`), switches that read `yes` and `no`, and `disabled` in place of `enabled` on a single object, its value inverted. One table of renames drives the migration, the text export's reading of an older header, and the test that no code still tests an old word. A personal setting is not config and is not migrated: the preferences' `color` and `unicode` read the old `on` and `off` as `yes` and `no`.
- Every error and warning code is in one registry (`internal/codes`), served at `GET /rest/codes` and listed in the reference. A test fails on a code raised and not registered, on an entry no check raises, and on an entry whose explanation is not on the page it names. A problem's `path` is the object's, or the route when a request to a route that is no object's is refused (`/commit`, `/rollback`, `/safe-mode`).

## HA seam

Designed in now so it doesn't need rework. A commit is a self-contained record with a parent revision, so replication to a peer is shipping the record. Node-specific fields stay local. Details in [settings/ha.md](settings/ha.md) and [02-architecture.md](02-architecture.md).

## Codes with no section of their own

Codes the checks raise that no object section above describes, in order. Each says what it is about; the object or setting is in the message the operator sees.

| Code | Kind | What it says |
|---|---|---|
| E-ACTION | error | The action asked for is not one this object declares, so nothing was run. |
| E-ACTION-FAILED | error | The action failed inside the box for a reason that is not the caller's, such as a command that failed or a file that could not be written; the message says what and the fault is logged. |
| E-ACTION-NO-FILE | error | The action should have made a file for download and made none. |
| E-ACTION-NOT-BUILT | error | The action is declared on this object but nothing on this box does it yet, so it was not run. |
| E-ACTION-REFUSED | error | The action was refused for a reason that has no code of its own: the message names the argument, or the state of the box, that stopped it. |
| E-ACTION-SCOPE | error | The action works on the whole object and was given a row, or works on a row and was given none. |
| E-ADDON-VALIDATE | error | An addon's own validation of the settings it was given failed, and the message gives the addon's reason. |
| E-ADDR-LABEL | error | An IPv4 address label must start with the interface's name, as the kernel requires. |
| E-ALLOC | error | An allocation pool operation was refused: a number is still in use by the running config, an owner has none, or the pool's revision cannot be read. |
| E-APPLY | error | A step of applying the commit failed, and the commit was rolled back. |
| E-AUTH | error | The request carries no valid identity, so the box cannot tell who is asking; log in first. |
| E-BACKUP | error | A restore was refused: the backup is of the wrong format or version, lacks the data asked for, or the audit log could not be written first. |
| E-BODY | error | The request body could not be read, is not valid JSON, or has fields the request does not accept. |
| E-CANCELLED | error | The request was cancelled before it finished, so nothing further was done. |
| E-CANDIDATE | error | The request needs a candidate and did not name one, or the candidate does not exist, is being committed, or has nothing to do. |
| E-CANDIDATE-LIMIT | error | This user already holds the most open candidates allowed, or a candidate has the most changes; discard or commit one first. |
| E-CHECK | error | A change was refused by a check that could not run. |
| E-CLAIM | error | A caller tried to write a row it has no claim on, such as an addon changing a row it does not own. |
| E-COMPILE | error | The configuration could not be compiled into rules. |
| E-CONFIG-SIZE | error | The configuration cannot be written out, or is over the size limit for a stored config; remove rows or entries before committing. |
| E-CONFIRM-1 | error | A commit that changes how the box is reached needs a confirm timer, so it can be rolled back if the change locks you out. |
| E-CONFLICT | error | A row changed after the candidate was based and the candidate changed it too; rebase the candidate first to resolve the conflict. |
| E-COMPUTED | error | This field is set by the box when the row is added, so a client cannot give it or change it; leave it out. |
| E-CSRF | error | The request's CSRF token is missing or wrong, so it was refused. |
| E-FIELD | error | A setting names a field that does not exist on the object, so it is refused. |
| E-GUARD | error | Safe mode refused the request: it is off, or it is held by another session, so the guarded commit step cannot proceed. |
| E-IMMUTABLE | error | This field can only be set when the row is added, so to change it remove the row and add it again. |
| E-IMPORT | error | The import text is not a configuration this box can read, because of its format, header, lines or contents. |
| E-INTERNAL | error | The system hit an unexpected internal fault, such as a response that could not be encoded, and the request failed. |
| E-MANAGED | error | This field is managed by another part of the system, such as an addon or the platform, and cannot be changed by hand. |
| E-METHOD | error | The HTTP method used is not supported on this path. |
| E-PASSPHRASE | error | A backup is sealed under a passphrase, which must be at least 12 bytes, or the passphrase given for opening it is wrong. |
| E-PATH | error | There is no such configuration or API path on this box. |
| E-PERM | error | This user does not have the permission needed to read or change what the request names. |
| E-PERSONAL | error | A personal object is the user's own and is written at once, so it takes no candidate and cannot be staged. |
| E-PLACE | error | The row placement is invalid: give before or after, not both, and name a row that exists. |
| E-QUIET | error | The box refused the request for now and says why; try again later. |
| E-READONLY | error | A write was sent to a read-only view; write to the type's own path instead. |
| E-REBASE | error | A candidate rebase was given a resolve value other than ours or theirs. |
| E-REFERENCED | error | A row cannot be removed because other rows still refer to it; the message lists them. |
| E-REV | error | A revision argument is not a valid revision number, or no such revision exists in the history. |
| E-REVISION | error | An if-revision value is not a number, or the record is no longer at the revision given. |
| E-ROLLBACK-SESSION | error | A rollback was refused because it would undo changes made by another session. |
| E-ROW | error | The row named in the request does not exist. |
| E-SECOND-FACTOR | error | A second authentication factor is needed to go on, and none or a wrong one was given. |
| E-SECRET | error | A field refers to a secret that is not in the store, so its value needs entering again. |
| E-SESSION | error | The session in the request does not exist for this user. |
| E-SHELL | error | The shell relay failed because this connection cannot carry a terminal, or the start of the shell could not be put on the audit record. |
| E-SINGLETON | error | The object has only one row, so it cannot be added to or removed; change it with set. |
| E-SOURCE-1 | error | A web session was used from an address other than the one it was created for. |
| E-STREAM | error | The event stream could not start because this connection cannot carry a relay. |
| E-STREAM-2 | error | No run of this session has the name an interrupt gave: it has ended, or it was started by another session. |
| E-STREAM-3 | error | A streamed run's name is not 16 to 64 letters, digits, - or _, or a run of this session already has it. |
| E-SYSTEM-COMMIT | error | A commit made by the system rather than by a person did not apply; the message gives its status and problems. |
| E-TERM-1 | error | A terminal was requested without a WebSocket upgrade, or by a user not allowed a terminal. |
| E-TERM-2 | error | Safe mode belongs to the web UI and cannot be used from a terminal. |
| E-TERM-3 | error | This session already has the most terminals it may have open; close one first. |
| E-UNIQUE | error | A value that must be unique is already used by another row. |
| E-UNKNOWN | error | The request names a key, object or field that does not exist. |
| E-VIEW | error | A status view was asked for something other than the running config, because status shows the running config and not a candidate. |
| N-ADDON-VALIDATE | notice | An addon that is not running could not check this config, so its own checks run when it starts. |
| N-HELD | notice | Something else holds this field at the moment, so a change to it takes effect once that ends. |
| N-IMPORT-1 | notice | Secrets in an imported file were already in the store under the same reference, and were left as they are. |
| N-IMPORT-2 | notice | An imported file names a user's password that isn't on this box, and the box has a user of the same name with a password of its own, so that user keeps it. |
| N-SECRET-1 | notice | A setting uses a named secret whose value this commit changes, so that setting gets the new value too. |
| W-ADDR-IFACE | warning | No interface row defines the address's interface; the address is saved and applied if a port or tunnel of that name appears. |
| E-BODY-2 | error | The request body is more than 16 MiB, so send a large file in chunks instead. |
| E-EVENTS-1 | error | The event socket connection was refused, and the message gives the reason, such as too many open sockets. |
| E-EVENTS-2 | error | An API token cannot open the event socket, which is only for a signed-in session. |
| E-EVENTS-3 | error | A live read the window asked to have pushed was refused for a limit (the most a socket, a session or the box holds); the window reads it by itself instead. |
| E-EVENTS-4 | error | A live read the window asked to have pushed is not one that can be (an action, a personal object, an answer too large, or no log follow on this box); the window reads it by itself instead. |
| E-FILE-1 | error | The download does not exist: it may already have been fetched, have expired, or belong to another session. |
| E-FILE-2 | error | The file prepared for download could not be read from disk. |
| E-JOB-1 | error | Too many background jobs are running at once, so wait for one to end or cancel one. |
| E-JOB-2 | error | There is no job with the given id, because it never existed or its record has expired. |
| E-JOB-3 | error | The job is at a stage where it cannot be cancelled part way, so let it finish. |
| E-JOB-4 | error | The job ended because it was cancelled, so its work was not completed. |
| E-JOB-5 | error | The job is still running, so its result cannot be removed or read yet: cancel it first, or wait. |
| E-PAGE-1 | error | A paging parameter such as limit, offset or cursor is not valid. |
| E-QUERY | error | An argument of a query is not valid, and the message says which argument and why. |
| E-UISTATE-1 | error | The web UI state is larger than the most it may hold. |
| E-COMMIT-1 | error | A commit was held to an impact class with max-impact and its plan goes above it, so nothing was applied: review the change and commit again. |
| E-COMMIT-2 | error | A commit was given the candidate digest it was looked at with, and the candidate has changed since, so nothing was applied: review the change and commit again. |
| E-COMMIT-3 | error | A commit or rollback was given the running revision it was looked at with, and another commit has landed since, so nothing was applied: review the change against what runs now and try again. |
| E-CONFIRM-2 | error | The confirm time is longer than 30 minutes, so use a shorter one, or safe mode for a longer window. |

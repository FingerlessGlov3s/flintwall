# CLI

A path-style CLI whose tree is the same as the web UI's menu and the REST API's URLs. If you know where a setting is in the UI, you know where it is in the CLI.

`/interface/wireguard/peer` is:

- the CLI menu `/interface/wireguard/peer`
- the UI's left-hand menu entry Interface > WireGuard > Peer, and its window title
- the REST path `/rest/interface/wireguard/peer`

The whole CLI is generated from the schema registry. No menu, command, field, completion or help text is written by hand (R-41, R-42).

## Access

| Way in | What you get |
|---|---|
| `ssh admin@fw` | The CLI as the login shell |
| `ssh admin@fw '/interface print'` | One command, then exit, with only its output on stdout |
| `ssh admin@fw < commands.txt` | Each line in turn, stopping at the first error |
| Serial or display console | The CLI, after a password login |
| Web UI terminal window | The same CLI, in a browser |
| `flint` on the box | The same binary, on a Unix socket |
| `flint --json '/ip/address print'` | Machine-readable output, as `json` on the command does |

The CLI is each account's **login shell**, not a forced command (A-132). `ssh fw 'cmd'` reaches it as `-c cmd`, and the console's login program starts it the same way. sshd's subsystems aren't routed through it, and there are none: the SFTP tree is `Later` (A-129).

A user with TOTP (A-311, A-502) is asked `Verification code:` with no echo after a password login, before anything else, and a user with `totp-required` and no enrolment is walked through enrolment, which shows the secret and its URI once, then the recovery codes. Three wrong codes end the session. A command or a script has no terminal to ask on, so a password login for it is refused, saying that an SSH key is the way for scripts. The console asks only while the core is up.

`/system/shell` starts a root `bash` on the box, relayed by the core, and `exit` returns to the CLI (A-126). It's there for debugging, with `tcpdump`, `ip`, `ss`, `tc`, `ethtool`, `wg`, `conntrack` and `nft`. It needs the `shell` permission, which means root on the box: the shell can do anything root can, including stopping the core. Each session is in the audit log and in `/system/user/session`, and ends with the CLI session that started it. Manual changes show as drift. `/system/shell command="nft list ruleset"` runs one command the same way and returns its output and exit status. Details are in [settings/system.md](settings/system.md#systemshell).

## Navigation

```text
[admin@fw] > /interface/wireguard
[admin@fw] /interface/wireguard > peer
[admin@fw] /interface/wireguard/peer > ..
[admin@fw] /interface/wireguard > /
[admin@fw] >
```

- Commands can be given from anywhere, using an absolute path: `/ip/address print`.
- Paths accept spaces or slashes: `/ip address print` means `/ip/address print`.
- **Abbreviations.** Interactively, any unambiguous prefix of a menu, command or field works: `/int wir pe pr`. In a file, on stdin or in `ssh fw 'cmd'`, only full words are accepted, so a script can't change meaning when a release adds a word with the same prefix.
- **Did you mean.** An unknown menu, command or field names the nearest one, as well as failing (R-06).
- **Permissions.** A menu the user can't read doesn't appear in completion, help or `print`. One they can read but not write shows as usual, and an edit there names the permission that's missing.

## Editing

Readline's emacs keys, as fingers already know them:

| Key | Does |
|---|---|
| Ctrl-A, Ctrl-E, Home, End | Start and end of the line |
| Ctrl-B, Ctrl-F, Left, Right | Back and forward a character |
| Alt-B, Alt-F | Back and forward a word |
| Ctrl-K, Ctrl-U, Ctrl-W | Cut to the end, to the start, the word before |
| Ctrl-Y | Paste what was cut |
| Ctrl-D | Delete the character under the cursor, or exit on an empty line |
| Ctrl-H, Backspace | Delete the character before |
| Ctrl-L | Clear the screen and redraw |
| Ctrl-R | Reverse search of history |
| Up, Down, Ctrl-P, Ctrl-N | History |
| Ctrl-C | Cancel the line, or stop a running `monitor`, `print interval=` or ping |
| Tab | Complete. A second Tab lists the choices |
| `?` after a command | The words that command takes, a line each. Tab offers the same words: both read one table of the command words, `internal/cli/keywords.go`, and a test holds every parser's words to it (A-5520) |
| `?` | Help for this position, outside quotes |
| Ctrl-X | Safe mode on or off, without clearing the line. Readline's Ctrl-X prefix isn't used |

- **Bracketed paste.** Pasted text, between the terminal's `ESC[200~` and `ESC[201~`, is taken literally: no help, no completion and no safe-mode key. A pasted export stages line by line as typed lines would, and nothing applies until `/commit`, which is what makes pasting config safe. In auto-commit each pasted line commits once the candidate validates, as a typed one would, so a paste meant to land as one commit wants `/commit auto=off` first. The editor holds a bracketed paste as one edit (A-4429): the lines show after the prompt, nothing runs or is parsed, Enter runs them in order as if typed (each through the normal parsing and history rules, so secrets stay out of history), and Ctrl-C discards all of it. A paste with no trailing newline is held too. Backspace at the start of the last line takes the line before it back into the edit. The web terminal asks before a multi-line paste only when the program did not ask for bracketed paste (A-4324).
- **`?` inside a value.** A `?` inside quotes is data, as in a URL or an RE2 expression. It's help only outside quotes, and never in pasted or piped input.
- **Continuation.** A `\` at the end of a line continues it on the next, and the prompt changes to `...>` while it does.
- **Long values.** A field given as `field=<<` reads a multi-line value, such as a PEM certificate or several public keys, ending with a line holding only `.` or with Ctrl-D. There's no external editor, as BusyBox `vi` and `less` have shell escapes and the CLI runs with no shell.
- **History** is kept per user with their preferences, `history-size` lines (default 1000), across logins, and `/system/user/preferences clear-history` clears it. **Secrets never reach it**: the value of any secret field, and of a `passphrase=`, is replaced with `(secret)` before the line is stored. A secret field given with no value, `password=`, asks for it with no echo, twice for a new password. An action argument that holds a secret as plain text (a passphrase, a recovery key, a code) is marked `secret-text` in `/rest/schema`: when it is required and the line leaves it out, the CLI asks for it with no echo; its value is replaced with `(secret)` in history and in the message auto-commit builds; and the core removes it from the text of any error about the action. The web UI reads the same mark to draw a password box and never to log or keep the value.

## The prompt

```text
[admin@fw] /interface/wireguard >                  nothing pending
[admin@fw] /interface/wireguard [+3] >             3 pending changes in this session
<SAFE 2> [admin@fw] /interface/wireguard [+1] >    safe mode, 2 commits so far, 1 pending
<AUTO> [admin@fw] /interface/wireguard >           auto-commit: each change that validates is committed
<AUTO> [admin@fw] [+2] >                           auto-commit, 2 changes staged that don't validate yet
<SAFE 5> <AUTO> [admin@fw] >                       both: everything applies as typed, and reverts if the session is lost
<CONFIRM 4m12s> [admin@fw] >                       a commit of this user's is waiting for /confirm
...>                                               continuing a line
```

**Colour** (A-459), where the `color` preference allows it (`auto` follows the terminal, and is off with `NO_COLOR`, a dumb terminal or a VT100): `[user@box]` is bold green, the path bold blue, `<SAFE n>` bold yellow, `<AUTO>` bold cyan, `<CONFIRM ...>` bold red and `[+n]` yellow. The line editor counts the prompt's width without the colour codes, so the cursor stays where the text ends.

**`/system/shell` has a red prompt**, `[root@fw (shell for admin)] /path #`, in bold red on any terminal that shows colour, so a root shell is never mistaken for the CLI. Bash is told the colour codes take no width, so long lines wrap correctly.

Ctrl-X toggles safe mode, from anywhere, without clearing the line. On a serial console it turns safe mode on with a 5 minute timer, shown counting down in the prompt, and each key pressed restarts it, as input proves the console still works. `/safe-mode on timeout=` sets another.

A pending confirm shows in every session of the user who made it, with a notice a minute before it reverts.

**Notices.** Another admin's commit, a confirm about to expire, safe mode taken over, a revert, and this session being killed are printed on one line above the prompt, and the line being typed is redrawn. They're never printed in a session with no terminal.

## Commands on every object

| Command | Meaning |
|---|---|
| `print` | Table of objects. With a candidate open, it shows the candidate, marking added, changed and removed rows |
| `print running` | The running config, whatever the candidate holds |
| `print detail` | Each row's set fields, one row per block |
| `print detail verbose` | The same, with defaults too, marked `(default)` |
| `print terse` | One row per line, `field=value`, nothing wrapped, for `grep` |
| `print status` | Config plus live state |
| `print stats` | Counters |
| `print where <expr>` | Filter, below |
| `print count-only` | How many rows match |
| `print kernel` | The kernel's own table, every origin, with D on rows no static row made and M on managed ones, for the menus that have one: `/ip/route`, `/ipv6/route`, `/ip/address`, `/ipv6/address`, `/ip/neighbor`, `/ipv6/neighbor`, `/routing/table`, `/routing/rule` (A-5360) |
| `print sort=<field>` | Order by a field, `sort=-mtu` for descending |
| `print proplist=a,b` | Choose columns |
| `print interval=2s` | Reprint every 2 s until Ctrl-C |
| `print without-paging` | Never page |
| `print json` | The REST response, unchanged. `json` works on any print, get, monitor or action |
| `get <selector> <field>` | One bare value, for scripts. With `json`, its provenance too |
| `add` | Create |
| `copy <selector> name=<new>` | A new row like that one, staged like an `add`, with the fields given changed |
| `set <selector> a=b` | Change. With a `where` selector, says how many rows it staged |
| `unset <selector> a` | Back to the default |
| `remove <selector>` | Delete, or fail listing what references it |
| `enable`, `disable` | Every row has `disabled`, and so does a single object that runs something, such as a service |
| `comment <selector> "text"` | Every row has `comment` |
| `move <selector> before=<selector>` | Ordered collections |
| `monitor <selector>` | Live view, refreshed in place. `once`, `interval=` and `duration=` |
| `export` | Commands that recreate this subtree |
| `compile <selector>` | Backend output for this object, from the candidate |

Objects that do more have extra commands from the schema, like `/interface/pppoe-client scan`, `/routing/bgp/peer received-routes`, or `/firewall/connection kill`. Each command's arguments have help and completion, as fields do. A menu offers only the commands that do something there: no `set` where there are no settings, no `print` where there is nothing to show, and none of these on a tool, which is a command (below, [Tools](#tools)).

**Selectors** are a number from the last `print` of that menu in this session, a key such as a name, or a `where` expression: `set vpn0 mtu=1380`, `set 3 mtu=1380`, `set where zone=TRUST disabled=yes`. A filtered `print` numbers what it shows, from 0, and those numbers then name those rows, until the next `print` of that menu (A-133). A number from an older print, or a row that has gone since, is an error, not a guess.

**`where` expressions** are one grammar for `print`, selectors, `/log` and the connection views:

- Comparisons: `=`, `!=`, `<`, `>`, `<=`, `>=`, `~` for an RE2 match, and `in`.
- `in` is prefix containment for addresses, so `address in 2001:db8::/32` matches any spelling of any address inside it, and membership for lists: `interfaces in wg1`.
- `and`, `or`, `not`, and brackets. `and` binds tighter than `or`. Several comparisons side by side mean `and`.
- Status fields can be used as well as config fields. When a status field has a config field's name, the config field is what `where` reads, unless status was read. An Ethernet row with no `name` matches `name=` on its `default-name`, as the port keeps that name (A-869).
- **A `where` that selects no row is an error** (A-860, A-868). In a script, `set`, `remove`, `enable`, `disable`, `move` and `print` exit 1 with `<path>: no row matches where <condition>`, and a change stages nothing. At the prompt the same words are a `notice:` and the line succeeds. `print count-only where` still prints `0`.
- Values compare by the field's type: `mtu<1420` is numeric, durations and sizes by value, and an address in any spelling equals its canonical form. A field with no value is equal to nothing, less than and greater than nothing, and not equal to every value (`!=` is true), whatever its type; `field=` with an empty value matches the unset ones, so `remove where set-rtt=5m` never takes a row that has no `set-rtt` (A-2594).

**Provenance in `print detail`:**

```text
 0   name="vpn0" mtu=1380 listen-port=51820
     address=192.0.2.2/32 [managed: vpn-addon]
     public-key="...." private-key=(set)
     status: running, peers=1, last-handshake=14s
```

## Candidates

| Command | Meaning |
|---|---|
| `/candidate print` | Your open candidates: id, channel, base revision, changes, last edit |
| `/candidate attach <id>` | Continue one, such as one left by a dropped connection |
| `/candidate discard <id>` | Drop one |
| `/candidate keep` | At the end of a script, keep its candidate rather than discarding it |
| `/undo`, `/redo` | Undo the last staged edit, or redo it, in order. Only staged edits: after a commit it's `/rollback`, a new commit |

At login the CLI says whether you have an open candidate, from which channel and how many changes, and `/diff` says when you have another one. A web UI session and an SSH session have separate candidates, and the commit merge settles any clash (03). A candidate belongs to the user who made it (A-5423): a script run as one account cannot list, attach or discard a candidate the web interface made under another, and gets `E-CANDIDATE no such candidate`, as for an id that does not exist. `?` after any command, including `/candidate`, prints that command's help (A-5422). A `where` that picks rows to change skips the rows the box owns and says how many (A-5420); `print kernel` on a terminal fits its width, the state columns going first (A-5421).

**Leaving.** `/quit`, `exit` and Ctrl-D on an empty line leave at once. With pending changes, the CLI says the candidate is kept for `candidate-retention` and how to reattach it, and asks nothing, so a script can't hang.

## Commit commands

These are at the root, available from anywhere. Details are in [03-config-and-commit.md](03-config-and-commit.md).

| Command | Meaning |
|---|---|
| `/diff` | This session's pending changes, with their impact |
| `/diff detail` | Field by field, old and new |
| `/diff /firewall` | Only under a path |
| `/diff from=120` | The candidate against any revision |
| `/commit message="..."` | Validate, apply, verify |
| `/commit check` | Everything except apply: validation, lint, compile, plan and daemon checks |
| `/commit preview` | The plan and what it will disturb |
| `/commit confirm=5m` | Apply, and revert unless `/confirm` arrives in time |
| `/confirm` | Accept a commit made with a timer, from any session of the same user |
| `/commit acknowledge=W-FW-10,W-FW-38` | Accept named warnings |
| `/commit max-impact=live` | Hold the plan to a class (`live`, `peer`, `flap`, `restart`, `recreate`): a plan with a step above it is refused before anything is applied, E-COMMIT-1 (A-4420). With `check` it says so without applying |
| `/commit auto=on`, `/commit auto=off` | Auto-commit for this session, below. It goes on its own, and commits nothing by itself |
| `/discard` | Drop pending changes |
| `/discard /firewall`, `/discard <path> <selector>` | Drop the changes under a path, or to one row |
| `/rebase`, `/rebase ours`, `/rebase theirs` | Move the candidate onto running, settling conflicts (A-22) |
| `/history`, `/history 20`, `/history session=<id>`, `/history diff from=120 to=124` | Commit log, the last 20, one session's, or two revisions compared. Consecutive auto commits of one session are grouped under a line naming the session |
| `/rollback to=120` | New commit with that revision's content |
| `/rollback session=<id>` | New commit with what ran before that session's first commit, undoing all of its commits in one step. Refused if another session's commit landed in between (A-371). `check` lists what it would undo |
| `/safe-mode on`, `off`, `discard`, `status`, `takeover` | Same as Ctrl-X and the UI's toggle |
| `/export`, `/import` | Below |

`/commit confirm` with no duration is an error that names `/confirm`, so one word never does two things (A-136).

**A commit that changes how management is reached needs a confirm** (A-121, A-128): see [03](03-config-and-commit.md#commits-that-need-a-confirm). A plain `/commit` of one is refused, saying why and naming `/commit confirm=<duration>`. No timer is invented for it. Before applying, the CLI prints what changes, such as the new management address, and the deadline, as the session may be about to drop.

**Safe mode needs a terminal.** In a session with no terminal, `/safe-mode on` is refused, naming `/commit confirm=`, as a script's session ends with the script and would revert every time.

### Auto-commit

`/commit auto=on` makes this session commit as it goes (D-05, and [03](03-config-and-commit.md#auto-commit)). The preference `/system/user/preferences commit-mode=auto` starts each of the user's interactive sessions that way. A script always starts staged, and turns it on only with its own `/commit auto=on` (A-370). The prompt shows `<AUTO>` for as long as it's on.

```text
[admin@fw] > /commit auto=on
auto-commit on for this session: each change that validates is committed at once, with the command as its message. /rollback session=01J9... undoes this session's commits
<AUTO> [admin@fw] > /ipv6/address add interface=ether2 address=2001:db8:10::1/64
auto: commit 131 applied and verified
<AUTO> [admin@fw] > /interface/vlan add name=vlan20 vlan-id=20
staged, not committed yet: /interface/vlan parent: must be set
<AUTO> [admin@fw] [+1] > /interface/vlan set vlan20 parent=ether2
auto: commit 132 applied and verified
<AUTO> [admin@fw] > /system/service/ssh set port=2222
error: staged, not committed: this commit changes how management is reached (...), so it needs a confirm: /commit confirm=5m, then /confirm once you're still in
<AUTO> [admin@fw] [+1] > /commit confirm=5m
```

- **One command, one commit,** with the command as its message, and a secret's value replaced by `(secret)` as in history. A command that changes nothing, or only reads, commits nothing.
- **Not valid yet** is one line, not an error, and the change stays staged, counted in `[+N]`. The command that makes it valid commits everything staged since, with those commands as the message (A-372).
- **What `/commit` would ask, it asks:** a change that needs a confirm, a warning to acknowledge, a guard held by someone else. Each is the same refusal as `/commit`'s, exit code 3, and the change stays staged until `/commit confirm=` or `/commit acknowledge=` (A-375). A commit that fails and reverts is exit code 4.
- **In a script** that turned it on, each commit prints `applied N` on stdout, as `/commit` does, and the line for a change not valid yet goes to stderr.
- `/history` groups the run under the session's id, and `/rollback session=<id>` undoes it in one step.
- With safe mode as well, `<SAFE n> <AUTO>`, everything applies as it's typed, and all of it reverts if the session is lost.

## Export and import

- `/export` writes the running config as commands, starting with a `#` header naming the schema version, the box's name, the revision and the time. `/export candidate` writes the candidate instead. Managed and dynamic rows are never in it, as they aren't config. Node-specific fields are marked with a `# node-specific` comment. Secrets are never in it: a secret field shows its reference, so re-importing on the same box is no change. A comment at the top says how many secrets it leaves out, by kind (user passwords, API token secrets, keys and other secrets), and what carries them (A-5731). On another box, or after a reinstall, the references have nothing behind them: `/import` says so for each one, naming the row and field, what carries that kind of secret, and counting them, and `/commit` is refused until each is set again. A user the box already has, such as the installer's administrator, keeps its own password, with a notice (`N-IMPORT-2`, A-5732): a plain export carries no password, and that is the one the person restoring logs in with.
- What carries each kind of secret across a restore (A-5730, A-5731):

  | Form | Keys and other secrets | User passwords | API token secrets |
  |---|---|---|---|
  | `/export` | no | no | no |
  | `/export show-secrets` | yes, in the clear | yes, as their argon2id hashes yes, as their stored sha256 hashes: the restored token keeps its original secret |
  | `/export json passphrase=` | yes, sealed | yes, sealed | yes, sealed |
  | `/system/backup` with secrets | yes | yes | yes |
- Forms: compact by default, only what's set, as storage is sparse. `verbose` adds defaults, `terse` is the default form, and a path exports that subtree: `/firewall export` or `/export /firewall`. Tab and `?` after `/export` list every word it takes, with a line each (A-5520).
- `/export json` is the canonical form of the whole configuration. `/export json passphrase=` seals every secret the configuration names, an API token's hash included, under the passphrase (03, A-5733): the only text form that carries every kind. It needs the `backup-secrets` permission and read of every path, and a passphrase of at least 12 bytes. `passphrase=` with no value, or the word alone, asks for it with no echo, twice, at a terminal, and reads it from the next line of stdin without one; given on the line, it is kept out of history. It is sent to the box in a request body, never a URL, and the audit entry says only that the export carries secrets under a passphrase. It takes no other word (`show-secrets`, `candidate`, `verbose` or a path).
- `/export show-secrets` writes the same commands as `/export`, with every secret field's value in the clear and a `# CONTAINS SECRETS IN THE CLEAR` line at the top (A-141). A user's password is written as its stored argon2id hash, after `hash:`, never the password (A-5730), and an API token's secret as its stored sha256 hash (64 lowercase hex digits), after `hash:` too (A-5712), so a restored token keeps working with its original secret, and the header comment counts the values and the hashes it holds. A plain export carries no hash, and a token restored from one is refused at `/commit` (`E-TOKEN-8`) until `secret=auto` gives it a new one, shown once, or it is removed. It needs the `backup-secrets` permission and is written to the audit log (who, when, over which surface, how many secrets and hashes; never a value). An interactive terminal asks for confirmation first. A run over SSH with a command, such as `ssh <box> '/export show-secrets' | age -p > config.age`, doesn't ask, so it can be scripted and encrypted outside the box. `/import` reads the values into the secret store through the normal set path, and a password's hash as it is (checked to be an argon2id hash this box can compute), so after the import they're references again; a value or hash the box already holds for the same row is no change. A `hash:` word is read only from a file with the clear banner and from a user with `backup-secrets`, and only for a password or an API token's secret; a token's must be exactly 64 lowercase hex digits. It can be combined with the other forms (`candidate`, `verbose`, a path). Certificate private keys, the box CA's and ACME accounts' keys and the master key are never in it: to move a whole box, use `/system/backup` with secrets.
- `/import` reads an export (A-127). It's **declarative**: a whole-config import makes the candidate equal to the file. Rows are matched by their key, or, for a type with no key, by their content and order, so an unchanged row keeps its id and makes no diff, and re-importing on the same box gives an empty `/diff`. A subtree's export replaces only that subtree. `/import mode=merge` adds and sets without removing anything, for snippets. Lines starting `#` are ignored. Like any change, an import is only staged.
- `/import` also reads the JSON form, when what follows starts with `{` (A-5733). It is a whole configuration and takes no `mode=`. If it has a sealed secrets block, `passphrase=` on the line gives the passphrase; without it the passphrase is asked for once with no echo at a terminal, or read from the line after the closing `.` without one. A wrong passphrase is refused with `E-PASSPHRASE` and nothing is staged. A missing secret's notice says what carries it, as for the text form.
- An API token can't restore accounts: a commit that would create users or groups with more than the token holds, or change its own user's login, is refused (`E-GROUP-5`, `E-USER-7`), and the refusal says to restore accounts from a CLI session or a backup (A-5734).
- Pasting an export at the prompt runs it line by line, as typing it would, and isn't declarative.
- `ssh fw /export > file` is how a file leaves the box, with the actions that give a file, such as a backup's `download`. An SFTP subsystem is `Later` (A-129).
- A passphrase is asked for with no echo interactively, and read from stdin otherwise, so it need never appear on the command line, where it could reach `ps`. One given on the line is replaced in history.

## Example

```text
[admin@fw] > /interface/wireguard add name=wg1 listen-port=51820 mtu=1380 allow-from=INTERNET
[admin@fw] [+1] > /interface/wireguard/peer add interface=wg1 name=phone \
...> public-key="...." allowed-address=192.0.2.2/32
[admin@fw] [+2] > /ip/address add interface=wg1 address=192.0.2.1/24
[admin@fw] [+3] > /firewall/zone set TRUST interfaces+=wg1
[admin@fw] [+4] > /diff
+ /interface/wireguard name=wg1 ...            live
+ /interface/wireguard/peer name=phone ...     live
+ /ip/address 192.0.2.1/24 on wg1              live
~ /firewall/zone TRUST interfaces+wg1          live
[admin@fw] [+4] > /commit message="add road warrior tunnel"
ok: commit 125 applied and verified in 240 ms, 0 objects disturbed
```

**List fields** use one syntax everywhere: `a,b`, with `+=` and `-=` for edits.

**Values** are parsed by type, including durations (`5m`), sizes (`64M`), rates (`890M`), CIDRs and references.

## Status commands

Status needs to be as good as the config, because debugging is the point of a firewall UI. For example:

```text
[admin@fw] > /interface/pppoe-client monitor wan0
       status: connected
       uptime: 4d2h11m
   service-name: (none)
        ac-name: bng-example-01
         ac-mac: 02:00:5e:00:53:01
     session-id: 0x1a2f
            mtu: 1500
            mru: 1500
  local-address: 198.51.100.2
 remote-address: 198.51.100.1
           ipv6: on, interface-id 02...:01
        auth-by: chap-md5
    dns-offered: 192.0.2.53
 last-disconnect: 2d ago, peer-terminated, LCP echo timeout
     reconnects: 3
```

Throughput works the same way. `/interface print` includes rates, and `monitor` shows a live view, with a small graph drawn in text:

```text
[admin@fw] > /interface monitor ether1
      status: running, 1G full, up 4d2h
     rx-rate: 912 Mb/s  (91%)  81.2 kpps
     tx-rate:  88 Mb/s   (9%)  62.4 kpps
        peak: 948 Mb/s rx, 121 Mb/s tx, last 5m
        rate: ▂▃▄▅▆▇▇█▇▆▅▄▃▂▂▃▄▅▆▇▆▅▄▃▂▂▃▄▅▆▇█▇▆▅▄▃▂
      errors: 0/s  (total 0)
       drops: 0/s  (total 12)
```

`/interface` holds no settings: each interface's are its type's own row. A write there (`set`, `unset`, `enable`, `disable`, `comment`, `remove`, or `edit`) is refused with the command that makes it at the type, and a port with no row yet is given its `add` (A-5451):

```text
[admin@fw] > /interface set eth0 mtu=1400
eth0 has no settings row yet. Run: /interface/ethernet add default-name=eth0 mtu=1400
[admin@fw] > /interface set vlan12 mtu=1400
/interface holds no settings: vlan12's are at /interface/vlan. Run: /interface/vlan set vlan12 mtu=1400
```

## Tools

The tools under `/tool` are commands, not tables (A-5500). The path runs the tool, its target given first as a bare word or by name anywhere on the line, and its other arguments as `name=value`:

```text
[admin@fw] > /tool/ping 192.0.2.1 count=3
PING 192.0.2.1 (192.0.2.1) 56(84) bytes of data.
64 bytes from 192.0.2.1: icmp_seq=1 ttl=64 time=0.412 ms
64 bytes from 192.0.2.1: icmp_seq=2 ttl=64 time=0.388 ms
64 bytes from 192.0.2.1: icmp_seq=3 ttl=64 time=0.395 ms

--- 192.0.2.1 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2003ms
rtt min/avg/max/mdev = 0.388/0.398/0.412/0.010 ms
[admin@fw] > /ping address=2001:db8::1 interface=eth1
PING 2001:db8::1 (2001:db8::1) 56 data bytes
64 bytes from 2001:db8::1: icmp_seq=1 ttl=64 time=0.522 ms
^C
--- 2001:db8::1 ping statistics ---
1 packets transmitted, 1 received, 0% packet loss, time 0ms
rtt min/avg/max/mdev = 0.522/0.522/0.522/0.000 ms
[admin@fw] > /tool/traceroute 2001:db8:20::1 protocol=udp
 1   2001:db8:10::1  0.311 ms  0.287 ms  0.290 ms
 2   2001:db8:20::1  0.802 ms  0.776 ms  0.790 ms
[admin@fw] > /dns-lookup example.com type=AAAA server=192.0.2.53
;; example.com IN AAAA @192.0.2.53 udp
;; NOERROR, flags: qr rd ra, time: 3.112 ms, server: udp 192.0.2.53:53
;; ANSWER SECTION:
example.com. 300 IN AAAA 2001:db8::80
```

- **The target first.** `/tool/ping <address>`, `/tool/traceroute <address>` and `/tool/dns-lookup <name>` (a name, or an address for a PTR question), and likewise `/tool/bandwidth-test <address>`, `/tool/wol <mac>`, `/tool/capture <interface>` and `/tool/traffic <interface>`. The schema marks the argument `positional` in `/rest/schema`, and its help says so. The same target by name is the same run (`/tool/ping address=192.0.2.1`); given twice, the line is refused. `/tool/bandwidth-server` and `/tool/firewall-trace` take no target.
- **`run` still works.** `/tool/ping run address=192.0.2.1` is the same run, so scripts, REST (`POST /rest/tool/ping/action/run`) and the web interface are unchanged. It is not offered in completion or `?`, as the path says it.
- **The path alone is its usage.** `/tool/ping` with nothing after it prints the line it takes and its arguments, never a run on a missing word. At a terminal it is help; in a script it goes to stderr with exit code 2:

```text
[admin@fw] > /tool/ping
usage: /tool/ping <address> [count= interval= size= ...]
  Sends ICMP or ICMPv6 echo with ping from iputils, ...
arguments:
  <address>                an address, IPv4 or IPv6, or a name, required, first without address=
  count=                   a whole number, 0 to 10000
  ...
commands:
  stop                     Stops the runs of this tool that are going, ...
/tool/ping <argument>= ? says more of one argument
```

- **Only what works there.** A tool offers its own commands (`stop`, and `/tool/capture`'s `list`, `download` and `delete`) and none of a table's verbs: `print`, `get`, `set`, `unset`, `monitor`, `add`, `remove`, `enable`, `disable`, `comment`, `edit`, `export` and the rest are not in `?`, Tab or `help` there. Typed, one is answered in one line, exit code 2, and nothing runs: `/tool/ping takes an address: /tool/ping <address> [count= interval= size= ...]; for one named print, give address=print`. No word is abbreviated on a tool's line, as a host's name could be the start of `stop`.
- **Root shortcuts.** `/ping`, `/traceroute`, `/dns-lookup` and `/wol` at the root are the tools' paths, words and all: `/ping 192.0.2.1` is `/tool/ping 192.0.2.1`, and `/ping` alone its usage.
- Ctrl-C stops a run and prints what the tool prints on an interrupt, ping's summary, and `stop` ends the runs that are going (A-520). A count left unset is continuous for the CLI, which watches (A-4912). A REST read of a tool's path still gives its last run's status.
- A link-local target needs `interface=`, as a zone such as `fe80::1%ether1` isn't an address here, and `ff02::1` with `interface=` is the quickest way to see who's on a link.

The same rule holds for every menu, from the schema alone: a menu with no settings offers nothing that sets (`/system/resource` has `print`, `get` and `monitor`, not `set`), and one with nothing to show offers nothing that prints (`/system/reboot` has `reboot` and `shutdown`).

The fields available for each object are listed in its settings table in [settings/](settings/README.md).

## Output

- **Tables** fit the terminal width. Addresses, prefixes and `[addr]:port` are never truncated, as the differing part of an address must never be clipped ([12-testing](12-testing.md#ipv6-edge-cases)). A table that doesn't fit drops its lowest-priority columns, then falls back to `terse` (A-133). Other long values are cut with `…`.
- **Paging** is built in, as external pagers have shell escapes: Space, Enter, `q` and `/` to search. Never on a non-terminal.
- **Width** comes from the terminal. A serial line reports none, so the CLI asks with a cursor-position report at login, falls back to 80x24, and the user's `width` and `height` preferences override it.
- **Colour** only when `TERM` has it and `NO_COLOR` is unset. Block graphs only on a UTF-8 terminal, with an ASCII graph otherwise. The preferences `color` and `unicode` are `auto`, `on` or `off`.
- **Flags** are shown in a leading column: `X` disabled, `R` running, `D` dynamic, `M` managed, `H` held by an overlay claim such as a trigger, `W` waiting on something missing, `C` a route's check passing, `F` its check failing and holding it out (neither for a route with no check), and `+`, `~`, `-` for a row added, changed or removed in the candidate.
- **Numbers** belong to the last `print` of each menu in a session, so `set 3` means what you just saw there.
- **Errors** name the path, the field and the rule: `/interface/wireguard mtu=99999: must be between 1280 and 65456`. A misspelt field names the nearest.
- `json` returns the REST response unchanged.

## Non-interactive use

With no terminal, as with `ssh fw 'cmd'`, `ssh fw < file` and `flint` in a pipe, there's no prompt, colour, paging, abbreviation or notice, and stdout carries only what was asked for, so `ssh fw /export > file` is a clean file. Errors go to stderr. Lines are read in turn and the first error stops them.

| Exit code | Meaning |
|---|---|
| 0 | Done |
| 1 | An error: refused by validation, not found, failed |
| 2 | Usage: the command line itself was wrong |
| 3 | Refused for now, or needs acknowledging: warnings not acknowledged, a guard held, a confirm required |
| 4 | Applied and then reverted |

A script starts staged whatever the user's `commit-mode` preference says, so the same file means the same thing for everyone (A-370). A script that ends without `/commit` leaves no candidate behind: it's discarded, with a line on stderr, unless the script says `/candidate keep`. A script that wants safe behaviour uses `/commit confirm=`, because safe mode is refused without a terminal.

The CLI has **no scripting language**: no variables, loops or `find` expressions inside commands, as `where`, `get` and `json` cover what they'd be used for. For reacting to events, use [triggers](15-triggers.md). For other conditional logic, use the REST API from any language, or an addon. This is a deliberate limit: scripts on the box run with high privilege, are hard to audit, and sit outside the commit model. Addons cover what they'd be used for ([07-addons.md](07-addons.md)).

## When the core isn't answering

Login doesn't need the core (A-125): the SSH helpers and the console login read the login cache. If the CLI then can't reach the core, it says so, prints what `core-state` reads, and offers a rescue set: `/system/resource`, `/log`, `/system/reboot`, `/system/update/boot-environment print` and, for users the cache allows, `/system/shell`. Nothing else can work without the core, and the CLI doesn't pretend it can.

## Login summary

After login the CLI prints: the last login and where from, failed attempts since, open alarms, open candidates, safe mode or a confirm held by anyone, reverts since your last login with the commits they undid, and what `core-state` reads if anything's wrong (A-99). Then the operator's note, if `/system/note show-at-login` is on. sshd's own `PrintMotd` is off, and `PrintLastLog` isn't in Alpine's build, as they'd show the account's view, not the core's.

## Idle timeout

The CLI's own timer counts input, not output, so a `monitor` left running still times out. It uses the shorter of the user's `inactivity-timeout` and the channel's own: `/system/service/ssh idle-timeout` over SSH, `/system/console idle-timeout` on a console. sshd's `ChannelTimeout` stays as a backstop, and is reset by traffic either way. The shell's `TMOUT` is its own (A-137).

## Implementation

- `flint` is a thin client over the same REST API on a Unix socket, so it has no privileges or logic of its own. The socket's peer credentials say which user it is.
- It fetches the schema from the daemon at start, so addon menus appear automatically.
- It's the account's login shell (A-132). Authentication stays with sshd and the console's login program, with no shell access to the rest of the system other than `/system/shell`.

---
title: "Command line"
description: "Every command of the command line, with its one-line help."
generated: true
---

The command line is a menu tree of the same objects the [settings reference](../objects/) lists, and `?` at any point shows what can be typed there. These are its commands, as that help gives them. Changes are staged in a candidate and take effect at `commit`, as in the [REST API](../rest/).

## Commands that work from any menu

These are typed at the root or in any menu, and work from anywhere.

| Command | What it does | Where |
|---|---|---|
| `diff` | the staged changes: detail, a path, from=\<revision> | any menu |
| `commit` | commit message=... check preview confirm=5m acknowledge=... max-impact=live, or auto=on or auto=off for this session | any menu |
| `confirm` | accept a commit made with confirm= | any menu |
| `discard` | drop staged changes, or those under a path | any menu |
| `rebase` | move the candidate onto running: ours or theirs | any menu |
| `history` | the commit log, N, session=\<id>, or history diff from= to= | any menu |
| `rollback` | rollback to=N: a new commit with that revision's content, or session=\<id>: undo that session's commits | any menu |
| `safe-mode` | on, off, discard, status, takeover | any menu |
| `job` | print, watch \<id>, cancel \<id>, remove \<id>: the long actions started from this user | any menu |
| `candidate` | print, attach \<id>, discard \<id>, keep | any menu |
| `undo` | take back the last staged edit | any menu |
| `redo` | put it back | any menu |
| `export` | the commands that recreate this | any menu |
| `import` | read an export, mode=merge for a snippet | any menu |
| `quit` | leave | any menu |
| `exit` | leave | any menu |
| `help` | this | any menu |
| `ping` | /tool/ping: ping \<address> [count= interval= ...] | any menu |
| `traceroute` | /tool/traceroute: traceroute \<address> [protocol= ...] | any menu |
| `dns-lookup` | /tool/dns-lookup: dns-lookup \<name> [type= server= ...] | any menu |
| `wol` | /tool/wol: wol \<mac> interface=\<interface> | any menu |

## Commands on every object

These are typed at an object's menu. An object that cannot do one, such as a single object with no `add`, does not list it. No menu that is a command has these: the tools under /tool run from their path, as /tool/ping 192.0.2.1, and offer only their own commands, such as stop.

| Command | What it does | Where |
|---|---|---|
| `print` | show rows: detail, verbose, terse, status, where ..., count-only, sort=, proplist=, interval=, json | objects with settings or status, and views |
| `get` | one bare value: get \<selector> \<field> | objects with settings or status, and views |
| `add` | stage a new row: add field=value ... | collections, not single objects or views |
| `set` | stage changes: set \<selector> field=value, field+=item, field-=item | objects with settings, not views |
| `unset` | back to the default: unset \<selector> field | objects with settings, not views |
| `remove` | stage removing a row | collections, not single objects or views |
| `enable` | stage disabled=no | objects with a disabled setting, not views |
| `disable` | stage disabled=yes | objects with a disabled setting, not views |
| `comment` | comment \<selector> "text" | collections, not single objects or views |
| `move` | move \<selector> before=\<selector> or after=\<selector> | ordered collections |
| `copy` | copy \<selector> name=\<new> ...: a new row like that one | collections, not single objects or views |
| `monitor` | live status: once, interval=, duration= | objects with settings or status, and views |
| `export` | the commands that recreate this | objects with settings |
| `status` | print status | objects with settings or status, and views |
| `action` | action \<name> [arguments]: run one of this object's own commands, such as set or add, whose name is also a verb | objects with actions of their own |

An object's own actions are listed on its page in the [settings reference](../objects/), and run by name at its menu or with `action <name>`.

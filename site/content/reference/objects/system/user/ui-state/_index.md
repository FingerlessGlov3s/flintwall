---
title: "Remembered settings"
description: "What the web UI remembers for you: the layout you left open, expanded menus, pinned and recent windows, chosen columns, window sizes, choices such as showing implicit rows, and the dashboard."
object: "/system/user/ui-state"
generated: true
---

Path: `/system/user/ui-state`

What the web UI remembers for you: the layout you left open, expanded menus, pinned and recent windows, chosen columns, window sizes, choices such as showing implicit rows, and the dashboard. The UI saves it as you work, it takes effect at once, and it is in no backup, candidate or audit entry.

There is exactly one of these, and it always exists. Each user's own: it is stored per user, takes effect when written, and is not part of the configuration or its history.

## Fields

### Web UI {#group-web-ui}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `layout` | text, up to 262144 characters |  | live | The layout the web UI last had open, in its own format. |
| `menu-state` | list of text, up to 256 characters, at most 256 |  | live | Expanded menu paths, and the menu's own groups that are closed (each as ~closed: and the group). Empty is the top level. |
| `favourites` | list of text, up to 256 characters, at most 64 |  | live | Windows you pinned. |
| `recent` | list of text, up to 256 characters, at most 32 |  | live | Windows you opened lately, newest first. |
| `columns` | list of text, up to 4096 characters, at most 256 |  | live | The columns shown in each kind of window, one entry per kind: the window, an equals sign, then its columns separated by commas. |
| `dashboard` | text, up to 65536 characters |  | live | The dashboard's widgets and their places, in the web UI's own format. |
| `searches` | list of text, up to 4096 characters, at most 128 |  | live | Your named searches of the Firewall and Log windows, one entry each: the window, a colon, the name, an equals sign, then the search in the web UI's own format. |
| `window-sizes` | list of text, up to 512 characters, at most 512 |  | live | The size each kind of window last had, so a new one opens at it: the kind, an equals sign, then the width and height in pixels. |
| `options` | list of text, up to 256 characters, at most 128 |  | live | Choices the windows remember for you, one entry each: the choice, an equals sign, then its value. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/user/ui-state` | Read your own row. |
| `PATCH` | `/rest/system/user/ui-state` | Change your own row. It takes effect at once: there is no candidate and nothing to commit. |

### Changing your row

Send the fields to change. Every field in the Fields table above is accepted, and read-only status fields are never sent.

```json
{
  "layout": "example"
}
```


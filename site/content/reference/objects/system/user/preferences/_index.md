---
title: "Preferences"
description: "Your own settings, for the CLI and the web UI."
object: "/system/user/preferences"
generated: true
---

Path: `/system/user/preferences`

Your own settings, for the CLI and the web UI. They're yours alone, stored outside the commit model, and take effect at once: nothing here changes the firewall.

There is exactly one of these, and it always exists. Each user's own: it is stored per user, takes effect when written, and is not part of the configuration or its history.

## Fields

### Web UI {#group-web-ui}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `density` | one of compact, comfortable | `compact` | live | How close together the web UI lays out rows and controls: compact fits more on screen, comfortable gives more room. |
| `theme` | one of light, dark, system | `system` | live | The web UI's colour scheme: light, dark, or system to follow the browser's. |
| `default-view` | text, up to 64 characters | `last` | live | The saved view the web UI opens with: a name from views, or last for the one you left open. |
| `language` | one of en | `en` | live | The language of the web UI's own text. Only English is installed: the setting is where a translation is chosen. |
| `views` | list of text, up to 65536 characters, at most 64 |  | live | Named layouts of windows, saved by the web UI. |
| `saved-searches` | list of text, up to 4096 characters, at most 256 |  | live | Named log and connection searches. |

### CLI {#group-cli}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `history-size` | int, 0 to 100000 count | `1000` | live | CLI history lines kept, 0 to 100000. Secrets are replaced by (secret) before a line is saved. |
| `width` | int, 20 to 1000, or one of auto | `auto` | live | The CLI's width in columns, 20 to 1000, used in place of what the terminal reports. auto asks the terminal. Set it for a serial line that reports nothing. |
| `height` | int, 5 to 1000, or one of auto | `auto` | live | The CLI's height in rows, 5 to 1000, which the pager breaks pages at. auto asks the terminal. |
| `color` | one of auto, yes, no | `auto` | live | Colour in the CLI: yes, no, or auto, which is colour when the terminal supports it and NO_COLOR is unset. |
| `unicode` | one of auto, yes, no | `auto` | live | Use Unicode characters, such as block graphs, in the CLI: yes, no, or auto, which is yes for a UTF-8 terminal and ASCII otherwise. |
| `commit-mode` | one of staged, auto | `staged` | live | How your interactive sessions start: staged until /commit, or auto, which commits each change that validates at once. /commit auto=on or auto=off changes one session. Scripts always start staged. |

## Actions

### `clear-history` {#action-clear-history}

Clears your CLI history.

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/user/preferences` | Read your own row. |
| `PATCH` | `/rest/system/user/preferences` | Change your own row. It takes effect at once: there is no candidate and nothing to commit. |
| `POST` | `/rest/system/user/preferences/action/clear-history` | Run `clear-history`. |

### Changing your row

Send the fields to change. Every field in the Fields table above is accepted, and read-only status fields are never sent.

```json
{
  "default-view": "example"
}
```

### Running actions

An action is a `POST` to its own path, in the table above, with its arguments as a JSON body. It runs at once on the box: it is not staged and needs no candidate. Add `?stream=1` to get the output as it is made, one JSON object to a line.

#### `clear-history` {#rest-action-clear-history}

Takes no arguments: send no body, or `{}`.


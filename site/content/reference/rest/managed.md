---
title: "Managed state"
description: "How an addon publishes and withdraws rows it owns."
generated: true
weight: 9
---

Managed state is how an addon keeps rows of its own in the configuration without staging them: it publishes a row it owns, sets the fields it has claimed, and withdraws the row, each at once. There is no candidate and no commit, and an operator's own settings are never overwritten. Only an addon acts through these paths, within what it was approved to reach.

| Method | Path | What it does |
|---|---|---|
| `PATCH` | `/rest/managed/{path}/{selector}` | Set the fields the caller has claimed on a row. |
| `PATCH` | `/rest/managed/{path}` | The same, on a singleton. |
| `POST` | `/rest/managed/{path}` | Publish a row the caller will own. |
| `DELETE` | `/rest/managed/{path}/{selector}` | Withdraw a published row. |

`{path}` is an object path, such as `interface/wireguard`, followed by the row. `PATCH` takes `if-revision=N` in the query to write only if the row is still at that revision. These paths take a JSON body of fields, as an object's `POST` does, and answer with what was written. They are not part of the interface a token is given.

---
title: "Trigger actions"
description: "What a trigger does."
object: "/system/trigger/action"
generated: true
---

Path: `/system/trigger/action`

What a trigger does. enable and disable hold an object while the trigger is active, and undo themselves on clear. Every other type runs once on each change.

Any number of rows.

## Fields

### General {#group-general}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `disabled` | yes or no | `false` | flap | Keep the configuration, but don't apply it. |
| `trigger` | reference to `/system/trigger` |  | live | **required** The trigger this action belongs to. |
| `when` | one of while-active, on-activate, on-clear |  | live | **required** When it runs. enable and disable must be while-active; every other type is on-activate or on-clear. |
| `type` | one of enable, disable, webhook, log, alarm, kill-connections, addon-event |  | live | **required** What it does: enable or disable an object, send a webhook, write a log line, raise an alarm, kill connections, or send an event to addons. |
| `event` | text, up to 256 characters |  | live | For addon-event: the text sent to addons subscribed to trigger.addon-event. Applies when `type` is `addon-event`. |
| `connection-match` | list of text, up to 128 characters, at most 16 |  | live | For kill-connections: which connections to kill, as field=value in the way /firewall/connection's kill action matches them. Applies when `type` is `kill-connections`. |
| `object` | text, up to 256 characters |  | live | For enable and disable: the object to hold, as path and name. The trigger overrides the object's disabled value while it is active. Whoever adds or changes the action needs write on that object's path, as for changing its disabled field; kill-connections needs what killing connections directly needs. Applies when `type` is `enable` or `disable`. |
| `comment` | text, up to 1024 characters |  | live | A note for operators. Has no effect. |

### Webhook {#group-webhook}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `url` | text, up to 2048 characters |  | live | The webhook URL. It must be https unless allow-http is on. Anything in it, such as a token in the path or a password before the host name, is plain configuration: it is shown in reads, diffs, history, exports and support bundles. Put a credential in auth instead. Applies when `type` is `webhook`. |
| `allow-http` | yes or no | `false` | live | Allow an http:// URL, which sends the webhook, and any auth, unencrypted. Applies when `type` is `webhook`. |
| `method` | one of POST, PUT, GET | `POST` | live | The HTTP method. Applies when `type` is `webhook`. |
| `headers` | list of text, up to 1024 characters, at most 32 |  | live | Extra request headers, each as name: value. They are plain configuration, shown in reads, diffs, history, exports and support bundles, so do not put a credential in one: an Authorization header goes in auth, which is a secret. Applies when `type` is `webhook`. |
| `auth` | secret |  | live | Sent as the Authorization header, such as Bearer and a token. Never logged or shown. A secret: shown as a reference, never as its value. Applies when `type` is `webhook`. |
| `hmac-secret` | secret |  | live | Signs each delivery: an HMAC-SHA256 over the timestamp, a dot and the body, in a header beside the timestamp, so a receiver can refuse a forged or replayed one. A secret: shown as a reference, never as its value. Applies when `type` is `webhook`. |
| `body` | text, up to 8192 characters |  | live | A template with {identity}, {trigger}, {state}, {time} and {conditions}, each escaped for content-type. Empty is JSON of those fields. Applies when `type` is `webhook`. |
| `content-type` | text, up to 128 characters | `application/json` | live | The body's type, which also says how placeholders are escaped. Applies when `type` is `webhook`. |
| `timeout` | duration, 1s to 1m | `10s` | live | How long one delivery attempt may take before it counts as failed. Applies when `type` is `webhook`. |
| `retry-for` | duration, 0s to 1d | `1h` | live | Failed deliveries retry with backoff for this long, kept across a reboot, as the WAN may be what's down. Applies when `type` is `webhook`. |
| `verify-tls` | yes or no | `true` | live | Check the server's certificate. Turning it off makes the webhook open to interception. Applies when `type` is `webhook`. |
| `allow-local` | yes or no | `false` | live | Allow the webhook to go to the box itself: loopback or one of its own addresses, such as an addon's receiver. Off refuses it, whether the URL names the address or a name resolves to it. |

### Log {#group-log}

| Field | Type | Default | Changing it | Notes |
|---|---|---|---|---|
| `message` | text, up to 1024 characters |  | live | For log and alarm: the text. Empty makes one from the trigger and its state. Applies when `type` is `log` or `alarm`. |
| `level` | one of debug, info, notice, warn, error | `warn` | live | For log: the level the line is written at. Applies when `type` is `log`. |

## Status

Read-only values the system reports. They are never stored.

| Field | Type | Notes |
|---|---|---|
| `last-run` | time | When it last ran. |
| `last-result` | text, up to 4096 characters | What happened: for a webhook, the HTTP status or the error. |
| `deliveries-pending` | gauge | Deliveries of this action's webhook that are still waiting to be sent. |

## REST API

How to reach the API, sign in and stage a change is on the [REST API](../../../../rest/) pages. This object is served at:

| Method | Path | What it does |
|---|---|---|
| `GET` | `/rest/system/trigger/action` | List the rows, as `rows`. `view=effective` adds managed and dynamic values, each with where it came from. |
| `POST` | `/rest/system/trigger/action` | Stage a new row. |
| `GET` | `/rest/system/trigger/action/{selector}` | Read one row. |
| `PATCH` | `/rest/system/trigger/action/{selector}` | Stage changes to the fields in the body. Fields left out keep their values. |
| `PUT` | `/rest/system/trigger/action/{selector}` | Stage a whole-form save of the row: fields left out go back to their defaults. |
| `DELETE` | `/rest/system/trigger/action/{selector}` | Stage removing the row. It is refused while another row refers to it. |
| `GET` | `/rest/system/trigger/action/{selector}/status` | Read the row's live status. |

### Selecting a row

`{selector}` is the row's id, which a list or a create returns: `/rest/system/trigger/action/01JD3G6A1R5M8X0P4C2KWYE7FH`. This object has no key, so the id is the only way to select a row.

### Creating a row

`POST /rest/system/trigger/action` with the `X-Flintwall-Candidate` header and a JSON body of fields. The fields that must be set come first in this example, and it shows only those and any this object's rules need beside them.

```json
{
  "trigger": "example",
  "when": "while-active",
  "type": "enable",
  "object": "/interface/pppoe-client/wan0"
}
```

`trigger` names a row of `/system/trigger`, by its key, or its id.

Every field in the Fields table above is accepted in a body, by the name in its first column. Read-only status fields are never sent. A field marked *Applies when* is refused while its condition is not met. Every field can be changed after the row is created.

### Changing a row

`PATCH /rest/system/trigger/action/{selector}` with the `X-Flintwall-Candidate` header and only the fields to change.

```json
{
  "comment": "example"
}
```

`PUT` takes the same body for the whole row: fields left out go back to their defaults, so send every field you want kept.


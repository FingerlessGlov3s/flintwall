# Trigger settings

Conditions and actions that respond to state changes, with no commit. Design and examples are in [15-triggers.md](../15-triggers.md). Format and column meanings are in [README.md](README.md).

## /system/trigger

**Backend:** an evaluator in the control plane, fed by the same netlink, daemon and check events as status. Object changes go through the managed layer. Webhooks are sent by an unprivileged process.

### Settings

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| name | string, `[A-Za-z0-9_-]`, 1-32 chars | required | - | Control plane | MVP | yes | |
| comment | string | empty | comment | Control plane | MVP | yes | |
| disabled | yes, no | no | disabled | Control plane | MVP | yes | A disabled trigger holds nothing, so objects return to their config value |
| match | any, all | any | - | Evaluator | MVP | yes | |
| activate-after | duration, 0-1h | 0 | - | Evaluator | MVP | yes | The conditions must hold this long before it activates |
| clear-after | duration, 0-1h | 30s | - | Evaluator | MVP | yes | The conditions must have recovered for this long before it clears |
| boot-grace | duration, 0-30m | 60s | - | Evaluator | MVP | yes | Conditions are unknown for this long after boot |
| fire-at-boot | yes, no | no | - | Evaluator | MVP | yes | Run `on-activate` actions for a state that's already true when boot-grace ends |
| max-changes-per-hour | int, 1-3600 | 20 | - | Evaluator | MVP | yes | Above this, the trigger holds its state and raises an alarm |

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| state | Evaluator | - | MVP | clear, active, pending-activate, pending-clear, unknown, held-by-limit |
| since | Evaluator | - | MVP | |
| matched-conditions | Evaluator | - | MVP | Which conditions are true right now |
| unread-conditions | Evaluator | - | MVP | Conditions whose value could not be read, was removed for not fitting its declared type, or whose status could not be read, each with why. Such a condition keeps the answer it had, so the trigger holds its state; a row that is not there is still `absent` |
| last-activated, last-cleared | Evaluator | - | MVP | Kept across reboots |
| changes-last-hour | Evaluator | - | MVP | |
| objects-held | Managed store | - | MVP | |
| queued-deliveries | Webhook sender | - | MVP | Kept across reboots, written as every state file is. A queue file that doesn't parse at start is set aside as `webhook-queue.json.broken-<time>`, the queue starts empty, and alarm `trigger-queue-broken` says so (A-1131) |

### Actions

| Action | What it does | Tier |
|---|---|---|
| test | Evaluates now, and shows what would happen, without doing it A condition's reading is shown only where the caller may read the object it watches, else `withheld` (A-3996). | MVP |
| fire | Runs one action for real, named by `action=<id>`, to check a webhook On a hold or kill action it needs what doing it directly needs: write on the held object, or commit and write on `/firewall/connection` (A-3935, A-3994). | MVP |

### Validation

- A trigger with no conditions, or no actions, is an error.
- A cycle between a trigger's actions and its conditions, direct or through another trigger, is an error, naming the cycle.
- Warning: a trigger that can enable an `accept` rule or a NAT rule. `Trigger {trigger} can open {object} when {condition}.`
- Error: two triggers that can hold one object in opposite states, where it can be determined at commit.

## /system/trigger/condition

Each condition watches one status value on one object. The schema declares which status fields can be watched, so completion in the CLI and UI offers only valid ones.

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| trigger | trigger name | required | - | Control plane | MVP | yes | |
| object | path and name, or `/ip/route` or `/ipv6/route` with `dst-address` | required | - | Status subscription | MVP | yes | Routes have no name, so they're identified by destination and table |
| state | Value of the object's status, `!` to negate, or `absent` for an object that isn't there now. Not case sensitive | required, unless a field below is used | - | Evaluator | MVP | yes | `state=!connected` |
| field | Status field name | `state` or `status` | - | Evaluator | MVP | yes | Any watchable field |
| above, below | Number or duration | none | - | Evaluator | MVP | yes | For numbers, such as loss or latency. An absent object is false |
| clear-above, clear-below | Number or duration | `above`, `below` | - | Evaluator | MVP | yes | Once true through `above` or `below`, false only past this, so a value near the line doesn't flap it (audit: "Separate thresholds") |
| dst-address | Prefix | none | dst-address | Route lookup | MVP | yes | `/ip/route` or `/ipv6/route` only |
| routing-table | `/routing/table` name | main | routing-table | Route lookup | MVP | yes | `/ip/route` or `/ipv6/route` only |
| via-interface | Interface name, `!` to negate | none | - | Route lookup | MVP | yes | `/ip/route` or `/ipv6/route` only: the active route for `dst-address` must have the interface as one of its next hops (any of them, for a route with several; the negated form is true when it is none). The route view answers for one destination and table, so the read costs the parse of that destination only |
| comment | string | empty | comment | Control plane | MVP | yes | |

### Watchable sources in the first release

| Object | Examples |
|---|---|
| `/interface/*` | `running`, link state |
| `/interface/pppoe-client`, `/interface/l2tp-client` | `status=connected`, `mtu` |
| `/ip/dhcp-client` | `status=bound`, `renew-failures above=0` |
| `/interface/wireguard/peer` | `last-handshake-age above=3m` |
| `/routing/bgp/session` | `state=established` |
| `/routing/ospf/neighbor` | `state=full` |
| `/routing/bfd` | `state=up` |
| `/ip/route` or `/ipv6/route` | `active`, `via-interface` |
| `/routing/check` | `state=down`, `loss above=20` |
| `/firewall/alias-list` | `data-state=unavailable` |
| `/system/addon` | `state=degraded` |
| `/system/ha/status` | `role=active` |
| `/system/health`, `/system/disk` | Pool state, temperature |

### Status (read-only)
| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| holds | the trigger engine | - | Later | Whether the condition is true now, and since when. |

### Validation

- Error: a condition on an object or field that doesn't exist, or isn't watchable. Removing an object used by a condition is refused, listing the trigger.
- `above` and `below` need a numeric field. `via-interface` needs a route.

## /system/trigger/action

| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |
|---|---|---|---|---|---|---|---|
| trigger | trigger name | required | - | Control plane | MVP | yes | |
| when | while-active, on-activate, on-clear | required | - | Evaluator | MVP | yes | `enable` and `disable` must be `while-active`. Everything else must not be |
| type | enable, disable, webhook, log, alarm, kill-connections, addon-event | required | - | See below | MVP | yes | |
| object | path and name | required for `enable`, `disable` | - | Managed layer | MVP | yes | `/firewall/rule`, `/firewall/nat`, `/firewall/mangle`, `/ip/route` or `/ipv6/route`, `/routing/rule`, `/routing/check`, `/routing/bgp/peer`, and, for failover, `/interface/pppoe-client`, `/interface/l2tp-client`, `/interface/wireguard` and `/interface/wireguard/peer` (audit: "Enabling interfaces"). A row is named by its name or id |
| url | URL | required for `webhook` | - | Webhook sender | MVP | yes | HTTPS, unless `allow-http=yes` |
| allow-http | yes, no | no | - | Webhook sender | MVP | yes | |
| method | POST, PUT, GET | POST | - | Webhook sender | MVP | yes | |
| headers | list of `name: value` | none | - | Webhook sender | MVP | yes | |
| auth | secret, write-only | none | - | `Authorization` header | MVP | yes | For a token |
| hmac-secret | secret, write-only | none | - | Signature header | MVP | yes | An HMAC-SHA256 over the timestamp, a dot and the body, sent with the timestamp, so a receiver can refuse a forged or replayed delivery. Each delivery also carries an id, the same on every retry |
| body | Template | JSON of the fixed fields | - | Webhook sender | MVP | yes | Placeholders: `{identity}`, `{trigger}`, `{state}`, `{time}`, `{conditions}` |
| content-type | string | `application/json` | - | Webhook sender | MVP | yes | |
| timeout | duration, 1s-60s | 10s | - | Webhook sender | MVP | yes | |
| retry-for | duration, 0-24h | 1h | - | Webhook sender | MVP | yes | Failed deliveries retry with backoff, because the WAN may be the thing that's down |
| verify-tls | yes, no | yes | - | Webhook sender | MVP | yes | |
| allow-local | yes, no | no | - | Webhook sender | MVP | yes | Lets the webhook go to the box itself: loopback, the unspecified address or an address of one of its interfaces, in either family. Off, the sender refuses it, and says so in the action's last result. The check is made on the address the connection is made to, so a name that resolves to the box is refused too (A-3641) |
| message | string | empty | - | Log | MVP | yes | For `type=log` and `type=alarm`. Empty is generated from the trigger, its state and the conditions true |
| level | debug, info, notice, warn, error | warn | - | Log | MVP | yes | For `type=log` |
| connection-match | list of `/firewall/connection` match fields, as field=value | required for `kill-connections` | - | Conntrack netlink | MVP | yes | Such as flows through a zone pair, or with a NAT source |
| event | string | required for `addon-event` | - | Event bus | MVP | yes | |
| set-field, set-value | Field and value | none | - | Managed layer | Later | yes | A `set` action, to change something like a tunnel's MTU while active |
| email | Address | none | - | | Later | yes | Needs SMTP settings. A webhook covers most uses |

### Status (read-only)

| Field | Source | Known as | Tier | Notes |
|---|---|---|---|---|
| last-run, last-result | Evaluator | - | MVP | For a webhook, the HTTP status or error |
| deliveries-pending | Webhook sender | - | MVP | |

### Omitted

| Setting | Where it comes from | Why it is left out |
|---|---|---|
| Running a shell command or script | Common on network platforms | Root-level scripts sit outside the commit model and are hard to audit. Use a webhook, or write an addon |
| Editing arbitrary config by commit | | A trigger shouldn't create commits. See [15-triggers.md](../15-triggers.md) |
| Enable or disable on one edge only | | A missed event would leave the object stuck. See [15-triggers.md](../15-triggers.md) |

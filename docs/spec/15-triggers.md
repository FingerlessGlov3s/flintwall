# Triggers

A trigger watches the state of things on the box, and acts when that state changes: PPPoE drops, so turn on a lower MSS and send a webhook; PPPoE returns, so turn it off again and send another. Settings are in [settings/triggers.md](settings/triggers.md).

Triggers are declarative, with no script interpreter. For logic that doesn't fit, write an addon ([07-addons.md](07-addons.md)).

## How it works

A trigger has **conditions** and **actions**. It's either **active** or **clear**.

```mermaid
flowchart LR
  c1[PPPoE down] --> t{Trigger: on-backup-path}
  c2[BGP session down] --> t
  t -->|while active| a1[Enable the MSS mangle rule]
  t -->|on activate| a2[Webhook: failed over]
  t -->|on clear| a3[Webhook: back to normal]
```

| Part | Meaning |
|---|---|
| Conditions | Any status value the box reports: an interface down, a BGP session not established, a stale WireGuard handshake, a route check failing, or which interface the default route uses |
| `match` | `any` or `all` of the conditions |
| `activate-after`, `clear-after` | How long the state has to hold first, so a flap doesn't fire anything |
| A value that could not be read | A condition whose status could not be read, or whose value the core removed for not fitting its declared type, keeps the answer it had, so the trigger holds its state, and `unread-conditions` in its status says which and why (A-4033). `absent` is for a row that is not there now, and is a reading like any other |
| Actions | What to do, and when |

### Two kinds of action

| `when` | Action types | Behaviour |
|---|---|---|
| `while-active` | `enable`, `disable` | Holds the object in that state for as long as the trigger is active. **It undoes itself on clear.** |
| `on-activate`, `on-clear` | `webhook`, `log`, `alarm`, `kill-connections`, `addon-event` | Runs once, each time the state changes |

**Enabling and disabling are only `while-active`, on purpose.** With a separate "enable on drop" and "disable on return", one missed event, such as a reboot during an outage, would leave the rule stuck on the wrong setting. Here, the state is worked out from conditions, so it's right after a reboot, a daemon restart or a commit.

## Worked example

A WireGuard tunnel at MTU 1420 normally runs over PPPoE. If the PPPoE or its BGP session drops, traffic fails over to a smaller LTE path, so new TCP connections need a lower MSS.

```text
# The clamp rule. It's off by default.
/firewall/mangle add name=tunnel-mss-backup chain=forward action=change-mss \
    clamp-interface=wg0 new-mss=1240 disabled=yes

# The trigger, and what it watches
/system/trigger add name=on-backup-path match=any clear-after=60s
/system/trigger/condition add trigger=on-backup-path \
    object=/interface/pppoe-client/wan0 state=!connected
/system/trigger/condition add trigger=on-backup-path \
    object=/routing/bgp/session/isp-primary state=!established

# What it does
/system/trigger/action add trigger=on-backup-path when=while-active \
    type=enable object=/firewall/mangle/tunnel-mss-backup
/system/trigger/action add trigger=on-backup-path when=on-activate \
    type=webhook url=https://hooks.example.org/fw body="{identity}: on backup path"
/system/trigger/action add trigger=on-backup-path when=on-clear \
    type=webhook url=https://hooks.example.org/fw body="{identity}: back on primary"
/commit
```

While it's active, the rule shows as enabled, with `enabled by trigger on-backup-path`. It clears 60 seconds after both conditions recover, and the rule returns to `disabled=yes`. There's nothing else to configure.

**Watching the outcome is often better than watching the causes.** One condition can say what actually matters:

```text
/system/trigger/condition add trigger=on-backup-path \
    object=/ip/route dst-address=0.0.0.0/0 via-interface=!wan0
```

The condition is true while none of the active default route's next hops is `wan0`, and also while there is no default route at all. Without the `!` it is true while `wan0` is any next hop, so on a route that spreads over `wan0` and `wan1` both `via-interface=wan0` and `via-interface=wan1` are true, and the negated forms false. Its `test` action shows the interface of every next hop it read, separated by commas, or `absent`. Lab tests move a default route between two interfaces, and spread one over two, on both families and check every form against what `ip` says, including a hop leaving the route.

**Limits of this example.** MSS only affects TCP, and only new connections. Connections already open keep their MSS until they end, and non-TCP traffic such as QUIC isn't covered. If the MSS flip proves too limited, a future `set` action could change the tunnel's MTU instead, which is a live change here. That's listed as Later.

## How it fits the rest of the system

| Question | Answer |
|---|---|
| Does a trigger need a commit? | Creating or editing one does. When it fires, it doesn't. |
| Does firing appear in commit history? | No. It's in the audit log and the `trigger` log topic. |
| What about rollback and safe mode? | A trigger's firing state isn't part of a commit, so it's unaffected, like other managed state. Rolling back a trigger's definition changes what it does from then on, and it re-evaluates immediately. |
| What does it change? | The object's effective `disabled` value, through the [managed layer](03-config-and-commit.md#the-managed-layer). Config keeps what you set. Removing the trigger returns the object to its config value. |
| What gets disturbed? | Only that object. A mangle row changes in one atomic firewall transaction, with no effect on tunnels or connections. |
| After a reboot? | Conditions are unknown at first, as interfaces and sessions are still starting. `boot-grace`, 60 seconds by default, holds off the trigger, and it then evaluates normally. One-shot actions don't fire for a state that was already true at boot, apart from `on-activate` with `fire-at-boot=yes`. |
| Can I edit the object while a trigger holds it? | Yes, your edit goes to config, and takes effect once the trigger clears. The preview says so. |
| On an HA pair? | Each box evaluates its own triggers. `log` and `alarm` actions fire on any box, as they are local. `webhook`, `kill-connections` and `addon-event` fire only on the active box, except that a box that read active within the last 10 seconds still sends its webhook for a change, so the event behind a failover is not lost. An action a standby does not run says `skipped: this box is standby` in its status (A-3158, A-3274). Triggers' managed values are `local`, always: they never replicate, so a trigger holding a rule disabled on the standby can't reach the active. The managed layer's runtime stream carries addon state only, by its manifest's policy |

## Safety

| Risk | Protection |
|---|---|
| A trigger disabling what it watches, causing a loop | A direct or indirect cycle between a trigger's objects and conditions is a commit error |
| Flapping | `activate-after` and `clear-after`, plus `max-changes-per-hour`, default 20. Going over it holds the trigger in its current state and raises an alarm |
| Two triggers holding one object in opposite states | A commit error if both can be seen in advance. Otherwise, `disable` wins, and it's flagged in status |
| A trigger opening the firewall | Enabling an `accept` rule is allowed, but gets a commit warning naming the rule and the condition |
| Self-lockout | The lockout check at commit also covers the states triggers could put the box in |
| Webhook secrets | Tokens are in the secret store, and never appear in logs or status |
| Webhook sent during an outage | It can't get out while the WAN is down, so deliveries queue, with retries, for `retry-for`, one hour by default. The message carries the time of the event. |
| Webhook to an internal target | Sent by an unprivileged process, and subject to `self -> <zone>` rules like anything else |

## Debugging

- `/system/trigger print status` shows each trigger's state, since when, and which condition is responsible.
- Every firing goes to the `trigger` log topic, including the reason and each action's result.
- `/system/trigger test name=<trigger>` evaluates it and shows what would happen, without doing anything.
- `/system/trigger fire name=<trigger> action=<id>` sends one action for real, to check a webhook.
- The object's own window shows when a trigger is holding its state.

# Typed status

Design for one of the five changes that made the backend ready for M8. [README.md](README.md) lists them.

Owner's answers: A-3493 (type status before M8, change the values now, the CLI formats from the type), A-3494 (sub-tables held as text stay text, the few the first windows need become views). Design decisions: A-3462, A-3463, A-3464.

## What is wrong today

Of 2,543 status fields, 1,243 are `string`, 817 `int` (9 with a unit), 330 `list<string>`, 116 `bool`, 24 `enum`. No status field is a time, a length of time, a rate or an address. `uptime` is sent three ways. 44 of 49 `state` fields are free strings. A generated window can't format, sort or colour any of it. Nothing checks what a subsystem reports against what the schema declares. Counts are from a throwaway dump of `Registry().Meta()` at `a683236a`, repeated for this design (per-area counts are in [Chunks](#chunks)).

## The vocabulary (A-3462)

Status keeps using `schema.Type`, so `StatusField` and `StatusMeta` in `internal/schema/object.go` do not change: a unit or a tone list travels in the type's `TypeMeta`. Every status type is one of the kinds below. Config types are not changed by this change (renames are the renames change).

| Kind | Constructor (new, in `internal/schema/statustypes.go`) | JSON value | `TypeMeta` | Use for |
|---|---|---|---|---|
| `gauge` | `Gauge(unit)`, `.Places(n)` for decimals | integer, or a number with at most `n` fraction digits | `kind`, `unit`, `places` | a current amount: memory in use, sessions now, a rate, a temperature |
| `counter` | `Counter(unit)` | integer, 0 or more | `kind`, `unit` | a running total since a reset: rx-bytes, packets, drops, errors. The UI may derive a rate from two reads |
| `timespan` | `Timespan(unit)`; `OrUnlimited(t)` where the backend can say "no end" | integer in `unit`, or the word `unlimited` | `kind`, `unit` (`s` or `ms`), `values: ["unlimited"]` when allowed | uptime, age, time left, a lifetime, an interval |
| `time` | `Time` | RFC 3339 in UTC with `Z`, whole seconds (`2026-11-24T10:00:00Z`); milliseconds (`.123Z`) only where declared `TimeMillis` | `kind`, `precision` | when something happened or will |
| `state` | `State(StateValue{"running", ToneOK}, ...)` | one of the declared words | `kind: "state"`, `states: [{"value","tone"}]` | `state`, `status`, any field whose value is one of a known set of words |
| `ip`, `prefix`, `mac` | existing `IP`, `LinkIP`, `Prefix`, `InterfaceAddress`, `MAC` | canonical text (RFC 5952 for IPv6) | as today | one address, prefix or hardware address |
| `bool` | existing `Bool` | `true` or `false` | as today | a yes/no reading |
| `enum` | existing `Enum` | one word | as today | a config value echoed into status (the effective mode, for example) |
| `string` | existing `String`, `Text` | text | as today | names, descriptions, messages, anything with no better kind |
| `list<...>` | existing `List` of any kind above | array | as today | addresses of an interface, names of members |

**Units** are a closed list in `statustypes.go`, `StatusUnits`: `bytes`, `bits`, `packets`, `bit/s`, `byte/s`, `packet/s`, `s`, `ms`, `us`, `percent`, `count`, `celsius`, `rpm`, `volt`, `watt`, `hz`. A new unit is a reviewed change to that list. `count` is for a number of things (sessions, entries, routes).

**Tones** (`ToneOK`, `ToneInfo`, `ToneWarning`, `ToneError`, `ToneOff`, `ToneUnknown`) say how the UI colours a state value: `off` for a row that is turned off on purpose (`disabled`), `unknown` for "can't be read". Each value of every `State` has exactly one tone.

**Absence.** A typed value that is not known or does not apply is left out of the status map. It is never `""`, `0` standing for "none", or `"-"`. A `string` field may still be `""` where empty is a real value. The same holds when a field's source can't be read: the field is absent, not a sentinel (A-1697: a field is there when the box can read it).

**What is not a status type.** A value that the subsystem sends as JSON `null` is a fault (see [The check](#the-check)). Floats are only allowed on a `gauge` with `Places`.

### The existing `IntType.Unit`

`schema.Int(...).In(unit)` stays for config. A status field declared with a bare `schema.Int` is converted to `Gauge` or `Counter`; the nine status ints with a unit today are converted too. After the last chunk no status field has kind `int`, `size` or `rate` (the test in [Tests](#tests) holds it).

### Watchable fields (A-3463)

A trigger condition compares a watchable status field's value as text (`internal/trigger/eval.go`, `number`), and `above`/`below` take a number or a duration that `internal/recon/trigger/trigger.go` (`num`) turns into seconds. So:

- a watchable `timespan` is declared in seconds, never `ms`;
- a `time` field is never watchable (a condition against a wall-clock time is the "wall-clock time still decides" shared cause of pass 7);
- a watchable `bool` is read by the evaluator's `canon` (yes and true are one value), so `state=yes` keeps matching a field that turns from the text `yes` into `true`;
- a watchable field converted to `state` keeps exactly the words it reports today, so a stored `state=` match stays true. No status word is renamed here.

The test in [Tests](#tests) checks all four against the registry. There is no stored-config migration in this change: a trigger condition names a status field and a value, and both keep their meaning.

## How the CLI formats from the type (A-3463)

`internal/cli/values.go` `valueText(t TypeMeta, v any)` gains a case per kind. The CLI is the only reader of status today (the API is not public yet), so it is the only reader to change.

| Kind | CLI text | Example |
|---|---|---|
| `counter`, `gauge` with `bytes` | binary multiples, three significant figures | `1.21 GiB` |
| `counter`/`gauge` with `bits` | decimal multiples | `890 Mbit` |
| `gauge` with `bit/s`, `byte/s`, `packet/s` | decimal multiples and the unit | `94.2 Mbit/s`, `1.20 kpacket/s` |
| `counter` with `packets` or `count` | the integer, grouped by thousands only in a table cell | `1234567` in `detail`, `1,234,567` in a table |
| `gauge` with `percent`, `celsius`, `rpm`, `volt`, `watt`, `hz` | the number and a short unit | `41 %`, `52.5 °C` (ASCII terminal: `52.5 C`) |
| `timespan` | `schema.FormatDuration`; `unlimited` as is | `4d2h13m` |
| `time` | local time of the box in `detail`, `2026-11-24 10:00:00`; in a table, age if under a day (`3h12m ago`), else the date | |
| `state` | the word; coloured by tone where colour is on | |
| others | as today | |

`print ... json` prints the raw JSON value, unchanged. `where` (`internal/cli/where.go`) compares typed values by number for `gauge`, `counter`, `timespan`, and by instant for `time`, and accepts a duration (`uptime>1d`) or a size (`rx-bytes>10M`) on the right, using `schema.ParseDuration` and the scaled form `schema.Size` already parses. Sorting (`sortRows`, `internal/cli/rows.go`) sorts by the same.

`textInput` is not changed: status is never typed in.

## Which values change on the wire

These change form for any client. All are listed in the results note and in the API section of `docs/spec/03-config-and-commit.md` (one paragraph: "status values are typed; see the schema").

| Was | Becomes |
|---|---|
| `uptime` as `"4d2h"` (container, addon, resource, PPP), `"since <time>"` (BIRD, BGP session), int seconds (DNS, both DHCP servers) | `timespan` in seconds on all ten |
| any `*-at`, `last-*`, `since`, `expires`, `started` string | `time`; "never" is absent |
| `"yes"`/`"no"` strings (`smt-active`, `module-lock-active`, `module-lock-next-boot` and the others the classifier finds) | `bool` |
| rates as bare ints (`/interface rx-rate`, connection `orig-rate`, 143 in all) | `gauge` `bit/s` or `packet/s` as the help says |
| byte counts as ints or strings (`/container memory-current`, `/container/image size`, 106 in all) | `counter` or `gauge` `bytes` |
| address strings (134) | `ip`, `prefix` or `list<ip>` |
| free-string `state`/`status` (44 + 12) | `state` with the words the producer can emit, found by reading the producer (each chunk lists them in the commit message) |

A value whose text form held more than the type can (`"since 2026-11-24 10:00:00 (4d ago)"`) is split: the time goes in its field, and nothing else is kept unless it is information of its own, which then gets its own field.

## Sub-tables held as text (A-3494)

About 134 `list<string>` status fields hold a sub-table as lines of text ("each one's name, host end and addresses"). They stay `list<string>` and the UI shows them in a monospace box. Each gets `TextTable` (a `schema.List` with `Kind` still `list` and `TypeMeta.Format: "lines"`), so the UI knows to show lines, not chips. Converted to views in this change, because the first windows use them:

| Field | Becomes |
|---|---|
| `/interface/bond` member lines (the `slaves`/members status) | view `/interface/bond/member`: `bond`, `interface`, `state`, `link-failures` (`counter count`), `aggregator-id` |
| `/interface/bridge` port lines, if any are text | already `/interface/bridge/port`: nothing to do if it has status of its own; else its status |
| `/routing/bgp/session` routes-per-family lines | view `/routing/bgp/session/family`: `session`, `family`, `received`, `accepted`, `filtered`, `exported` (`gauge count`) |
| `/container/network attached` | view `/container/network/attachment`: `network`, `container`, `host-end`, `addresses` (`list<prefix>`) |

The coder confirms each of these four by reading the field's help and producer before converting. A field the coder finds is not a sub-table (one value per line, no columns) is a `list` of the right kind instead, not a view. A view is a `View: true` object in the same schema package, with a `recon.ViewSource` in the same subsystem that already produces the text, built from the same read. Each new view follows the paging contract of [actions-jobs.md](actions-jobs.md#5-paging-sorting-totals-a-3477) once that merges; until then it answers `{"rows": [...]}` like every view.

Every other sub-table field is marked `TextTable` and left for M8's windows.

## Type description (A-3464)

`TypeMeta` (`internal/schema/types.go`) gains, all `omitempty`:

| Field | From | Note |
|---|---|---|
| `rule` | `StringType.Rule` | the sentence that says what a pattern means (470 fields) |
| `example` | `Type.Example()` | the field's placeholder in a form, as canonical text |
| `suggest` | new `StringType.Suggest` (`{"path": "/interface", "field": "name"}`) | where a form offers choices from; set on the 122 fields that use `schema.IfName` (set once on `IfName` itself) and on the other name-pointer fields the coder finds by the pattern list below |
| `places`, `states`, `precision`, `format` | the status kinds above | |
| `untrusted` | `FromNetwork(t)` (below) | |

`Example()` errors and secrets: a secret's example is already a placeholder reference; `SecretText` arguments get no example.

`NATTargetType.Kind()` and its `Meta` say `addr-match` (`types.go:1052`, `:1084`). It gets its own kind, `nat-target`, and the CLI's `isAddressType` lists it.

`KeepDefault` served as `keep-default` in `FieldMeta` is the other half, and is done by the UI-state change, which owns `object.go` (where `fieldMeta` is). This change does not edit `object.go`.

`suggest` targets, beyond `IfName`: fields named `zone`, `*-zone`, `alias`, `*-alias`, `src-alias`, `dst-alias`, `mark`, `*-mark`, `pool`, `*-pool`, `table`, `routing-table`, `certificate`, `*-certificate`, `peer` (where a peer's name), `template`, `filter`, `*-filter`, `prefix-list`, `community-list`, `as-path-list`, `service-list`, `class`, `option`. The coder checks each against its object (the target's path and key field). A field that is already a `Ref` needs none. `shown` for `list<ref>` fields and from the candidate (the other half) is in `internal/api/api.go` `encodeEffective`, which the actions change owns: that half is done there (see [actions-jobs.md](actions-jobs.md#7-small-api-fixes)).

Config ints with no unit (601 of 714, 102 named like a quantity): each of the 102 gets `.In(unit)` with a unit from the same `StatusUnits` list; the other 499 are counts, ids, ports, priorities, numbers that take no unit, and are left. The 102 are found by the same name patterns as status (`*-timeout`, `*-interval`, `*-rate*`, `*-size`, `*-bytes`, `*-limit` where a rate, `*-time`) and confirmed against their help ("in seconds"). This is a change to config field declarations: see README on the collision with the renames change.

Help for enum values (193 enums do not name every value): not in this change. It is help text in every object package and belongs to M8's windows; recorded as owed in the results note.

## Untrusted text (A-3464)

`schema.FromNetwork(t Type) Type` wraps a status type and sets `untrusted: true` in its `TypeMeta`. It marks a value whose text came from outside the box: a neighbour, a DHCP client, a PPP server, a container, a feed, a peer's description. Fields to mark (the coder confirms each against its producer): every status field of `/system/lldp/neighbor`, the DHCP lease views' `hostname`, `client-id` and `vendor-class`, `/firewall/port-map/entry description`, `/container health-last-output`, PPP `reply-message` and the concentrator's name, BGP `peer-description`/`remote-*` text, the DNS blocklist's feed errors, the log view's `message` and `fields`. The rule for the web UI goes into `docs/spec/06-webui.md` "Security" (this design branch has written it): one component renders any text, which strips bidirectional controls and zero-width characters from `untrusted` values and shows them escaped; no link is built from a status value unless the field's type is a URL the schema marks safe; a CSV export prefixes a cell starting with `=`, `+`, `-`, `@`, tab or CR with `'`.

The core does not clean the text: the API sends what was received (the kernel's truth), marked.

## The check

`schema.CheckStatusValue(t Type, v any) error` in `statustypes.go`: does this JSON-shaped value fit this declared type (kind, unit irrelevant, `state` value in its list, `time` parses, `ip` canonical, list elements).

`internal/commit/view.go` `RowStatus` and `StatusRows` call it on every value a subsystem returned before handing the map back. A value that does not fit is removed from the map, its field name is added to the row's `status-faults` list (a new key next to `status`, `[]string`), and the core logs it at error once per path and field for the life of the process. So a producer's mistake is visible to the client and in the log, never silent, and never reaches a browser as a wrong kind. An unknown key (a field the schema doesn't declare) is handled the same way.

Cost: one type switch per value; a `?view=status` of 300 interfaces with 40 fields is 12,000 checks, well under a millisecond. Measure it with `internal/api/statuslist_measure_test.go`'s harness and write the number in the results note.

## Chunks

The work is 2,543 fields in 16 schema packages and their producers in `internal/recon/*`. It goes in chunks, each one commit (or a few), each leaving every test green. The ratchet is a test in `internal/schema/all`, `TestStatusTyped`, with an allowlist file `internal/schema/all/untyped_status.go`: `var untypedStatus = map[string]bool{"/interface/bond rx-bytes": true, ...}` generated once in chunk 1 by the same dump. The test fails on a status field of kind `int`, `size`, `rate`, or a `string` named like a time, length, rate, byte count, address or state (the name patterns below) that is **not** on the list, and on a list entry that no longer needs to be there (the list only shrinks). The last chunk deletes the file.

| Chunk | Scope (schema package and its producers) | Status fields | What else |
|---|---|---|---|
| 1 | `statustypes.go`, `TypeMeta` additions, `CheckStatusValue`, `view.go` check, CLI formatting and `where`, the trigger rules test, the ratchet; then `/interface` (base), `/firewall/connection`, `/system/resource`, `/system/user` and `/system/user/session` | about 142 | the spec's first windows; generates the allowlist |
| 2 | `internal/schema/iface` (every `/interface/*` but PPP) | about 587 | most are one shared counter list: convert the shared helper once |
| 3 | `internal/schema/ppp` | about 153 | the PPP clients' `uptime` and session times |
| 4 | `internal/schema/firewall` (rest), `internal/schema/qos` | about 297 | |
| 5 | `dhcp`, `dhcpsrv`, `nd`, `ipcfg`, `dns` | about 448 | lease times, addresses; the lease views get `FromNetwork` |
| 6 | `internal/schema/routing` | about 276 | BGP and BIRD `uptime`; the BGP family view |
| 7 | `internal/schema/system` (rest) and `/log` | about 370 | certificates' times, update's states |
| 8 | `container`, `ha`, `services`, `platform` | about 281 | the container network view |
| 9 | `internal/schema/tool`; the type description fields (`rule`, `example`, `suggest`, `nat-target`); the 102 config units; delete the allowlist | about 104 | |

Per chunk, mechanically:

1. Run the dump test (`TestStatusTyped -v` prints the package's unconverted fields with their help).
2. Classify each field by name, then confirm by its help and its producer: `*-bytes`, `bytes`, `size`, `*-size`, `memory-*` to bytes (counter if it only grows); `*-packets`, `*-errors`, `*-drops`, `*-hits` to `counter packets` or `counter count`; `*-rate` to `gauge bit/s` or `packet/s` by help; `*-at`, `last-*` (a time), `since`, `expires`, `started`, `created` to `time`; `uptime`, `age`, `*-age`, `*-for`, `*-left`, `*-remaining`, `duration`, `*-lifetime` to `timespan s`; `*-address`, `address`, `gateway`, `*-gateway`, `*-ip`, `next-hop`, `*-prefix` to `ip`/`prefix`/lists of them; `state`, `status`, `*-state` to `State`; a string whose help says "yes or no" to `bool`; `count`, `*-count`, `entries`, `sessions`, `routes` to `gauge count`.
3. Change the producer in `internal/recon/<subsystem>` to emit the typed value (an `int64` count, `time.Time.UTC().Format(time.RFC3339)`, a `netip` value's `String()`, a `bool`), and stop emitting `""` for "none".
4. Add or extend the subsystem's status unit test so it runs the producer (its fake or test backend) and calls `CheckStatusValue` on each value: this is the test on the product path. A package with no unit-testable producer says so in the chunk's commit message and is covered by the lab check below.
5. Remove the fields from the allowlist, regenerate the docs reference (`go -C <worktree> run ./cmd/fw-docgen`), run `go test ./internal/...`.

A field the coder cannot classify by these rules stays `string` and goes in the results note's list with the reason. It is not removed from the allowlist in the wrong kind.

## Tests

All named here are new unless marked.

- `internal/schema/statustypes_test.go`: each kind's `Meta`, `CheckStatusValue` accepting the right and refusing the wrong (a string for a counter, `""` for a time, `"2001:DB8::1"` uncanonical, a state word not in the list, `null`, a float on a gauge with no `Places`). Positive control: each kind's own example passes.
- `internal/schema/all/statustyped_test.go`, `TestStatusTyped`: the ratchet above; `TestStatusUnitsClosed`: every unit used is in `StatusUnits`; `TestWatchableTypes`: the four rules of A-3463; `TestStateTones`: every state value has one tone.
- `internal/commit/view_statuscheck_test.go`: a fake subsystem that returns one good and one wrong-kind value; the answer has the good one, `status-faults` names the other, and the log has one line for two reads (positive control: a fully good row has no `status-faults` key).
- `internal/cli/values_test.go` (extend): each kind's text, including `unlimited`, a time in a table under and over a day, `bit/s` scaling. `internal/cli/where_*_test.go` (extend): `uptime>1d`, `rx-bytes>10M`, `last-change<1h` (meaning "within the last hour"), each with a row that should not match.
- `internal/trigger` (extend `trigger_test.go`): a condition `above=5m` on a watchable timespan reported as `300`/`301` seconds is false/true; `state=yes` on a field now `true` is true.
- Per chunk: the subsystem status tests of step 4. IPv6: every chunk that converts address fields has at least one IPv6 value in its test (link-local with zone where the field is `LinkIP`), and the canonical-form check refuses an uncanonical one.
- Lab, once, at the end (`test/net/status_types_linux_test.go`, new): on one net VM with an IPv4 and an IPv6 address on each LAN, a PPPoE client up against the peer VM, a BGP session, a DHCP lease of each family and a container running: `GET /rest/<path>?view=status` (and every view's rows) for every path in the registry, and `CheckStatusValue` on every value; the test fails on any `status-faults` key. Control: the same run against the fake-free test harness with one producer forced wrong reports exactly that field.

Break checks (`test/lab/mutate.pl`, listed in the results note): drop the `view.go` check (the commit test fails); make `CheckStatusValue` accept any string for `time` (the statustypes test fails); add an untyped status field to a package (the ratchet fails); declare a watchable timespan in `ms` (`TestWatchableTypes` fails).

## Not in this change

Renaming any status field or status word. The status of the 18 non-view objects with none is the renames change' catalogue pass. Graph history (A-1755) is M8's.

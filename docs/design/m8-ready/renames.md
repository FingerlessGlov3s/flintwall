# Renames before M8

Design for one of the five changes that made the backend ready for M8. [README.md](README.md) lists them.

Owner's answer: A-3495 (every rename is done before M8, with migrations: one word for "no limit"; `enabled` or `disabled` but not both; two-value enums as yes/no). Design decisions: A-3465 (the vocabulary and the full list below), A-3466 (the migration). Parked: the negative booleans (M8-NEG-1) and the `Later` rows the UI spec leans on (M8-LATER-1).

Every rename below was found by a throwaway dump of `Registry().Meta()` (every config field and action argument; status is not renamed here). The coder repeats the dump at the base and stops to say so in the results note if anything new has appeared.

## The vocabulary (A-3465)

1. **Two words in or-types, by meaning.** `unlimited` for "no bound": no maximum, no timeout, a lifetime that never ends, a key that never expires. `none` for "nothing": not set, not sent, the feature not used. The old words `forever`, `infinite`, `infinity`, `never`, `off`, `disabled`, `null` go, and `none` where it meant "no bound" becomes `unlimited`. A field that needs both meanings (the DHCP servers' `min-lease-time`: none is "no minimum of its own", infinite is a value) has both words.
2. **Switch words in enums are `yes` and `no`.** `on`/`enabled` become `yes`, `off`/`disabled` become `no`, where the word is the state of a switch, including a switch that has extra modes (`auto|yes|no`, `no|strict|loose`). Where the enum chooses among named things (a provider, an algorithm, an edition, a protocol, a channel), the word for "none of them" is `none`. Verbs stay verbs: the trigger action `type` (`enable`, `disable`) and BGP's `*-limit-action` (`disable`) are actions, not states.
3. **An enum whose values are then exactly `yes` and `no` is a `bool`.**
4. **`disabled`, not `enabled`.** Every collection already has the uniform `disabled`. The nine singletons with `enabled` get `disabled` instead, its value and default inverted. The CLI's `enable` and `disable` commands then work on any object with a `disabled` field, singletons too. The one collection with both (`/system/backup/target`) keeps `disabled` for "the row is off" and its `enabled`, which means "push backups to it" (a target that's off for pushing is still listed and can be restored from), becomes `push`.
5. **Negative booleans are not renamed** (`no-dad`, `disable-ipv6`, `dont-fragment`, `never-send` and the others listed in M8-NEG-1). The owner's answer named three kinds of rename and not these; most are the kernel's or the daemon's own term. Parked as M8-NEG-1 with the recommendation to keep them.
6. **No aliases for config.** The old words are refused after the migration, as the product has no released configs or scripts to keep working. The exception is personal rows (below), which are not config and are not migrated by the schema migration.

## The list

### `enabled` (A-3465 rule 4)

| Object | Was | Becomes | Default was | Default becomes |
|---|---|---|---|---|
| `/container/settings` | `enabled` | `disabled` | `no` | `yes` |
| `/ip/dns` | `enabled` | `disabled` | `yes` | `no` |
| `/system/ha` | `enabled` | `disabled` | `no` | `yes` |
| `/system/ntp/client` | `enabled` | `disabled` | `yes` | `no` |
| `/system/ntp/server` | `enabled` | `disabled` | `no` | `yes` |
| `/system/service/api` | `enabled` | `disabled` | `no` | `yes` |
| `/system/service/ssh` | `enabled` | `disabled` | `yes` | `no` |
| `/system/service/web` | `enabled` | `disabled` | `yes` | `no` |
| `/system/snmp` | `enabled` | `disabled` | `no` | `yes` |
| `/system/backup/target` | `enabled` | `push` | `yes` | `yes` |

Each new `disabled` is declared in its object (singletons get no uniform fields) in group `General`, help "Keep the configuration, but don't run it." plus the object's own sentence from the old help, reworded for the inverted sense.

### Or-type words (A-3465 rule 1)

| Object | Field | Was | Becomes |
|---|---|---|---|
| `/firewall/nat` | `proxy-ndp-hold` | `forever` | `unlimited` |
| `/interface/gre`, `/interface/ipip`, `/interface/sit`, `/interface/wireguard` | `fwmark` | `off` | `none` |
| `/interface/gre`, `/interface/ipip`, `/interface/l2tp-client`, `/interface/pppoe-client`, `/interface/sit`, `/interface/vxlan`, `/interface/wireguard` | `mss-clamp` | `off` (with `pmtu`) | `none` (with `pmtu`) |
| `/interface/l2tp-client` | `hello-interval`, `reconnect-at` | `off` | `none` |
| `/interface/l2tp-client`, `/interface/pppoe-client` | `mrru`, `keepalive-timeout` | `disabled` | `none` |
| `/interface/l2tp-client`, `/interface/pppoe-client` | `max-session-time`, `idle-timeout` | `off` | `unlimited` |
| `/interface/pppoe-client` | `reconnect-at` | `off` | `none` |
| `/ip/address` | `preferred-lifetime`, `valid-lifetime` | `forever` | `unlimited` |
| `/ip/dhcp-server` | `lease-time` | `infinite` | `unlimited` |
| `/ip/dhcp-server` | `min-lease-time`, `max-lease-time` | `none`, `infinite` | `none`, `unlimited` |
| `/ip/dhcp-server` | `cache-max-age`, `lease-max` | `none` | `unlimited` |
| `/ip/dhcp-server/class`, `/ipv6/dhcp-server/class` | `lease-time`, `min-lease-time`, `max-lease-time` | `infinite` | `unlimited` |
| `/ip/dhcp-server/class`, `/ipv6/dhcp-server/class` | `packet-rate-limit`, `lease-limit` | `none` | `unlimited` |
| `/ip/dhcp-server/lease` | `lease-time` | `infinite` | `unlimited` |
| `/ip/dhcp-server/network` | `lease-max`, `dns-ttl-max` | `none` | `unlimited` |
| `/ip/dhcp-server/settings`, `/ipv6/dhcp-server/settings` | `reclaim-interval`, `flush-reclaimed-interval`, `lfc-interval` | `off` | `none` |
| `/ip/dhcp-server/settings` | `other-server-probe` | `off` | `none` |
| `/ip/neighbor` | `mac-address` | `null` | `none` |
| `/ipv6/dhcp-server` | `preferred-lifetime`, `valid-lifetime` | `infinite` | `unlimited` |
| `/ipv6/dhcp-server` | `min-`/`max-preferred-lifetime`, `min-`/`max-valid-lifetime` | `none`, `infinite` | `none`, `unlimited` |
| `/ipv6/dhcp-server` | `cache-max-age`, `lease-max`, `delegation-max` | `none` | `unlimited` |
| `/ipv6/dhcp-server/class` | `preferred-lifetime` | `infinite` | `unlimited` |
| `/ipv6/nd` | `dns-lifetime`, `dnssl-lifetime`, `route-lifetime` | `infinity` | `unlimited` |
| `/ipv6/nd/prefix` | `valid-lifetime`, `preferred-lifetime` | `infinity` | `unlimited` |
| `/system/console`, `/system/shell` | `idle-timeout` | `none` | `unlimited` |
| `/system/ha/sync` | `netlink-overrun-resync` | `off` | `none` |
| `/system/health/settings` | `memory-warn` | `off` | `none` |
| `/system/health/settings` | `drift-alarm-after` | `never` | `none` |
| `/system/service/ssh` | `per-source-max-startups` | `none` | `unlimited` |
| `/system/update` | `download-rate` | `none` | `unlimited` |
| `/system/user/root-key`, `/system/user/ssh-key` | `expires` | `never` | `unlimited` |
| `/tool/bandwidth-server` action `run` | `max-run` | `none` | `unlimited` |

Unchanged, already right: `none` meaning nothing on `/interface/gre key`, `/interface/pppoe-client vlan-priority`, the relays' `remote-id`/`subscriber-id`, `next-server`, `mtu`, `ipv6-only-preferred`, `offer-lifetime`, `hold-reclaimed-time` (none removes at once), `/ipv6/dhcp-server delegate-pool`, the options' `vendor-id`, `/system/logging/audit forward-action`, `/system/update skip`/`hold-below`; `unlimited` on `/interface/bridge max-learned-entries` and `/queue/shaper bandwidth`. Every other or-word (`auto`, `default`, `inherit`, `local`, `main`, `pmtu`, `server`, `self` and the rest) is a value, not one of these words.

### Enums with switch words (A-3465 rules 2 and 3)

To `bool`:

| Object | Field | Was | Becomes |
|---|---|---|---|
| `/firewall/policy` | `offload` | `on\|off`, default `off` | `bool`, default `no` |
| `/firewall/settings` | `connection-log` | `off\|on`, default `on` | `bool`, default `yes` |
| `/system/settings` | `smt` | `on\|off`, default `on` | `bool`, default `yes` |
| `/system/settings` | `module-lock` | `yes\|no`, default `yes` | `bool`, default `yes` |

Words changed, still an enum:

| Object | Field | Was | Becomes |
|---|---|---|---|
| `/container/mount` | `compression` | `inherit\|off\|lz4\|zstd` | `inherit\|none\|lz4\|zstd` |
| `/firewall/conntrack` | `events` | `off\|on\|auto` | `no\|yes\|auto` |
| `/firewall/conntrack` | `log-invalid` | `off\|1\|6\|17\|41\|136\|255` | `none\|1\|6\|...` |
| `/firewall/ip-database` | `provider` | `off\|maxmind\|file` | `none\|maxmind\|file` |
| `/firewall/ip-database` | `asn-edition` | `GeoLite2-ASN\|off` | `GeoLite2-ASN\|none` |
| `/firewall/ip-database` | `city-edition` | `off\|GeoLite2-City\|GeoIP2-City` | `none\|...` |
| `/firewall/nat` | `hairpin` | `off\|auto` | `no\|auto` |
| `/firewall/settings` | `flow-offload` | `off\|software\|hardware-if-available` | `no\|software\|hardware-if-available` |
| `/firewall/zone` | `rpf` | `off\|strict\|loose` | `no\|strict\|loose` (as `/ip/settings rp-filter` already is) |
| `/interface/bond`, `/interface/bridge`, `/interface/ethernet`, `/interface/usb-tether`, `/interface/veth`, `/interface/vlan` | `arp` | `disabled\|enabled\|proxy-arp\|local-proxy-arp` | `no\|yes\|proxy-arp\|local-proxy-arp` |
| `/interface/bridge`, `/interface/bridge/port` | `multicast-router` | `disabled\|temporary-query\|permanent` | `no\|temporary-query\|permanent` |
| `/interface/ethernet` | `rx-flow-control`, `tx-flow-control` | `on\|off\|auto\|driver` | `yes\|no\|auto\|driver` |
| `/interface/ethernet` | `gro`, `gso`, `tso`, `lro`, `rx-checksum`, `tx-checksum`, `rx-vlan`, `tx-vlan`, `sg`, `rx-hash`, `ntuple`, `eee`, `eee-tx-lpi` | `on\|off\|driver` | `yes\|no\|driver` |
| `/interface/ethernet` | `mdix` | `auto\|on\|off` | `auto\|yes\|no` |
| `/interface/ethernet` | `fec-mode` | `auto\|off\|rs\|baser\|llrs` | `auto\|none\|rs\|baser\|llrs` |
| `/interface/veth` | `gro`, `gro-list`, `udp-gro-forwarding`, `gso`, `tso`, `sg`, `rx-checksum`, `tx-checksum`, `rx-vlan`, `tx-vlan` | `on\|off\|driver` | `yes\|no\|driver` |
| `/interface/wireguard/peer` | `endpoint-refresh` | `stale\|always\|off` | `stale\|always\|no` |
| `/ip/dhcp-client` | `fqdn` | `disable\|none\|ptr\|both` | `no\|none\|ptr\|both` (help says: no sends no FQDN option; none sends it and asks for no updates) |
| `/ip/settings` | `no-pmtu-disc` | `off\|mode-1\|mode-2\|mode-3` | `no\|mode-1\|mode-2\|mode-3` |
| `/ip/settings` | `tcp-timestamps` | `disabled\|random-offset\|enabled` | `no\|random-offset\|yes` |
| `/ip/settings` | `tcp-mtu-probing` | `off\|on-black-hole\|always` | `no\|on-black-hole\|always` |
| `/ip/settings/interface` | `use-tempaddr` | `off\|on\|prefer` | `no\|yes\|prefer` |
| `/system/console` | `sysrq` | `off\|safe\|all` | `no\|safe\|all` |
| `/system/ha/sync` | `expectation-sync` | `auto\|on\|off` | `auto\|yes\|no` |
| `/system/lldp` | `mode` | `disabled\|rx-only\|tx-only\|tx-and-rx` | `no\|rx-only\|tx-only\|tx-and-rx` |
| `/system/lldp/settings` | `default-mode` | as `mode` | as `mode` |
| `/system/update` | `channel` | `stable\|testing\|off` | `stable\|testing\|none` |
| `/system/user/preferences` | `color`, `unicode` | `auto\|on\|off` | `auto\|yes\|no` (personal: see below) |

Kept: the trigger action's `type`, BGP's `input-limit-action`, `receive-limit-action`, `export-limit-action` (verbs); every enum already in `yes`/`no` (`use-peer-dns`, `track`, `advertise`, the BGP and OSPF `auto|yes|no` fields and the rest of the dump's list); `root-login` (`no|key`); `nssa-translator` (`candidate|yes`); `dont-fragment` on `/interface/sit` (`no|inherit`).

Status words (`disabled` as a state of a DHCP client or a token, `off` as an audit forward state) are not renamed: they are states, and the typed-status change declares them as they are.

## The migration (A-3466)

`internal/schema/version.go`: `Version = 3`, `Migrations` gains `{From: 2, Apply: migrateV3}`. `internal/schema/migrate_v3.go` (new) is driven by one table, `internal/schema/renames_v3.go`:

```go
// A rename of schema version 3 (A-3465).
type rename struct {
	Path, Field string            // Field is the old name
	To          string            // the new name; empty is the same
	Invert      bool              // a bool whose sense flips (enabled to disabled)
	Words       map[string]string // old stored word to new word
	ToBool      map[string]bool   // an enum that becomes a bool: stored word to value
	Arg         string            // an action argument: not stored, so not migrated; listed for the code test
}
var renamesV3 = []rename{ ... }
```

`migrateV3` walks the table with the v2 helpers (`migrateRows`): a stored `enabled` becomes `disabled` with the inverse value and is deleted; an absent one stays absent (the new default is the old default inverted, so the meaning holds); a stored word is mapped; a stored enum word becomes `true`/`false`; `enabled` on a backup target is moved to `push` unchanged. A stored value the table does not know for a field it names is a migration error (fail closed: the config was not one this build's v2 wrote).

Where the migration runs, all already in place and only tested here: boot (the stored config), `/rest/import` of a v2 JSON export and of a v2 text export (the coder checks the text form carries the version and is migrated; if it is not, that is a fault and fixed here), a backup restore of a v2 file (`restore-preview`), and HA: a v3 box refuses a v2 peer's tree as today's version rule says (E-HA-52 the other way is the existing behaviour; no change).

**Personal rows are not config** and the schema migration does not see them. `/system/user/preferences` `color` and `unicode` get `EnumType.Aliases` `{"on": "yes", "off": "no"}`, so a stored or restored old word is read as the new one and saved in the new form on the next write. This is the only alias.

**Words in code.** `When.Is` values naming an old word fail at registry build (loud). String comparisons in Go do not: `TestNoOldWordsInCode` (new, `internal/schema/all`) reads every non-test `.go` file under `internal/` and `cmd/` and fails on a line that holds both `"<field>"` and `"<old word>"` (quoted) for any table entry, and on `Get("enabled")` anywhere. Lines in `migrate_v3.go`, `renames_v3.go` and the test itself are exempt.

## Everything that names the old words

The coder works through, with `git grep` for each field and word:

- the schema declarations (`internal/schema/<pkg>`), their help text (a help that says "off turns it off" says "none turns it off" now), their `Validate` functions and lints;
- the readers in `internal/recon/*`, `internal/compile/*`, `internal/bird/*`, `internal/commit` (`webServiceValue("enabled")`, `WebLogin`'s check, the service checks, the HA and container gates), `cmd/*`;
- the CLI: `internal/cli/commands.go` (`enable`/`disable` allowed on singletons that have `disabled`), `objcmds.go` lines 48-50 (unchanged logic; the help in `help.go`);
- tests under `internal/` and `cmd/`; lab tests and scripts under `test/` (`test/net`, `test/lab`, `test/os`, `test/spikes` where still run); image scripts under `image/` that set config (first boot, the installer's answer file: check `image/fwplatform`);
- docs: every `docs/spec/settings/*.md` row for a renamed field or word (the catalogue test compares type cells), `docs/spec/*.md` examples, `site/content` guides, `sdk/` and `addons/` (an addon's manifest that claims a renamed field);
- the generated reference: `go -C <worktree> run ./cmd/fw-docgen`, committed.

An `enabled=` in a lab script that ran on a box: the lab suites are the check that nothing was missed (see Tests).

## Codes

- A registry of codes, as alarms have: `internal/codes/codes.go` (new), `var All = map[string]Code{...}` with `Severity` (error or warning, from the prefix), a one-line `Summary` and `Doc`, the catalogue file and anchor that explains it. Generated once by a throwaway program from the source and the catalogue; maintained by hand after.
- `TestCodesRegistered` (new, `internal/codes`): every `"E-…"` and `"W-…"` literal in non-test Go under `internal/`, `cmd/`, `addons/` is in `All`, and every entry of `All` is in source (no dead entries). `TestCodesDocumented`: every entry's `Doc` anchor exists in `docs/spec/settings` or `docs/spec`. The 293 codes in source and not in the catalogue get a row in the catalogue file of their area (the `### Validation` section, or a new `### Codes` section where an object has no validation section); the 66 catalogue codes not in source are removed from the catalogue or, if the behaviour exists under another code, corrected to it.
- `docgen` renders one codes page from `All` (it read the codes from the catalogue's markdown, `docgen.LoadCodes`), so the 724 codes missing from the site are there. The API serves the list at `GET /rest/codes` (`[{code, severity, summary, doc}]`, no identity needed, like `/rest/schema`), from a new file `internal/api/codes.go` registered in the seam commit's route table; `/rest/schema`'s shape is not changed.
- Codes with no number (389) keep their names: they are product codes, and renaming them is churn with nothing gained.
- `Problem.Path` may be a route (`/commit`, `/rollback`, `/safe-mode`, a request's URL): say so in `internal/schema/problem.go`'s comment and in `docs/spec/03-config-and-commit.md`'s API section. `validate` in `reservedRoots` is done in the seam commit.

## Catalogue tiers and objects with no status

- The ten `/routing/bgp/ao-key` rows in `docs/spec/settings/routing.md` are tiered `Later` and built: retier them `MVP`. The catalogue test gets a check that fails on a built `Later` row (`internal/schema/catalog`, `CheckWith`), with a positive control row that is `Later` and not built.
- The 18 non-view objects with no status: each gets a line in its catalogue file's `### Status (read-only)`. Nothing to show: `/firewall/simulate`, `/system/note`, `/system/reboot`, `/system/identity`, `/system/user/preferences`, `/tool/firewall-trace`, `/system/snapshot/settings`, `/system/lldp/settings`, `/routing/ospf/auth-key`, `/ip/dns/view-server`, `/firewall/port-map/entry` (shown by the port-map's own status), `/system/health/sensor` (shown by `/system/health/sensor-reading`), `/system/lldp` (shown by `/system/lldp/neighbor` and `/system/lldp/port`) — each line says where its state is shown, or "nothing to show". Status owed, tier `Later`, as rows: `/ip/settings` (the kernel's value of each sysctl beside the config's), `/system/ha` and `/system/ha/sync` (point at `/system/ha/status`; if that object shows all of it, the line says so instead), `/system/trigger/condition` (is it true now), `/routing/rpki/roa` (in the RTR cache now).
- The 264 `Later` rows: the ones the web UI spec uses are listed in M8-LATER-1 for the owner. Nothing is built here.

## Tests

- `internal/schema/migrate_v3_test.go` (new), table-driven from `renamesV3`: for each entry, a v2 row with the old value migrates to the new; a v2 row with the field absent stays absent and its effective value is the same before and after (positive control: the effective value is read, not assumed); an unknown stored word fails the migration. One whole-config case per object package. IPv4 and IPv6: the `/ip/address` lifetimes on an IPv4 and an IPv6 address, `/ipv6/nd` and both DHCP servers.
- `internal/schema/all/renames_test.go` (new): every new word is accepted by its field's type and every old word refused (each refusal with its acceptance beside it); `TestNoOldWordsInCode`.
- `internal/commit` import tests (extend): a v2 JSON export and a v2 text export of a config with every renamed field set import with no change against the same config written in v3 (`/rest/diff` empty).
- `internal/recon/backup` (extend): `restore-preview` of a v2 backup file shows the v3 names.
- CLI: `enable` and `disable` on `/system/service/ssh` stage `disabled=no`/`yes` (`internal/cli/commands_test.go`).
- `internal/codes`: the two tests above, each with a planted unregistered literal in a test fixture as its control.
- Break checks: drop the `Invert` handling (a migration test fails); map `infinite` to `none` (the DHCP migration case fails); remove one entry from `All` (`TestCodesRegistered` fails).
- Lab: the net suites and OS tests 01 to 16 are run on the change (it changes the words every lab script types); they must pass with no new failures beyond the known list. A box updated from a v2 image to a v3 image keeps its config: OS test 15 (`15-update.sh`) with a config that sets a renamed field of each kind and an IPv4 and an IPv6 address on the LAN, run once.

## Not in this change

Status words and status field names; the negative booleans (parked); `interface` against `interfaces` (both are right); help for every enum value (M8's windows).

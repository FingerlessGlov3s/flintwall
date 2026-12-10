# What M8 needs from the backend

This folder holds one design for each of the five changes that made the backend ready for the web UI, and this file: the seam that came first, the rules the tests follow, and what is parked. Decisions A-3461 to A-3480 record the choices; the owner's answers they follow are A-3487 to A-3501. Everything here is built.

| Change | Design | In short |
|---|---|---|
| Sessions | [session-auth.md](session-auth.md) | the half session's 403 (a fault), `GET /rest/session`, a session's address and clock, sessions kept across a planned restart, the terminal, the web sandbox, serving the UI's files |
| Actions | [actions-jobs.md](actions-jobs.md) | actions as data, show-only actions, errors tied to a field, the job object, one download route and the chunked backup upload (a fault), paging |
| UI state | [events-ui-state.md](events-ui-state.md) | the event socket and the heartbeat, the UI's own state, sections and advanced fields, conditions, parents, the OpenAPI document, wording |
| Renames | [renames.md](renames.md) | every rename before M8 with a schema migration, the code registry, the catalogue's tiers |
| Typed status | [typed-status.md](typed-status.md) | typed status in nine chunks, the CLI formatting from the type, the type description, untrusted text |

## The seam commit

One commit made before the five changes, so they could work in separate files. **No behaviour changes**, every test green.

1. **`internal/schema`**
   - Move `Action`, `ActionMeta` and the building of `ActionMeta` (the loop in `Registry.Meta`) to a new `action.go`, as `func actionMetas(o *Object) []ActionMeta`, and add `func checkActions(o *Object) error { return nil }` there, called from `Registry.add` after the secret-text loop.
   - Move `reservedRoots` to a new `reserved.go` and add `codes`, `download`, `events`, `job`, `terminal` and `validate`.
   - Add to `Object`: `Query []Field`, `ViewKey string`, `Sort []string`; to `ObjectMeta`: `Query []FieldMeta` (`query`), `ViewKey` (`view-key`), `Sort` (`sort`), all `omitempty`, filled by `Meta`. Nothing declares them yet.
2. **`internal/api`**
   - A new `routes.go`: `type routeFunc func(s *Server, w http.ResponseWriter, r *http.Request, a commit.Actor, rest []string)`; `var extraRoutes = map[string]routeFunc{}` and `var publicRoutes = map[string]http.HandlerFunc{}`, each filled by `init()` in the file that owns a route. `serve` asks `publicRoutes` where it answers `schema` and `openapi.json` today, and `extraRoutes` before `onObject` in its `default` case; `addonRoute` refuses every root in either map.
   - Split `api.go` by owner, moving code only: `onSession` to `session.go`; `onObject`, `onCollection`, `stripIdentity`, `onRow`, `onRowStatus`, `onStatusRows`, `onMove`, `onAction`, `onViewRow`, `listParams`, `badParam`, `withRevealed`, `encodeRow`, `encodeEffective`, `runningOrEffRow`, `viewConfig`, `onHistory`, `onAudit`, `maxListLimit`, `defaultAuditLimit` to `objects.go`; `writeErr`, `errProblems`, `readObject`, `readStruct`, `problemDoc`, `problemJSON`, `writeProblem` to `errors.go`.
3. Run `go test ./internal/... ./cmd/...` and `go vet`, regenerate nothing (no schema text changes).

Where the changes touch the same files: the schema packages' declaration files (each change edits only its own kind of line), `internal/recon/<subsystem>/*.go` (readers of renamed fields, status producers and action handlers' errors are different functions), `docs/spec/14-decisions.md` (each change records its own ids) and `site/content/reference/`, which is generated: after a rebase run `go run ./cmd/fw-docgen` and commit the result; `fw-docgen -check` is the test.

## Decision ids and product codes

The design decisions are in `docs/spec/14-decisions.md`: A-3461 to A-3480. What each change decided while building took A-3510 to A-3549. New product codes: sessions E-SOURCE-1, E-TERM-1 to -3, alarm `web-sandbox`; actions E-JOB-1 to -3, E-FILE-1, E-PAGE-1, E-BODY-2; UI state E-EVENTS-1 and -2, E-UISTATE-1. The code registry lists them all.

## Tests, controls and lab runs

Each design has its own Tests section with the tests named; these are the rules all five keep.

- **IPv4 and IPv6.** Every test with an address has both; a result that covered only one says so.
- **Each deny has its allow** beside it, in the same test.
- **Break checks** name tests that exist: each design lists its own, run with `test/lab/mutate.pl`.
- **On the product's path:** the status check runs in `view.go`, the action declarations are tested through `RunAction`, the event socket through a real connection.
- **Results** say the commit, what ran, IPv4 and IPv6, controls, break checks and anything not run.

| Change | Lab needs |
|---|---|
| Sessions | one net VM: `TestWebSandbox`; the half-session browser row (headless Edge, both families); the restart row (an addon install with a web session and a staged candidate) |
| Actions | one net VM: the paged route view with 200,000 routes of each family; the 20 MiB and 300 MiB backup round trip on a 4 GiB VM (peak memory); the read-only group row |
| UI state | one net VM: the heartbeat with a no-reset drop rule, both families; `measure-status-poll.sh` on the reference box after the rate-history change; the five-user write timing |
| Renames | the net suites and OS tests 01 to 16 (every word a lab script types); OS test 15 updating a v2 config to v3 once |
| Typed status | one net VM with a PPPoE client against the peer VM, a BGP session, DHCP leases of both families and a container: `test/net/status_types_linux_test.go` over every path |

## Parked

Parked as open questions, neither blocks the work:

- **M8-NEG-1**: rename the negative booleans (`no-dad`, `disable-ipv6` and the rest)? Recommendation: no.
- **M8-LATER-1**: which `Later` catalogue rows the web UI spec leans on should be built for M8? Recommendation in the entry.

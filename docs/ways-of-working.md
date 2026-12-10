# Ways of working

How to work on Flintwall: the rules every change follows, whoever or whatever writes it. Read this first, then [CONTRIBUTING.md](../CONTRIBUTING.md) for building and licensing, and [the spec overview](spec/00-overview.md) for what the product is.

The rules here are distilled from the decision ledger, [spec/14-decisions.md](spec/14-decisions.md). The ledger has thousands of rows and is not meant to be read end to end: it is where you look up *why*, by id. Each rule below names the rows it comes from, in brackets. If a rule here and a row disagree, the row is the authority, and this page has a bug. The user-facing reasons behind most rules, what went wrong before, are in [spec/01-requirements-from-experience.md](spec/01-requirements-from-experience.md).

## The principles

Where these conflict, earlier ones win. Most rules below are one of them applied to a particular case.

1. **Fail closed.** If something is missing, traffic is dropped, never allowed by accident.
2. **Nothing silent.** Everything accepted takes effect, or there is a visible reason it didn't.
3. **Show the kernel's truth.** Status comes from the kernel or the daemon, and differences from config are flagged.
4. **Don't disturb what didn't change.** A change affects only what it needs to, and the preview says what that is.
5. **Depth before breadth.** A feature is complete or not included.
6. **Small attack surface.** Each package, daemon and open port earns its place.
7. **One way to do things.** One schema, one commit path, one update path, one first-match rule.

## Repository hygiene

- Write as if the repo is already public. Nothing from a real network goes in: no real addresses, hostnames, keys, credentials or personal details (D-29).
- Name addresses from the documentation ranges only: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, and `fd00:db8::/32` for a unique-local example. Use private AS numbers. A repo test fails on anything else (A-4220, A-4231).
- No lab host names, serial ports, machine paths or scratch paths in the tree; a note says "the lab host" or `<scratch>`. A repo test checks this.
- Grep your diff for addresses and internal ids before every commit.

## Configuration, candidate and commit

- Every surface stages changes in a per-session candidate; nothing applies until a commit. A session may opt into auto-commit, which still goes through the normal pipeline (D-05).
- A dry run and a commit share one code path and differ only in the final apply ([R-05](spec/01-requirements-from-experience.md#commit-and-apply)). A commit binds the dry run its caller passes, never a shared "last" dry run (A-5729, A-5723).
- A candidate's base moves up to running on each edit when nothing conflicts; conflicts are settled per field, never by silently taking one side (A-22).
- Config stores only what was explicitly set. Setting a field to its current value, its default included, stores nothing, so opening and saving a form is no diff (A-23).
- A setting's default is either a fixed value or the kernel's own, never both. A kernel default has no value in the schema, and unset writes nothing (A-200).
- A setting that can't take effect yet is refused at commit with a reason, never accepted and ignored (A-31).
- A warning is acknowledged once, by the commit that causes it; it stays in later reports and doesn't hold up an unrelated commit (A-26).
- Commit applies at once unless something is disruptive or warns, in which case the review opens first (D-64).
- A commit that changes how management is reached needs a confirm timer; while one is pending, nobody else can commit (A-128, A-19).
- A crash mid-commit is finished or rolled back at boot, and a pending confirm reverts at boot even with time left (A-17, A-18).
- Runtime state owned by an addon or subsystem lives in a managed layer, outside commits and history (D-03).
- An export is declarative: importing it makes the candidate equal to the file, matching rows by key, so a re-import is an empty diff (A-127).
- Every change to a piece of shared state goes through the engine's own pass, under its lock. Never add a second path; drift is read under the same lock (A-94, A-1995).
- Schema migrations are forward-only. A rename is one table that the migration, the import of older files and the guard test all read (A-343, A-3536).
- An import does not trust the version in its header: a newer version is refused, with what to do (A-4077).
- An HA box never applies a config from a newer schema than its own; the newer box migrates the older one forward (A-1398).
- Each setting declares its impact, `yes` (live), `flap` or `restart` and so on, in the catalogue's `Live?` column, and the commit preview lists the disruption per object from it ([R-09](spec/01-requirements-from-experience.md#commit-and-apply)).
- A feature is built complete or not at all: every catalogue object marked MVP is built before the milestone that depends on it (A-1362).

## Schema and settings

- Every setting is defined once, in the schema. The CLI, REST API, MCP tools, web forms and docs are generated from it, so no setting exists on only one surface.
- Keep the catalogue in [spec/settings/](spec/settings/README.md) true: each setting is implemented or listed as omitted with a reason. `go test ./internal/schema/catalog` fails when they disagree, including for a whole unbuilt object that isn't a named known gap (A-1150).
- A row marked `Later` that the schema already has also fails; fix the tier, not the test (A-3540).
- A row that is `MVP` but waits on a later milestone says so in its tier, as `MVP (M7)`, with what it waits for (A-170).
- Expose everything the backend can do. Every native knob of a backend is in scope unless it needs something not planned; a missing setting, like a tunnel with no MTU, is a bug (A-118, A-303, A-352).
- Before building an area, audit it against the backend's own documentation and mature platforms, and raise what's missing before building (A-114).
- Unknown fields are errors on every surface, import and restore included. Never drop one silently ([R-06](spec/01-requirements-from-experience.md#commit-and-apply)).
- Decode with limits: strict JSON refuses deep nesting, and every reader of outside data has a size cap (A-1072, A-1246).
- One vocabulary: yes/no for two-value enums, one word (`none`) for "no limit" or "never", `enabled` or `disabled` but not both, and booleans named after what they switch (A-3495, A-3602, A-3603).
- A setting keeps Flintwall's word; translating to the kernel's or daemon's own word (`on`, `off`) happens inside the code that writes it (A-3538).
- Setting names are kebab-case. Network terms stay the standard ones; a tool's name says what it does in plain networking words (D-48, A-1680).
- Every integer that is a quantity declares its unit, from one list of units (A-3986, A-4176).
- Every type's example is a value the type accepts, written with documentation addresses or neutral values (A-4433).
- A field the box makes is marked `computed`, and every surface follows the mark (A-4432).
- Every object's description says plainly what it does, checked against the code, and every surface shows the same text (A-1756).

## Errors, warnings and alarms

- Codes are `E-<AREA>-<n>` for errors and `W-<AREA>-<n>` for warnings. Take the next unused number for the area and never reuse a retired one. The [record format](spec/settings/README.md) is under each object's `### Validation`.
- Every code is registered once, with its object and message; a test fails on a code literal in code that isn't registered, or is registered twice (A-3721).
- A code has one meaning. A second use for something else gets a new code (A-3741).
- Each code's summary is one hand-written sentence: a capital, a full stop, no placeholder or gap, and not its own code repeated (A-3981, A-4172).
- A message says what is wrong and how to fix it, in plain words, and names the field, row or position at fault (A-5121, A-1308).
- Messages never name a milestone or internal plan; they describe the box as it is (A-1761).
- Codes are part of the product and stay visible: the CLI leads a problem line with its code (A-3597).
- Errors say whose fault they are: a bad argument is 400 with the field, a refusal 409, an unavailable service 503; anything else is 500 and logged (A-3526).
- A failed action is a failure on every surface: an error status over the API and a non-zero exit in the CLI, never a 200 with `failed` inside (A-1457).
- Every alarm kind is registered with its severity, object path, help and source; raising an unregistered kind fails a test (A-1416).
- An alarm's detail is cleaned of control and direction characters once, where it is raised (A-4034).
- Each code needs a test that triggers it and a near-miss that doesn't ([12-testing.md](spec/12-testing.md)).

## User-facing text

- No internal id in text a user can read. Decision, review, test and question ids (A-nnn, D-nn, T-HA-4 and the like) belong in code comments, specs and commit messages. Help, errors, warnings, alarm details, CLI output, log lines and API text say it in words. `test/repo/noids_test.go` enforces it (A-1440).
- E- and W- codes are product codes, not internal ids, and stay (A-1440, A-3597).
- Name an owner or source in plain words ("the DHCP client on eth1", "the vpn addon"), never the internal string (A-5162, A-5262).
- Field, status, column and action labels keep their CLI names on every surface, so the UI teaches the CLI. Help names CLI commands; commit and confirm are worded neutrally because the UI has buttons for them (A-4964, A-3497).
- Say a level in words as well as colour, and never rely on colour alone; a zone's colour is always shown with its name (A-4577, D-60).
- The repo is written in British English (`licence`, `colour`, `behaviour`), and numbers are formatted for `en-GB`.
- Write short, plain sentences. Prefer the concrete thing to a category word.

## Kernel truth and readback

- After every apply, read the kernel back and report anything that doesn't match. Never log success for intent.
- Status shows live kernel or daemon values beside config, marked with their owner. A runtime reader of an interface's addresses takes the live ones (A-3458).
- Read a setting where it acts, from the kernel's or the daemon's own table, not from what was sent (A-2573).
- A failed or partial pass still verifies, updates alarms and notes drift; the alarm stays until a pass applies whole (A-1473).
- A read that can't be made is drift, said as such, never a failed pass that hides every other alarm (A-2460).
- A difference that follows something moving by design (a route held out by its failing check) is marked as following it and logged at info, not reported as drift (A-5405, A-5433).
- Where a table has a kernel view, the CLI can print it (`print kernel`) beside the stored rows (A-5360).
- A status field may be absent when its source is unreadable; the UI says it is missing, never shows a blank or a made-up value (A-1697, A-4250).

## Kernel, daemons and identities

- Name kernel and daemon objects from the row's permanent id, not its name or list position, so a rename or a reorder changes nothing the kernel sees (A-620, A-640, A-29).
- Numbers the box allocates (ports, marks, table ids) are taken once per object and kept for life; they never move or get reused (A-32, [R-12](spec/01-requirements-from-experience.md#policy-routing)).
- Objects refer to each other by name; a name something still uses can't be removed or renamed from under it (A-27, A-56).
- Refuse names the kernel reserves for its own devices, and don't report its own devices as drift (A-37, A-2291).
- Write a daemon's whole config, check it with the daemon's own checker before apply, and apply live where the daemon can (A-220, A-252).
- When a library loses fields on the way to or from the kernel, write and read in the kernel's own form (A-192, A-195).
- Where a family or the kernel can't do what a row asks, refuse it at commit, naming why, rather than let the apply fail (A-52, A-31).
- Every rate limit counts what it let through and what it dropped, so a limit is never silent (A-760).
- Replication sends the whole shared state, never a diff, so a missed message or a restart needs nothing more (A-646).
- Implicit firewall rows the box adds are visible rows with counters, scoped to the pair they belong to (A-473, [R-29](spec/01-requirements-from-experience.md#zones-and-firewall-rules)).
- First match terminates everywhere: firewall rules, routing rules and NAT. The order on screen is the evaluation order ([R-13](spec/01-requirements-from-experience.md#policy-routing)).

## Fail closed, nothing silent, don't disturb

- A box with no firewall config denies everything, on both families, management included. Nothing is allowed until a zone grants it (A-54).
- Every pair defaults to drop, stateless pairs included (D-06).
- Missing outside data can only make a rule deny more, never pass more. A hostname that has never resolved matches nothing by default, with an alarm (D-38, A-2001).
- Lockout protection never opens anything; it is a commit guard and nothing else (A-05).
- Never drop an input without a word: an entry the box can't use is refused at commit, naming it (A-5121).
- A sink or helper that can't be made keeps nothing, refuses what it can't keep, says why and raises an alarm (A-2041).
- Each subsystem owns only what it made and has on record. Something not on record is never removed; something in the way is refused at commit rather than overwritten, unless it is already exactly what is wanted (A-34, A-47).
- A commit touches only what differs. Writing state that didn't change writes nothing (A-1281, A-1171).
- When a change must interrupt something, interrupt only what it affects: a changed pair ends only that pair's offloaded flows (A-91).
- Refresh only what moved: a re-resolved endpoint is written only when the answer changed (D-41).
- A state file is written atomically; one that doesn't parse is set aside and said, not fatal (A-1131).
- Count durations and deadlines on the clock that does not step, never the wall clock. Anything that deletes by age waits while the clock is not trusted (A-3460, A-3960).

## IPv4 and IPv6

- Everything that handles an address is tested on IPv4 and IPv6, with its own edge cases. A result that covered only IPv4 says so (D-69).
- Accept every valid spelling of an address and store one RFC 5952 form. IPv4-mapped addresses stay mapped, and a zone is refused except where a type allows it (D-76).
- Test compressed, mixed-case and IPv4-mapped spellings, and a zone where one must be refused. Two spellings of one address are never a diff or a conflict ([IPv6 edge cases](spec/12-testing.md#ipv6-edge-cases)).
- A match of the other family narrows a rule; it never drops it. A negated IPv4 address says nothing about IPv6 (A-92).
- Addresses, neighbours, settings and routes have a table per family, `/ip` and `/ipv6`; rules stay dual-stack unless told otherwise (D-04, A-5274).
- Read address and neighbour tables through one package that knows both families; a raw read of one table is a failing test (A-5226).
- A limit or counter keyed by source treats an IPv6 source by its /64, not each address (A-142, A-763).

## Tests

- Tests must be able to fail. The expected result comes from an independent description of the policy, never from the compiled config or the code under test ([12-testing.md](spec/12-testing.md#rules-for-every-test)).
- Every deny test has a positive control on the same path, so the probe is shown able to see what it denies (A-1152).
- A passing check reads the value it claims to check, from the kernel, the daemon or the wire, not from the product's own view. A surprise gets looked at in either direction (D-69).
- Probes report which host answered, with a unique token. Packets are counted from a pcap, never from text output.
- Force failure modes one at a time, with the other protections removed.
- New code gets break checks: [test/lab/mutate.pl](../test/lab/mutate.pl) breaks the code one way at a time and runs the test that should notice. A mutation that survives is a test that can't fail.
- A break check moves with the code it breaks, keeping its intent (A-2313). One whose text has gone, or that names no existing test, fails the build.
- A repo check that scans for something has a control showing it can fail, and fails on an empty scan (A-4461, A-4183).
- A check's oracle is independent of what it checks: a registry must not count as evidence that the thing it lists is built (A-4183).
- A daemon crash during a test fails the test, its teardown included (A-3131).
- New behaviour gets a test id `T-<AREA>-<n>` in [12-testing.md](spec/12-testing.md), naming its control.
- Tests needing Linux namespaces, nftables or a VM (`test/net`, `test/e2e`, `test/os`) run in a lab. Say which you ran and which you didn't.

## Security and secrets

- Secrets live outside config, encrypted at rest, and are write-only through every API. Config, history and logs hold references only (D-14; [R-60](spec/01-requirements-from-experience.md#secrets)).
- A secret reference is bound to the path and field it was written for (A-1488).
- Only credential changes ask for the current password: changing your own password or second factor, or adding a key login for a user who reaches a shell. Nothing else asks again; being logged in with the needed permission is enough (A-2260, A-3481; these narrow A-321).
- A token is shown once, to the session that made it, and stored as a hash; a rotated or revoked one never works again (A-1492, A-5725).
- An argument that holds a secret is marked `secret-text`, so every client asks without echo and keeps it out of history and logs (A-2480, A-2353).
- An export with secrets in the clear needs its own permission and says at the top what it carries; a plain export says what it leaves out (A-141, A-5731).
- No embedded scripting language. Extensions are separate, sandboxed processes that declare what they need (D-15).
- Helpers and services run unprivileged, sandboxed and with a deny-all output chain opened only for what they need (A-2022, A-3043, A-3500).
- One check guards each protected thing, and every way in goes through it (A-2261).
- Permissions needed by what a commit sets up to run later are checked at commit (A-3484).
- Bound everything that comes from outside: request bodies, replies from daemons, feeds, names and counts. Refuse past the limit rather than grow without end (A-1246, A-1982).
- Text from the box or the network reaching a terminal goes through `internal/termsafe`; control and direction characters show as escapes (A-1113).
- The web UI shows every box value as text through one component, strips hidden characters from untrusted values and says how many it removed, and builds no link from box data (A-3464, A-4250).
- Keep invisible or direction-changing characters in sources as escapes (`‮`), never as the character (A-4252).
- Security problems are reported privately, as [SECURITY.md](../SECURITY.md) says.

## Web UI

- The design is Flintwall's own. Icons and artwork are drawn for Flintwall or come from an open source set whose licence allows bundling, recorded beside them. Nothing is copied or traced from another product, and nobody builds a window from another product's screenshots (A-1368).
- The Settings tree is the CLI's tree: the same groups and paths, each entry showing its CLI path on hover (A-5320, A-5321).
- Forms send only the fields the user changed (A-23).
- Everything works from the keyboard, checked by a keyboard-only walkthrough (A-323).
- The strict content security policy is never bypassed; the browser tour fails on any violation (A-4242).
- Every window's content uses one layout: the spacing scale, tab panes, cards and label columns (A-4480).
- Click targets are at least 24 by 24 pixels (A-4521, A-4577).
- Check a value against the core's limits before sending it, counting as the core does (bytes of UTF-8), and refuse with the limit; never cut a value to fit (A-4378, A-4361).
- Every refusal is shown in a visible alert with its own message (A-4562).
- Every time is shown in the user's chosen time zone through one helper (A-5300).
- Window layouts are kept per user, outside commits. Fitting a layout to a smaller screen never changes what's saved, and a window is never left unreachable (D-61).

## One code path: CLI, REST API and MCP

- The CLI, the web UI, the REST API and MCP are views of one engine; a feature can't exist on only one surface (D-05; [R-41](spec/01-requirements-from-experience.md#settings-and-parity)).
- The MCP server is a small protocol layer of our own; its tools run the REST handlers in-process as the caller's own actor, so permissions, audit, codes and replies are the REST API's (D-81, A-5602, A-5603).
- Drift tests hold MCP to the API: every object and action is reachable, every REST operation is served by a tool or excluded with a reason (A-5604).
- A pushed update is the REST read itself, run with the subscriber's rights (A-4733).
- Reference docs are generated, and every REST example is run against the real handler (A-1677, A-5608).
- Never write a second implementation for one surface. If a surface needs something, add it to the engine or the schema.

## Naming, comments and documentation

- Decision, review and test ids go in code comments, specs and commit messages, where they point a reader to the why (A-1440).
- A comment says why, not what. Point to the decision row instead of re-arguing it.
- A doc names only what is true of the code. A statement that can go stale has a test where practical; a cited decision or test must exist ([test/repo](../test/repo)).
- Docs, help and examples use documentation addresses only (A-4220).
- Commit messages say what changed and why, in plain sentences.

## Making a change

- Work on a branch, ideally in a worktree of your own. Don't touch other people's branches or worktrees.
- Keep a change to what was asked. Don't reformat or rename unrelated code.
- Commit as you go on your branch.
- One feature or fix is one pull request, and it lands on `master` as one squashed commit. Commit freely on your branch; the pull request's title and description become the commit message, so write them as what changed and why, with the decision ids. Unrelated changes go in separate pull requests.
- Before calling a change done: `go build ./...`, `go test ./...` and `GOOS=linux go vet ./...` pass; new code has tests with controls, on IPv4 and IPv6; the catalogue and records are updated; the hygiene greps are clean.
- A change to a kernel-facing path needs a lab pass. If you can't run it, say so; a maintainer runs it before merge.
- Never `kill -1`, `pkill` or `killall` in tests or scripts. Kill only a process you started, by its recorded id.
- In scripts and agent commands, prefer the tools' own directory flags (`git -C`, `go -C`, `env -C`) to a compound `cd X; cmd`.

## Recording

- Nothing important exists only in a conversation. Decisions go in [spec/14-decisions.md](spec/14-decisions.md), spike results in [test/spikes/README.md](../test/spikes/README.md), milestone state in [spec/13-roadmap.md](spec/13-roadmap.md#progress), settings in [spec/settings/](spec/settings/README.md).
- A new decision row is `| Id | Decision | Why | Alternatives rejected |`: a bold one-line decision, the reason in a clause, the rejected alternatives in a list. Keep it to about 400 characters.
- No lab narrative, dates, machine names or branch names in a row: they belong in the pull request and git history.
- Take the next free `A-` number above every open branch's rows. Ids rise down the table and are never reused; a test checks it.
- Every decision cited in code or a spec has a row; a test checks it.
- To change a decision, edit its row and everything that uses it. The old reasoning stays in git history.
- Test results of a change go in its pull request: commands, commit, pass and fail counts, IPv4 and IPv6, controls, and what was skipped or owes a lab or hardware run.
- Open questions and parked work go in `.maintainer/open-questions.md`, which git ignores, with the evidence and a recommendation. A maintainer takes a question to a GitHub issue, or to the project members, when the decision isn't theirs alone to make. Never add them to the spec.

## Dependencies and pins

- The image carries Alpine `main` packages plus what we have good reason to build ourselves. Each package, daemon and tool earns its place (D-22).
- Every build script that downloads something checks it against `image/build/supply.pins` first; nothing builds from a branch (A-2032).
- Binaries are built with exactly the toolchain the project pins (`go.mod`'s `toolchain`, the Rust version), never whatever the machine has (A-162).
- A toolchain or dependency move is its own change, with its tests run; things that must move together move in one change (A-3723, A-2064).
- Move to each Alpine stable soon after release, in small steps (D-18).
- For an upstream bug we hit, carry our own patch in [image/patches/](../image/patches/README.md) until upstream fixes it, and check upstream at every rebuild or bump of a patched package (D-80).
- A modified copy of a Go module lives in `third_party/` with its patches listed in its `PATCHES.md`, and the vendored copy must match it; a test checks (A-229).
- Prefer a small layer of our own to a large SDK in the image when the protocol is small (D-81).

---
name: flintwall-record
description: Use when you have a Flintwall decision, test result, spike outcome, milestone change, open question or new setting to write down. Says which file or place it goes in, the decision row format and numbering, and the error and warning code conventions to copy.
---

# Where Flintwall results go

Nothing important may exist only in a conversation or a chat. Write it where it belongs, and read the neighbouring rows first to copy their format.

| What | Where | Format |
|---|---|---|
| A decision | `docs/spec/14-decisions.md` | One condensed table row, below |
| Test results of your change | The PR description | Commands, commit, pass/fail, IPv4 and IPv6, controls |
| A spike or its result | `test/spikes/README.md` | Section per spike |
| Milestone state | `docs/spec/13-roadmap.md#progress` | One line per milestone |
| A setting | `docs/spec/settings/<file>.md` | Tables, below |
| An open question or parked work | `.maintainer/open-questions.md` (git-ignored) | What was found, evidence, a recommendation, what is blocked |

Do not add run notes or results files; design documents go in `docs/design`. Do not write lab narrative, run dates or branch names into the spec: they belong in the PR and in git history.

## Decisions

Table `| Id | Decision | Why | Alternatives rejected |`. Ids are `A-nnn` (older ones `D-nn`).

- Keep a row condensed: at most about 400 characters in total. A bold one-line decision, the reason in a clause, the alternatives in a list. No lab narrative, no dates, no branch names. Example shape: `| A-845 | **The console's boot and login screens are Flintwall's.** ... | reason | alt 1, alt 2 |`.
- Next free number: take the highest `A-` in the table (`grep -o '^| A-[0-9]*' docs/spec/14-decisions.md | sort -t- -k2 -n | tail -1`), then check open pull requests and branches for the same number: `gh pr list --state open --json number,headRefName` and, for each, `git diff master...<branch> -- docs/spec/14-decisions.md | grep -o '^+| A-[0-9]*'`. Pick above all of them. If two PRs still collide, whichever merges second renumbers its rows and every reference to them in docs, code comments and tests.
- To change a decision, edit its row and everything that uses it. The old reasoning stays in git history.
- Never put real addresses, hostnames or credentials in a row.

## Open questions

Write it in `.maintainer/open-questions.md`, which git ignores, so it never enters the repo: say what was found, give the evidence, a recommendation, and what is blocked. A maintainer takes a question to a GitHub issue or to the project members when the decision isn't theirs alone to make. Once answered, the answer becomes a decision row and the question comes off the file. Keep working while a question is open where you safely can.

## Spike results

`test/spikes/README.md`. Say what was run, on what (kernel, versions) and the numbers. Mark unverified claims `(unverified)`. Say so if a result covered IPv4 only.

## Milestone state

`docs/spec/13-roadmap.md`, `## Progress`: one line per milestone with its state (Done, In progress), what is built (with decision ids), and what still needs real hardware. Update the line in the same PR as the work. Detail goes in the PR, not the line.

## Settings

Every setting goes in `docs/spec/settings/` (see its `README.md` for the file list and the full format). Each object has: a one-line description, `**Backend:**`, then tables:

- `### Settings`: `| Setting | Type and range | Default | Known as | Backend knob | Tier | Live? | Notes |`. Kebab-case names. Tier is exactly `MVP`, `Later`, `Omit`, or `MVP (Mn)` for a real dependency on a later milestone. Live? is `yes`, `flap` or `restart`. Mark unconfirmed backend facts `(unverified)`.
- `### Status (read-only)`, `### Actions`, `### Validation`, `### Omitted` (setting, where it comes from, why left out).

A setting is implemented or listed as omitted with a reason. `go test ./internal/schema/catalog` fails on an `MVP` row the code lacks. Expose everything the backend can do. Before building an area, audit it against the backend's own documentation, and raise gaps as issues.

### Error and warning codes

Under `### Validation`, one bullet per rule: `- **E-FW-01:** <rule>. \`<message with {placeholders}>\``, or `W-` for a warning. Format is `E-<AREA>-<n>` / `W-<AREA>-<n>`, for example `E-FW-05`, `W-HA-9`, `E-DHCP-5`, `E-KEY-4`. Take the next unused number for that area (`grep -rhoE 'E-FW-[0-9]+' docs/spec | sort -u | tail`), never reuse one. The message says what is wrong and how to fix it, and carries no internal ids. Each code needs a test that triggers it and a near-miss that doesn't (`docs/spec/12-testing.md`, T-LINT-1/2).

## Tests

Test ids are `T-<AREA>-<n>` in `docs/spec/12-testing.md`. A new behaviour gets one, naming its control. IPv6 is tested as well as IPv4.

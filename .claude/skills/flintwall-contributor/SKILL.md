---
name: flintwall-contributor
description: Use when making any change to Flintwall as an outside contributor or as an agent working for one - the standing rules for tests, repo hygiene, command style, worktrees and what "done" means. Read before writing code, and paste its pointers into any agent prompt for Flintwall work.
---

# Rules for changing Flintwall

The full rule set is in [docs/ways-of-working.md](../../../docs/ways-of-working.md). Set-up commands are in the `flintwall-contributor-setup` skill, recording in `flintwall-record`, and the checklist before opening a PR in `flintwall-merge`.

## Tests

- Tests must be able to fail. The expected result comes from an independent description of the policy (`docs/spec/12-testing.md`), not from the code under test. Every deny test has a positive control on the same path, so the check is shown to be able to see what it denies.
- Test IPv6 as well as IPv4: different kernel code runs, and what works on IPv4 can fail or leak on IPv6. A result that covered only IPv4 says so.
- A passing check must read the value it claims to check (from the kernel, `ip`, `nft`, `wg`, traffic), not the product's own view of it.
- New behaviour gets a test id `T-<AREA>-<n>` in `docs/spec/12-testing.md`, naming its control.
- Fail closed. Nothing silent. Show the kernel's truth. Don't disturb what didn't change.
- Tests that need Linux namespaces, nftables or a VM (`test/net`, `test/e2e`, `test/os`) cannot run on most machines. Say in the PR which you ran and which you did not. A maintainer runs the rest.

## Repo hygiene

- No real network details anywhere (code, tests, docs, comments, commit messages): use `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, and private AS numbers.
- Keep the settings catalogue true: a setting in `docs/spec/settings/` is implemented or listed as omitted with a reason, and `go test ./internal/schema/catalog` fails if they disagree. Expose what the backend can do; a missing setting is a bug.
- No internal ids in user-facing text: schema help, status help, error and warning messages, alarm details, CLI output and log lines never contain decision, test or question ids (A-nnn, D-nn, T-HA-4 and the like). Put them in code comments. E- and W- codes are product codes and stay. A repo test enforces this.
- Never commit secrets or personal details, or files from outside the repo.

## Commands

- Prefer no compound `cd X; cmd`: use absolute or repo-relative paths and the tools' own directory flags: `git -C <dir>`, `go -C <dir>`, `env -C <dir> cmd`, `cargo --manifest-path <file>`, `npm --prefix <dir>`. It keeps commands readable and avoids a permission prompt on every call in Claude Code.
- Never `kill -1`, `pkill` or `killall`. Kill only a pid you recorded, after checking its command line.
- Keep scratch files, screenshots and browser profiles outside the repo.

## Workspace

- Work on a branch, preferably in your own worktree: `git -C <repo> worktree add <path> -b <branch> master`. Do not touch other people's branches or worktrees.
- Do not push or merge unless the person you work for asked you to. Commit as you go on your branch; one feature or fix is one pull request, squash-merged, so its title and description are the commit message.
- Keep a change to what was asked. Do not reformat or rename unrelated code.

## Recording

Use `flintwall-record`: decisions as condensed rows in `docs/spec/14-decisions.md`, spike results in `test/spikes/README.md`, milestone state in `docs/spec/13-roadmap.md`, settings in `docs/spec/settings/`, test results in the PR description, open questions in the git-ignored `.maintainer/open-questions.md`.

## Done

Done means: committed on the branch; build, vet and tests pass (`flintwall-contributor-setup`); new code has tests with controls, on IPv4 and IPv6; the catalogue and records are updated; the hygiene greps are clean. The report (the PR description) says what was run (commands, commit), the results, what was skipped or unverified and why, and any kernel-path change that needs a maintainer lab pass.

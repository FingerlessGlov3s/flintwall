---
name: flintwall-merge
description: Use before opening or approving a Flintwall pull request, or when asked whether a branch is ready to merge. A readiness checklist - CI, settings catalogue, IPv6, tests that can fail, decision rows and numbers, vendor names, address ranges, ids in user text, and the maintainer lab pass for kernel-facing changes.
---

# Is this change ready for a pull request?

Work through every item. Say in the PR which you did and which you could not. Use `git -C <repo>` and similar flags rather than `cd X; cmd`.

## 1. Builds and tests

- CI is green on the PR. Locally: `go build ./...`, `go vet ./...`, `GOOS=linux go vet ./...`, `go test ./...` (commands for UI, Rust and docs are in `flintwall-contributor-setup`).
- If you changed `ui/`, the built output in `internal/web/ui` is rebuilt and committed (`node ui/scripts/build.mjs --check` is clean). If you changed `rust/`, its tests and clippy pass.
- No leftover conflict markers: `git -C <repo> diff --name-only --diff-filter=U` is empty and `grep -rn '^<<<<<<< \|^>>>>>>> ' <repo>/docs <repo>/internal` finds nothing.

## 2. Tests that can fail

- The expected result comes from an independent description of the policy, not from the code under test.
- Every deny test has a positive control on the same path. A pass reads the value it claims to check.
- Behaviour that matters has IPv6 tests as well as IPv4. If a result covered only IPv4, the PR says so.
- New test ids are in `docs/spec/12-testing.md`.

## 3. Catalogue and records

- The settings catalogue (`docs/spec/settings/`) is true: every setting you added or removed is implemented or listed as omitted with a reason, and `go test ./internal/schema/catalog` passes. Nothing the backend can do is left without a setting.
- New decisions are condensed rows in `docs/spec/14-decisions.md` (about 400 characters or less: decision, why, alternatives rejected; no lab narrative, run dates or branch names), per `flintwall-record`.
- Decision numbers do not clash. Check against `master` and every open PR:

```sh
git -C <repo> diff master...<branch> -- docs/spec/14-decisions.md | grep -o '^+| A-[0-9]*'
gh pr list --state open --json number,headRefName
```

  An id added by two PRs, or already on `master` with different text, is a clash: the PR that merges second renumbers its rows and every reference to them.
- The milestone line in `docs/spec/13-roadmap.md#progress` and any spike entry in `test/spikes/README.md` are updated. Open questions are in the git-ignored `.maintainer/open-questions.md`, never in the repo.
- No new run notes, results files or lab narrative anywhere in the tree; design lives in `docs/design`.

## 4. Hygiene

- No real addresses, hostnames, keys, credentials or personal details: only `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32` and private AS numbers.
- No internal ids (decision, test or question ids) in user-facing text: schema help, errors, warnings, alarms, CLI output, logs. E-/W- codes stay. `go test ./test/repo` checks this.

## 5. Maintainer lab pass

A change that touches kernel-facing paths needs a pass on a real lab, which a maintainer runs: nftables and the firewall, routing, interfaces, high availability, containers, the installer or the image. Say in the PR which suites you think are affected (`test/net`, `test/e2e`, `test/os`; `flintwall-contributor-setup` says what each needs), and what you ran yourself, with the commit, the IPv4 and IPv6 results and the controls. The maintainer records their pass in the PR before merge. A change that needs one is not ready without it.

## 6. Conflicts on merge

- `docs/spec/14-decisions.md` and the roadmap: keep both sides' rows in id order, then re-check ids for duplicates.
- Code conflicts: read both sides; do not take one side wholesale.
- A branch started from an older `master` can bring back an open question that `master` already answered: drop it.

## 7. Merging (maintainers)

Squash-merge on GitHub: one pull request, one commit on `master`. Edit the commit message to the pull request's title and a short body saying what changed and why, with the decision ids (A-nnn). After the merge, run the section 1 checks on `master`.

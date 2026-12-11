# GitHub setup

How the project's GitHub repository is set up, step by step, and every secret and environment it has. This is for the maintainers. Contributors don't need it; they start at [CONTRIBUTING.md](../../CONTRIBUTING.md).

Each step is a `gh` command, or a settings path where `gh` can't do it. Run them as a repository administrator, one at a time, and check the result in the settings page afterwards. The repository is `flintwall-org/flintwall`. Values of secrets never go in this file or anywhere else in the repository.

The release side, which needs the only secret the project will have, is in [release.md](release.md).

## 1. Create the repository

The public repository uses the SHA-256 object format, chosen once because a repository can't be converted later. `gh repo create` can't make one, so the repository is created through the web interface or the REST API with the object format set at creation, and the first push comes from a local repository made with `git init --object-format=sha256`.

Before relying on this, a spike on a throwaway repository confirms that GitHub's SHA-256 support covers what the project needs: push and fetch, fork and pull request, Actions' `checkout`, Dependabot, Pages, `go install` through the vanity import, and gitleaks. Record the result in [test/spikes/README.md](../../test/spikes/README.md). If anything fails, stop and take it to the project owner. The fallback is SHA-1 with signed commits, and nobody picks it silently. Contributors need a Git new enough to read SHA-256 repositories (about 2.42); the spike settles the exact number, and CONTRIBUTING.md states it.

The default branch is `master`:

```sh
git init --object-format=sha256 -b master
# ... one commit, then, after the repository exists on GitHub:
git remote add origin https://github.com/flintwall-org/flintwall.git
git push -u origin master
```

If the repository was created with another default branch name: `gh repo edit flintwall-org/flintwall --default-branch master`.

Basic settings, with merge commits and rebasing off so that history stays linear (see step 3):

```sh
gh repo edit flintwall-org/flintwall \
  --description "Open source firewall appliance: Alpine Linux, ZFS, Go" \
  --homepage https://flintwall.org \
  --enable-issues --enable-discussions=false --enable-wiki=false --enable-projects=false \
  --enable-squash-merge --enable-merge-commit=false --enable-rebase-merge=false \
  --delete-branch-on-merge
```

Settings path for the squash commit message: Settings, General, Pull Requests, "Default commit message" is "Pull request title and description".

## 2. Security features

```sh
# Secret scanning and push protection
gh api -X PATCH repos/flintwall-org/flintwall --input - <<'JSON'
{"security_and_analysis": {
  "secret_scanning": {"status": "enabled"},
  "secret_scanning_push_protection": {"status": "enabled"}}}
JSON

# Private vulnerability reporting
gh api -X PUT repos/flintwall-org/flintwall/private-vulnerability-reporting

# Dependabot alerts, and security updates
gh api -X PUT repos/flintwall-org/flintwall/vulnerability-alerts
gh api -X PUT repos/flintwall-org/flintwall/automated-security-fixes
```

Version updates are already configured by [.github/dependabot.yml](../../.github/dependabot.yml), and take effect once the repository is on GitHub. [SECURITY.md](../../SECURITY.md) tells reporters to use private vulnerability reporting, so check that "Report a vulnerability" appears under the Security tab. Nobody's email address is published for this.

## 3. Branch protection

One ruleset on `master`. It requires a pull request with one approving review, requires the four CI jobs from [ci.yml](../../.github/workflows/ci.yml) to pass, blocks force pushes and deletion, and requires linear history.

Squash merging, one commit per pull request, is the choice. The history then reads as a list of changes, each with its pull request's description, and a revert is one commit. The cost is that a contributor's branch commits are not kept; the squash commit credits them as co-author.

The required checks are the job names: `go`, `ui`, `docs` and `rust`. If a job is renamed in `ci.yml`, change the ruleset in the same pull request, or merging stops. The `docs.yml` workflow isn't required, because it runs only on `master`.

```sh
gh api -X POST repos/flintwall-org/flintwall/rulesets --input - <<'JSON'
{
  "name": "master",
  "target": "branch",
  "enforcement": "active",
  "conditions": {"ref_name": {"include": ["refs/heads/master"], "exclude": []}},
  "rules": [
    {"type": "deletion"},
    {"type": "non_fast_forward"},
    {"type": "required_linear_history"},
    {"type": "pull_request", "parameters": {
      "required_approving_review_count": 1,
      "dismiss_stale_reviews_on_push": true,
      "require_code_owner_review": false,
      "require_last_push_approval": false,
      "required_review_thread_resolution": true,
      "allowed_merge_methods": ["squash"]}},
    {"type": "required_status_checks", "parameters": {
      "strict_required_status_checks_policy": true,
      "required_status_checks": [
        {"context": "go"}, {"context": "ui"}, {"context": "docs"}, {"context": "rust"}]}}
  ],
  "bypass_actors": []
}
JSON
```

With one maintainer, nobody else can approve their own pull request, so a sole maintainer either adds a second reviewer first or adds themselves as a bypass actor with mode `pull_request` and keeps the review habit. Don't drop the review requirement.

Also require signed commits only if the project decides to; it hasn't.

## 4. Actions

All the project's workflows use only actions published by GitHub itself, and each is pinned by commit SHA with Dependabot keeping the pins current. Allow only those.

```sh
# Allow GitHub-owned actions only, and nothing else
gh api -X PUT repos/flintwall-org/flintwall/actions/permissions --input - <<'JSON'
{"enabled": true, "allowed_actions": "selected", "sha_pinning_required": true}
JSON
gh api -X PUT repos/flintwall-org/flintwall/actions/permissions/selected-actions --input - <<'JSON'
{"github_owned_allowed": true, "verified_allowed": false, "patterns_allowed": []}
JSON

# GITHUB_TOKEN read-only by default; workflows raise it per job. Actions can't approve pull requests.
gh api -X PUT repos/flintwall-org/flintwall/actions/permissions/workflow --input - <<'JSON'
{"default_workflow_permissions": "read", "can_approve_pull_request_reviews": false}
JSON

# Workflows from first-time contributors need a maintainer's approval
gh api -X PUT repos/flintwall-org/flintwall/actions/permissions/fork-pr-contributor-approval --input - <<'JSON'
{"approval_policy": "first_time_contributors"}
JSON
```

If `sha_pinning_required` isn't accepted by the API at the time, leave it out; the pins are checked in review. Adding a third-party action later means adding it to `patterns_allowed` in a pull request that says why.

Settings path for anything the API refuses: Settings, Actions, General.

`ci.yml` runs on `pull_request`, never `pull_request_target`, with `contents: read` and no secrets, so code from a fork never meets a secret. Keep it that way.

[build-image.yml](../../.github/workflows/build-image.yml) is run by hand only (`workflow_dispatch`): `gh workflow run build-image.yml`. It builds the image twice on two hosted runners from the lockfile as committed and compares the builds ([release.md](release.md#the-release-process), step 2). It has `contents: read`, no secrets and no environment, and signs with a throwaway key it makes itself, so no real key is anywhere near it. It needs the hosted runners' KVM (as `ci-vm.yml` does), uses only GitHub's own actions pinned by commit SHA, and is not a required check. It fails when the lockfile has drifted from Alpine's mirror, which is its way of saying the lockfile needs its own refresh before a release build.

## 5. Pages and the domain

The site is built and deployed by [docs.yml](../../.github/workflows/docs.yml) through OIDC. It needs no secret.

```sh
gh api -X POST repos/flintwall-org/flintwall/pages -f build_type=workflow
gh api -X PUT repos/flintwall-org/flintwall/pages -f cname=flintwall.org -F https_enforced=true
```

Settings path: Settings, Pages, Source "GitHub Actions"; Custom domain `flintwall.org`; tick "Enforce HTTPS" once the certificate has been issued (it can take a while after DNS is right, so the second command may need repeating).

DNS, at the domain's registrar: point the apex `flintwall.org` at GitHub Pages with the A and AAAA records GitHub publishes. Take the addresses from GitHub's own Pages documentation at the time you set this up ("Managing a custom domain for your GitHub Pages site"), not from this file, because they can change. Optionally add a `www` CNAME to `flintwall-org.github.io`. Then verify the domain for the account or organisation (Settings, Pages, "Add a domain") so nobody else can take it over by dangling DNS.

The same site serves the Go import page at `/flintwall`, which is how `go get flintwall.org/flintwall/...` finds the repository.

## 6. Labels

The issue templates and Dependabot use these. Create them, and delete the defaults that nothing uses.

```sh
gh label create dependencies   -R flintwall-org/flintwall -c 0366d6 -d "Dependency updates and the dependency-watch issue" --force
gh label create needs-lab      -R flintwall-org/flintwall -c d93f0b -d "Needs a maintainer's lab run before it can merge" --force
gh label create "good first issue" -R flintwall-org/flintwall -c 7057ff -d "A good place to start" --force
gh label create setting-gap    -R flintwall-org/flintwall -c fbca04 -d "A setting the backend supports that Flintwall doesn't expose" --force
gh label create bug            -R flintwall-org/flintwall -c d73a4a -d "Something doesn't work" --force
gh label create enhancement    -R flintwall-org/flintwall -c a2eeef -d "A new feature or improvement" --force
```

`--force` updates a label that already exists, so the commands can be repeated. The [deps-watch workflow](../../.github/workflows/deps-watch.yml) applies `dependencies` to its one tracking issue and expects the label to exist.

## 7. Check it

- Open a throwaway pull request from a fork or a second account: the four checks run only after approval, and it can't merge before they pass and a review is given.
- A direct push to `master` is refused; a force push is refused.
- `gh workflow run deps-watch.yml` creates or updates the single "Dependency watch" issue.
- `gh workflow run build-image.yml` runs the two builds and the comparison (the spike's serial pair took 24 minutes; the two builds now run side by side). The first run is the check that the runners have KVM; a drifted lockfile fails it by design.
- A push to `master` runs `docs.yml` and the site appears at `https://flintwall.org/`.
- `gh api repos/flintwall-org/flintwall --jq .security_and_analysis` shows secret scanning and push protection enabled.

## Secrets and environments

Nothing else holds a secret. The values are never written in the repository; the holder keeps them where the table says.

| Name | Where | Purpose | Held by | Rotation | Set up with |
|---|---|---|---|---|---|
| (none) | Repository | CI needs no secret. It runs with a read-only `GITHUB_TOKEN` | n/a | n/a | n/a |
| (none) | Repository | Dependabot and `deps-watch.yml` need none beyond `GITHUB_TOKEN` (`issues: write` for the watch) | n/a | n/a | n/a |
| (none) | Environment `github-pages` | The docs deploy uses OIDC (`pages: write`, `id-token: write`), not a stored credential | n/a | n/a | Made by GitHub when Pages is enabled |
| `INDEX_SIGNING_KEY` | Environment `release`, later | The online key that signs only the update index. It expires within 14 days and can sign nothing else (A-340) | Stored in the environment only. The maintainer who generated it keeps no copy | Renewed before each expiry, so at most every 14 days; replaced at once if exposed | `gh secret set INDEX_SIGNING_KEY --env release -R flintwall-org/flintwall < key-file`, then delete the local file |
| Release and `stable` signing keys | Hardware keys, never GitHub | Sign releases and key-chain statements | The maintainers, one key each | By policy in [release.md](release.md), not by interval | Generated on the device; see release.md |

Not secrets: the keys under `testdata/` directories are fixtures, as SECURITY.md says. MaxMind credentials are set on each box and never in CI or the repository.

### The `release` environment (later)

It doesn't exist until the release workflow does ([release.md](release.md)). When it is made:

```sh
gh api -X PUT repos/flintwall-org/flintwall/environments/release --input - <<'JSON'
{"reviewers": [{"type": "User", "id": REVIEWER_USER_ID}],
 "deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}
JSON
gh api -X POST repos/flintwall-org/flintwall/environments/release/deployment-branch-policies \
  -f name='v*' -f type=tag
gh secret set INDEX_SIGNING_KEY --env release -R flintwall-org/flintwall < index-key-file
```

`REVIEWER_USER_ID` is the numeric id from `gh api users/ACCOUNT --jq .id`. A required reviewer approves each use, and only tags matching `v*` can deploy into it. Uploads use the workflow's own `GITHUB_TOKEN` with `contents: write`, only in the release job, so there are no storage credentials.

# Agent instructions

Flintwall is an open source firewall appliance: Alpine Linux, ZFS and a Go control plane. It is a firewall, so a change has to be shown to work and shown to fail when it should.

Read [CONTRIBUTING.md](CONTRIBUTING.md) for setup and [CLAUDE.md](CLAUDE.md) for the rules. Start at [docs/spec/00-overview.md](docs/spec/00-overview.md).

## Hard rules

- **Documentation addresses only.** Use `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and `2001:db8::/32`, and private AS numbers. No real addresses, hostnames, keys, credentials or personal details, in code, tests, docs or commit messages.
- **Expose every setting the backend can do,** and keep [docs/spec/settings/](docs/spec/settings/README.md) true: each setting is implemented or listed as omitted with a reason. A missing setting is a bug.
- **Fail closed, say everything, show the kernel's truth, and don't disturb what didn't change.**
- **Tests must be able to fail.** The expected result comes from an independent description of the policy, and every deny test has a positive control on the same path. A pass must read the value it claims to check.
- **Test IPv6 as well as IPv4.** A result that only covered IPv4 says so.
- **No internal ids in user-facing text.** Ids such as `A-40` or `D-29` go in code comments, specs and commit messages, never in help text, error or warning messages, alarm details, CLI output or log lines. `E-` and `W-` codes are product codes and stay. `go test ./test/repo` enforces it.
- **One feature or fix is one pull request, and it lands on `master` as one squashed commit.** Commit freely on your branch; the pull request's title and description become the commit message, so write them as what changed and why, with the decision ids. Unrelated changes go in separate pull requests.
- **Write results down.** Decisions in [docs/spec/14-decisions.md](docs/spec/14-decisions.md), spike results in [test/spikes/README.md](test/spikes/README.md), milestone state in [docs/spec/13-roadmap.md](docs/spec/13-roadmap.md#progress).

## Checks that need no lab

```sh
go build ./...
go test ./...
GOOS=linux go vet ./...
```

For `ui/`, run `npm --prefix ui ci`, then `npm --prefix ui run typecheck` and `npm --prefix ui test`. For the docs site, `sh site/build.sh` with the tool versions in [site/tools.pins](site/tools.pins). Tests under `test/net`, `test/e2e` and `test/os` need Linux, nftables or VMs. Say which you ran and which you did not.

## More

[docs/ways-of-working.md](docs/ways-of-working.md) holds the working rules: read it before changing anything. Claude Code skills for this repository live in [.claude/skills/](.claude/skills/). Maintainer procedures are in [docs/maintainers/](docs/maintainers/github-setup.md).

# Contributing

Flintwall is a firewall, so the bar for a change is that it can be shown to work, and shown to fail when it should.

## Licence

The core is AGPL-3.0 (see [LICENSE](LICENSE)). The addon SDK in [sdk/](sdk/) is Apache-2.0 (see [sdk/LICENSE](sdk/LICENSE)), so addons can use any licence. By sending a change you agree it is licensed under the licence of the directory it is in. [NOTICE](NOTICE) lists the third-party code the repository carries. There is no contributor agreement and no per-file header.

## Before you start

Read [docs/spec/00-overview.md](docs/spec/00-overview.md) and the decisions in [docs/spec/14-decisions.md](docs/spec/14-decisions.md). Every setting is in [docs/spec/settings/](docs/spec/settings/README.md): a setting is implemented or listed as omitted with a reason, and `go test ./internal/schema/catalog` fails if the two disagree.

## Setting up

You don't need the maintainers' lab to build, test or review most changes.

| Tool | Version | Needed for |
|---|---|---|
| Git | 2.42 or newer | Everything. The repository uses the SHA-256 object format, which older Git can't read |
| Go | The `go` and `toolchain` lines in [go.mod](go.mod) (Go fetches the toolchain if yours is older) | The core, the CLI and the web process |
| Node | 26 or newer, as `engines` in [ui/package.json](ui/package.json) says | Changing the web UI in [ui/](ui/README.md). Not needed to run `go test`: the built interface is committed |
| Rust | The `rust-version` in [rust/Cargo.toml](rust/Cargo.toml) | The two Rust programs in [rust/](rust/). The image builds them for `x86_64-unknown-linux-musl` |
| Hugo and Pagefind | The versions in [site/tools.pins](site/tools.pins). The build refuses any other | The documentation site in [site/](site/) |

## Building and testing

```sh
go build ./...
go test -timeout 30m ./...   # internal/commit alone takes about 10 minutes
GOOS=linux go vet ./...
```

For the web UI, from the repository root:

```sh
npm --prefix ui ci
npm --prefix ui run typecheck
npm --prefix ui test
npm --prefix ui run build
```

Commit the rebuilt interface with its sources. A change under `ui/` without a rebuild fails `go test ./test/repo`, which needs no Node.

For the docs site, install the pinned Hugo and Pagefind, then run `sh site/build.sh`. It also fails if the generated reference is out of date with the schema.

### Test tiers

| Tier | Where | What it needs |
|---|---|---|
| Unit and repository checks | `go test ./...`, including `test/repo` | Nothing special. They run on any machine, and they are what CI runs. A test that needs root, a network namespace, a writable sysctl, a program or a recorded fixture the machine lacks skips itself and says what is missing (`internal/testenv`). Set `FLINTWALL_TEST_PRIVILEGED=1` on a machine that has all of that (a Linux VM with root, the image's packages and nftables) and the same tests fail instead of skipping, so nothing is skipped quietly. A test of real hardware skips either way |
| Network tests | [test/net](test/net/README.md) | Linux with root, network namespaces, nftables and iproute2, in a throwaway VM. They run the real daemon and read everything back from the kernel |
| End-to-end tests | `test/e2e` | Linux, to run the real daemon and its API |
| Image and OS tests | [test/os](test/os/README.md) | Virtual machines that build the image, install it and boot it, on a hypervisor you control |
| Break checks | `test/lab/mutate.pl` | Perl. They break the code one way at a time in a copy of the tree, and check that the test that should notice does |

The last three tiers are normally run by the maintainers. If you have a Linux VM, you can run the network tests yourself, and their README says what the VM needs. Say in your change which tiers you ran and which you did not. A reviewer will run the rest before a change is merged.

CI runs `go test ./...` twice: unprivileged on the runner, where tests that need root, network namespaces or nftables skip, and as root in an Alpine VM booted with KVM, on the image's own `linux-lts` kernel and packages (the `ci-vm` workflow). There `FLINTWALL_TEST_PRIVILEGED=1` is set, so a test whose requirement is missing fails rather than skips; only needs of real hardware still skip. On Linux with QEMU, KVM and sudo you can run the same VM with `sh test/ci/vm-test.sh`: the first run builds and caches its disk, and the results go to `~/.cache/flintwall-ci-vm/out`. The script's header lists its settings.

## Sending a change

1. Fork the repository and make a branch from `master`.
2. Make the change, with tests that can fail (see the rules below). If it adds or changes a setting, update [docs/spec/settings/](docs/spec/settings/README.md) in the same change.
3. Run the checks above and fix what they find.
4. Open a pull request that says what changed and why, and which test tiers you ran. One feature or fix is one pull request; it is squash-merged, so its title and description become the commit on `master`. Put unrelated changes in separate pull requests.
5. CI must pass. A maintainer reviews it, and may ask for the network or OS tests to be run.

Before you open it, check that:

- the change has tests, each deny test has a positive control, and IPv6 is covered as well as IPv4 (or the change says it wasn't);
- nothing in it comes from a real network;
- text a user can read (help, errors, warnings, CLI output) contains no internal ids such as `A-40`;
- a decision, a spike result or a change of milestone state is written down where the rules below say.

## Rules

- **Tests must be able to fail.** The expected result comes from an independent description of the policy, not from the code under test, and every deny test has a positive control on the same path. See [docs/spec/12-testing.md](docs/spec/12-testing.md).
- **Test IPv6 as well as IPv4.** Different kernel code runs. A result that only covered IPv4 says so.
- **Fail closed, say everything, show the kernel's truth, and don't disturb what didn't change.**
- **No real network details.** No real addresses, hostnames, keys, credentials or personal details anywhere, in code, tests, docs or commit messages. Use the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and private AS numbers.
- **Write results down.** Decisions go in [docs/spec/14-decisions.md](docs/spec/14-decisions.md), spike results in [test/spikes/README.md](test/spikes/README.md), and the state of a milestone in [docs/spec/13-roadmap.md](docs/spec/13-roadmap.md#progress).

## Maintainers

Setting up the GitHub repository is in [docs/maintainers/github-setup.md](docs/maintainers/github-setup.md), and making a release, with its signing keys, in [docs/maintainers/release.md](docs/maintainers/release.md).

## Security problems

Do not file them as issues. See [SECURITY.md](SECURITY.md).

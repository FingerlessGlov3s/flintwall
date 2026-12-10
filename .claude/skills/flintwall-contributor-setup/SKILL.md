---
name: flintwall-contributor-setup
description: Use when setting up a machine to build and test Flintwall without the maintainers' lab - Go, the web UI (Node), the Rust programs, the docs site, which test suites need Linux or VMs, and how to run the UI tour. Gives the exact commands and where each tool's version is pinned.
---

# Building and testing Flintwall without a lab

Commands run from the repo root unless a flag says otherwise. Versions live in files, so read them rather than trusting this page.

## Go (the core, the CLI, most tests)

Version: `go.mod` (`go` and `toolchain` lines; a recent Go downloads the pinned toolchain itself).

```sh
go build ./...
go test -timeout 30m ./...   # internal/commit alone takes about 10 minutes
GOOS=linux go vet ./...     # also on Windows and macOS: the product is Linux-only code
go vet ./...
```

`go test ./...` skips what needs root, namespaces or a VM (those files are `*_linux_test.go` and check for their environment). Useful narrow runs: `go test ./internal/schema/catalog` (settings catalogue against `docs/spec/settings/`), `go test ./test/repo` (repo-wide rules: no ids in user text, the UI is rebuilt, and similar).

## Web UI (`ui/`)

Node version: `engines` in `ui/package.json`. The built interface is committed in `internal/web/ui`; a change under `ui/` without a rebuild fails `go test ./test/repo`.

```sh
npm --prefix ui ci                       # exact versions from package-lock.json
npm --prefix ui run typecheck            # app and tests
npm --prefix ui test                     # vitest run
node ui/scripts/build.mjs                # build into internal/web/ui; commit the result with the sources
node ui/scripts/build.mjs --check        # build to a scratch dir and compare byte for byte
```

(`ui/README.md` has the rest, including how each tour part runs.)

### The UI tour

The tour drives the built interface in headless Edge or Chrome against the real web process and core, on IPv4 and IPv6, and fails on any Content-Security-Policy violation. It needs Node and a browser:

```sh
FLINTWALL_UI_TOUR=1 go test ./internal/web -run TestUITour -v
```

Screenshots go to a temporary directory, or to `FLINTWALL_UI_TOUR_OUT` if set (keep it outside the repo). `FLINTWALL_UI_TOUR_ONLY=<part>` runs one part (see `ui/README.md`). A mode that takes the README's screenshots is being added by another contributor; see `ui/e2e` for the screenshot script when it lands.

## Rust (`rust/`)

The workspace holds `flintwall-logd` and `flintwall-connlog`. The Rust version is `rust-version` in `rust/Cargo.toml`.

```sh
cargo --manifest-path rust/Cargo.toml test --locked --target x86_64-unknown-linux-musl   # on Linux: as the image builds it, so the seccomp filters see musl's system calls
cargo --manifest-path rust/Cargo.toml clippy --locked
cargo --manifest-path rust/Cargo.toml fmt --check
```

On Windows you need a toolchain that can link: either the MSVC build tools, or the GNU toolchain (`cargo +stable-x86_64-pc-windows-gnu ...`). If a cargo command prints nothing or fails to link, check that `cargo` is on `PATH` and which toolchain `rustup show` selects before believing any result. The static musl release build the image uses reads `rust/.cargo/config.toml`, which cargo finds relative to the working directory, so run it as `env -C rust cargo build --locked --release --target x86_64-unknown-linux-musl`.

## Docs site (`site/`)

Hugo plus Pagefind, at exactly the versions in `site/tools.pins` (the build refuses any other). Both must be on `PATH`; the pins file lists release URLs and checksums for Linux.

```sh
sh site/build.sh            # checks the generated reference is current, builds into site/public, indexes
go run ./cmd/fw-docgen -check
```

`site/public` is a build product; to look at it use the `flintwall-browser` skill over a local http server.

## Tests that need Linux, root or VMs

You can usually not run these; say so in your PR and a maintainer runs them. Read the README in each directory first.

- `test/net`: the real daemon in network namespaces on a real Linux kernel (root, nftables, iproute2, spare NICs). Its README lists the packages and NICs needed and the runner script, `test/lab/run-net-tests.sh`.
- `test/e2e`: the real binaries on real Linux (root, a directory of built binaries named by `FLINTWALL_BIN`); the tests skip without them.
- `test/os`: builds the image and boots it in VMs on a hypervisor; the README describes the runner, `test/os/run-all.sh`.
- `test/netlab`: a small multi-network lab with simulated hosts; see its README.
- `test/lab/mutate.pl`: break checks, which break the code one way at a time in a copy of the tree and show a test notices. It copies `git archive HEAD`, so commit first. It needs the same Linux environment as `test/net`.

If you have a Linux machine or VM of your own, `test/net` is worth running for kernel-facing changes (it is built to need no particular lab, only the packages and NICs in its README). A pass you ran yourself belongs in the PR description with the commit, IPv4 and IPv6 results, and the controls.

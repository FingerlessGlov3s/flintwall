---
name: flintwall-deps-update
description: Use when updating anything Flintwall is built from - the kernel (linux-lts), the Alpine release or branch, Alpine's packages and the lockfile, BIRD, keepalived, libnetfilter_conntrack, crun, ZFSBootMenu, the Go toolchain or Go modules, the Rust toolchain or crates - or before a release, on a routine dependency check, after a security advisory, or when asked "what's out of date" or "have I missed anything". Lists every pin, how to move each one, what else must move with it, and the tests and records it needs.
---

# Updating what Flintwall is built from

Every version Flintwall depends on is pinned on purpose, and a pin that moves drags other files with it. This skill lists every pin, the order to move them in, and what each move touches, so that nothing is missed between releases.

Work on a branch, never on `master` (`git -C <repo> switch -c deps-<area>-<yyyy-mm-dd>`), with one pull request per area so a bad move can be reverted alone. Merge through `flintwall-merge`: an update needs a lab pass like any other change.

## 1. See what's out of date

```sh
sh scripts/deps-check.sh            # about 30 s, needs the network
sh scripts/deps-check.sh --offline  # pins and the sweep only
```

It changes nothing. A weekly run of it, of `scripts/alpine-lifecycle.sh` (the pinned branch against Alpine's end-of-support calendar) and of `scripts/alpine-secdb.sh` (locked packages with a newer security fix) is written into the issue titled "Dependency watch" by [deps-watch.yml](../../../.github/workflows/deps-watch.yml); Dependabot ([dependabot.yml](../../../.github/dependabot.yml)) opens the Go, npm, crate and Actions pull requests. Each section letter matches an area below. `<<` means upstream is newer, and ` ~` means it differs but upstream is older (BIRD and keepalived are built ahead of the branch's own recipe; that's expected). **Section G** lists any file that looks like a pin but that this skill doesn't cover. If it lists anything, add that pin to this file and to `KNOWN` in `scripts/deps-check.sh` in the same change, or say in `KNOWN`'s comment why it's left out. That keeps the skill complete as the project grows.

Then decide the scope with the owner if it isn't obvious. The policy is [09-updates.md](../../../docs/spec/09-updates.md):

| Trigger | What moves | Target |
|---|---|---|
| Routine, monthly | Go and Rust patch releases, modules and crates, Alpine package updates, crun/BIRD point releases | Monthly release |
| Security advisory | Only what fixes it, by the [severity table](../../../docs/spec/09-updates.md#security-patching) | 72 hours or 2 weeks |
| Alpine stable release | The branch (area A), with everything that follows | Within about 8 weeks (D-18) |
| A new LTS kernel series reaches the branch | Area B, the "new series" path | Planned work, not routine |

A minor Go or Rust release (1.27 to 1.28) or a new kernel series is never part of a routine bump. Ask the owner first.

## 2. The order

Move things in this order, because later steps build on earlier ones: **A** Alpine branch, **B** kernel, **C** Alpine packages, **D** our own builds, **E** Go, **F** Rust. Skip any area with nothing to move. Read each area's "also touches" list even when the change looks trivial.

### A. The Alpine release (branch move)

Pins: `ALPINE_BRANCH` in [image/platform.conf](../../../image/platform.conf), and the dates in [image/branches/support.conf](../../../image/branches/support.conf).

1. **Support dates first.** Copy each branch's end date from Alpine's releases page into `support.conf`, with the date you read it in its header comment. A release's manifest carries it as `alpine-eol`. This applies even with no branch move.
2. **Move the branch.** Follow [image/branches/README.md](../../../image/branches/README.md) (A-603): the old default's `packages.lock`, `packages.manifest` and `budget.conf` move to `image/branches/<old>/`, and the new branch's are made with `UPDATE_MANIFEST=1` (area C). Write a `packages.replace` for anything the new branch names differently, and read the old one. Drop a branch directory once its support has ended and no supported box runs it.
3. **Also touches:**
   - The build VM. [setup-builder.sh](../../../image/build/setup-builder.sh) wants an Alpine VM *of the image's branch*. Rebuild or upgrade it (see [test/os/README.md](../../../test/os/README.md)).
   - [patch-init.sh](../../../image/build/patch-init.sh) (A-82). Run it alone on a copy of the new branch's `usr/share/mkinitfs/initramfs-init` before building. It stops on an import line it doesn't recognise.
   - libnetfilter_conntrack: `APORTS_REF` in [build-libnfct.sh](../../../image/build/build-libnfct.sh) is a `<branch>-stable` commit, so take the new branch's (area D).
   - crun: [build-container-component.sh](../../../image/build/build-container-component.sh) fetches the recipe at the aports commit `APORTS_REF` and checks it against `crun/APKBUILD` in supply.pins, and its header says which builder it runs on. The libraries linked into it, the compiler and Go are locked in `image/build/container-component.lock` and checked like `packages.lock`: moving any of them means `UPDATE_MANIFEST=1` on the builder, reading what changed, and copying the lock back (A-2345). The builder has no Go: `flintwall-ctr` is built on the PC by `image/build/build-ctr.sh` (the toolchain `go.mod` pins) and passed as `CTR_BINARY`, and the lock's `go-` line is read from that binary (A-2835), so a Go update means a new binary and a lock update.
   - [09-updates.md](../../../docs/spec/09-updates.md#moving-between-alpine-releases): its "what can break" table (musl, OpenRC, mkinitfs, `/usr` merge, apk format). Check each row against the new release notes.
   - Daemon config checks: each daemon's own checker (`unbound-checkconf`, `chronyd -p`, `sshd -t`, `nft -c`, keepalived's and conntrackd's) on generated config, since new versions remove options.
   - OS test 16 (the cross-release upgrade) needs both branches' files.
   - The README's text about which branch Flintwall launches on, and [08-os-platform.md](../../../docs/spec/08-os-platform.md)'s package table.

### B. The kernel (linux-lts)

Pins: `linux-lts-*` and `zfs-lts-*` in `packages.lock`, which move together. They're taken only on purpose, with `UPDATE_MANIFEST=1`, since Alpine moves the kernel about weekly and deletes the old one.

**A point release in the same series** (6.18.63 to 6.18.70) is area C. Run the build, and the allowlist is re-resolved: a module name that has gone fails the build. Read the series' changelog for anything in [image/modules.allow](../../../image/modules.allow).

**A new LTS series** (6.18 to 7.x; `scripts/deps-check.sh` row "edge: next series?" says when Alpine edge has one). Everything above, and:

- Work through the revisit lists, run each one's test on the new kernel, and record each result next to it:
  - [13-roadmap.md "Revisit at the next LTS kernel"](../../../docs/spec/13-roadmap.md#revisit-at-the-next-lts-kernel), such as TCP-AO for BGP (A-628): check `CONFIG_TCP_AO`, lift the refusal, run T-BGP-7's AO cases.
  - [m13-plan.md "Revisit when the image moves to a newer LTS kernel"](../../../docs/design/containers-plan.md#revisit-when-the-image-moves-to-a-newer-lts-kernel): the container workarounds, each with its test.
- Code comments that name the old series are claims about the kernel. Grep for the old series (`grep -rn '6\.18' internal cmd image test --include=*.go --include=*.sh`) and check each one: the Landlock ABI and its TCP-only limits in `internal/addon/sandbox`, the io controller's files (`io.bfq.weight` and `io.weight`), and setsockopt options "audited against Linux 6.18". Update the comment and its code, or record why it still holds.
- The settings catalogue. Rows omitted or refused because "the kernel lacks" something can now be possible: `grep -rln -iE 'kernel lacks|not set|6\.18' docs/spec/settings`. Per CLAUDE.md, ask the owner about anything newly possible (A-114).
- OpenZFS: `zfs-lts` must exist for the new series on the branch. If the ZFS version moves too, see `pool-compat` under area C.
- Full network lab and OS tests, on IPv4 and IPv6. Different kernel code runs on each.

### C. Alpine's packages, on the same branch

Pins: [image/packages.lock](../../../image/packages.lock) (name, version and release), [packages.manifest](../../../image/packages.manifest) (what's pulled in), and [packages.txt](../../../image/packages.txt) (what's asked for). The same three exist per branch in `image/branches/<branch>/`.

1. Build with `UPDATE_MANIFEST=1`. With `run-all.sh` it's `UPDATE_MANIFEST=1 sh test/os/run-all.sh binaries sync setup build` (see [test/os/README.md](../../../test/os/README.md)). Copy the written lockfile and manifest back. For another branch, set `BUILD_BRANCH=<branch>`.
2. `git diff image/packages.lock image/packages.manifest` and read every line:
   - **A package added or removed in the manifest** is a dependency change. Find out why, since T-OS-2's nothing-else check will catch anything unexplained.
   - `linux-lts`, `zfs-lts`: area B.
   - `zfs`: `pool-compat` in [release.conf](../../../image/release.conf) (A-342) moves **only on purpose**, once every retained boot environment and ZFSBootMenu's ZFS can read the new features. Usually it stays put.
   - `libnetfilter_conntrack`: ours is `-r100` or higher (A-774). If Alpine's base version moves, rebuild ours (area D).
   - `openssh`, `unbound`, `chrony*`, `nftables`, `kea*`, `ppp*`, `conntrack-tools`: read the release notes for removed options and changed defaults, and run their config checks.
   - `musl`, `openrc`, `mkinitfs`, `busybox`: boot tests.
   - `ca-certificates-bundle`, `intel-ucode`, `amd-ucode`, `linux-firmware-*`: no code change, but say in the commit that they moved.
3. **Size.** The build fails over [budget.conf](../../../image/budget.conf). Raising it is the owner's call, recorded as a decision with the measured size (as A-463 was). Never raise it to make a build pass.

### D. What we build ourselves

Each of these is pinned by a recipe commit and SHA-256s in [image/build/supply.pins](../../../image/build/supply.pins) (A-890), so a move is: fetch the new recipe, **read its diff**, replace the pins and the date, and rebuild. Before any version bump of a patched package, follow [image/patches/README.md](../../../image/patches/README.md): check upstream for each patch, drop ours if upstream has fixed it, or update the patch header's checked date.

| Component | Pins | Also touches |
|---|---|---|
| BIRD | `APORTS_REF`, the `pkgver` guard (3.4.0) and `COMMITS` in [build-bird.sh](../../../image/build/build-bird.sh); `bird/*` in supply.pins | Our 9 patches and upstream's fixes taken by commit: drop each that the new release contains. A change to either list raises `OURS_REL` in build-bird.sh and the lockfile's `bird` and `bird-openrc` lines with it (`-r105` now, A-3580); a new version starts again at `OURS_REL=0`. The net tests fail on any BIRD crash in the kernel log (requireBIRD's watch), so run the OSPF, BGP and BFD lab tests on the new build. `internal/bird/conf` cites the grammar by version (`grep -rn '3\.4\.0' internal/bird`), so re-check each cited rule and the status parser against the new release. Memory spike tests in `test/spikes/memory` (valgrind). The version list `inBIRDRestartSafe` in `internal/recon/bird/bird.go` and the test's `birdInPlaceOK` (A-3087): a new version goes on both only after ten runs of `TestP5OSPFInstanceStopsWithBFD` on it with the gate off in a local build, with no abort (print-fatal-signals) and the same BIRD pid; until then a router id or area change on an OSPF instance with BFD restarts the daemon. Install the new build on the lab VMs with `test/lab/install-image-bird.sh` first. BIRD moves only when we choose (09-updates), and the `pkgver` guard stops the build on a new version so our patches are rechecked first (D-80) |
| keepalived | `APORTS_REF` in [build-keepalived.sh](../../../image/build/build-keepalived.sh); `keepalived/*` in supply.pins | HA tests (M12). Its config check on generated config |
| libnetfilter_conntrack | `APORTS_REF` (a `<branch>-stable` commit) and the `pkgver` guard (1.1.1) in [build-libnfct.sh](../../../image/build/build-libnfct.sh); `libnfct/APKBUILD` | Our patch. `packages.lock` names our `-r1nn` release. `08-conntrackd-sync.sh` on both families |
| crun | `CRUN_VERSION` and `APORTS_REF` in [build-container-component.sh](../../../image/build/build-container-component.sh); `crun/APKBUILD` in supply.pins | The build stops unless the pinned recipe is exactly that version, so they move together: take the new aports commit that has the version, read the recipe's diff, replace the commit, the pin line and its date (`scripts/deps-check.sh` shows the pinned and the branch's version). Seccomp profile (`internal/container/oci`) against new syscalls. T-CT tests. Container component version |
| ZFSBootMenu | `ZBM_VERSION`, `ZBM_SRC_SHA256`, `ZBM_BUILDER_SHA256`, and the build container's `ZBM_BUILDER_DIGEST` and `ZBM_BUILDER_IMAGE_ID` (A-2250), in [platform.conf](../../../image/platform.conf) | Run [patch-zbm.sh](../../../image/build/patch-zbm.sh) alone on the new tag's source first (A-840). Its ZFS must read every feature `pool-compat` allows. OS tests 04 and 05. To move the container: read the new digest from the registry (`podman pull` it on the builder, then `podman image inspect --format '{{.Digest}} {{.Id}} {{.Created}}'`), replace both pins and the date, and check the menu still builds byte for byte the same on two builders (A-2251: dracut's reproducible mode depends on the container's dracut) |

### E. Go

Pins: `toolchain go1.x.y` and `go 1.x` in [go.mod](../../../go.mod); the modules in `go.mod` and `go.sum`; `vendor/`; and [third_party/go-l2tp](../../../third_party/go-l2tp/PATCHES.md).

1. **Toolchain.** Change the `toolchain` line. `run-all.sh` sets `GOTOOLCHAIN` to exactly it and refuses any other, and the image manifest records it as `go=`. Go fetches the pinned toolchain itself. Raise the `go` line (the language version) only on purpose, as it lets newer language features in.
2. **Modules.** `go get -u=patch ./...` for routine moves, or `go get <module>@<version>` per module for anything bigger, then `go mod tidy` and **`go mod vendor`**. `vendor/` must match `go.sum`, and is never edited by hand (A-1290). Read the changelog of every direct module that moved, especially netlink, conntrack, nflog and `x/crypto`.
   `github.com/miekg/dns` v1 (A-1574) is the DNS codec of `/tool/dns-lookup`, v1.1.62 when added, which also raised `golang.org/x/net` to 0.61.0 and added `x/mod` and `x/tools` as indirect modules. After a bump run `go test ./internal/recon/tool/` (the lookup tests read answers over UDP, TCP, TLS and HTTPS on both families) and T-TOOL-6. v2 is a different module path, so it is never a patch bump.
3. **go-l2tp** is a patched copy, not a module download (A-229). If upstream has a release newer than the one `go.mod` names, read its diff and re-apply each change in `PATCHES.md` by hand. Leave its own `go.mod` as upstream wrote it.
4. **Vulnerabilities:** `go run golang.org/x/vuln/cmd/govulncheck@latest ./...` and `env GOOS=linux go run golang.org/x/vuln/cmd/govulncheck@latest ./...`. Record what it reports and what was done.
5. **Checks:** `go build ./...`, `go vet ./...`, `env GOOS=linux go vet ./...`, `go test ./...`, and the network lab on both families.
6. `test/spikes/*/go.mod` are records of a past result. **Don't update them.**

### F. Rust

Pins: `rust-version` in [rust/Cargo.toml](../../../rust/Cargo.toml) (the exact rustc, A-765); crates in `rust/Cargo.lock` (A-801).

1. **Toolchain.** Change `rust-version`, and install that exact toolchain with its `x86_64-unknown-linux-musl` target (`rustup toolchain install <v> --target x86_64-unknown-linux-musl`). Anything that names the toolchain by version (a lab script's `RUSTUP_TOOLCHAIN`, a local setup note) moves with it: `git grep -n -F '<old version>'` finds the ones in the repo. CI reads `rust-version` itself. Read the release notes for lint changes: `cargo clippy` with the new toolchain often finds new warnings.
2. **Crates.** `cargo update` (or `-p <crate> --precise <v>`) from `rust/`, and read the `Cargo.lock` diff. A new crate in it is a new dependency: say what pulled it in. `ring` or `aws-lc-*` must not appear in the musl build (A-1267), since they need a C toolchain.
3. **Advisories:** `sh test/lab/rust-audit.sh` (needs `cargo-audit`; OPS-1).
4. **Checks:** host tests (`cargo test --locked` in `rust/`), `cargo clippy --locked --all-targets -- -D warnings`, the static musl release build (`cargo build --locked --release --target x86_64-unknown-linux-musl`, which reads `rust/.cargo/config.toml`), the break checks (`test/lab/mutate.pl`), and the licence test `go test ./test/repo/`, which reads the crates' licences.

### H. The docs site's tools

Pins: `HUGO_VERSION` and `PAGEFIND_VERSION` in [site/tools.pins](../../../site/tools.pins). `site/build.sh` refuses any other version.

1. Change the pin, install that version on the build machine, run `sh site/build.sh`, and read what changed in the built site.
2. Also touches: the download URLs and SHA-256s for each architecture in the same file (take each from the project's own release page and check it by hashing the download). Both CI ([docs-tools](../../../.github/actions/docs-tools/action.yml)) and the image build ([build-docs.sh](../../../image/build/build-docs.sh)) read them. The generated reference does not depend on the tools.

### I. The web UI (npm)

Pins: the exact versions in [ui/package.json](../../../ui/package.json), `ui/package-lock.json`, and `engines.node` (the Node the bundle is built with). The built bundle in `internal/web/ui` is committed, so a move that changes the build changes the bundle.

1. `npm --prefix ui outdated`, or the rows in section I of `scripts/deps-check.sh`. Move pins one group at a time (`npm install --save-exact <pkg>@<v>` in `ui/`), read the changelog of anything that renders (the component library, the table and virtual-list libraries) and of the build tools.
2. `npm audit` in `ui/`. Record what it reports and what was done.
3. **Checks:** in `ui/`: `npm run typecheck`, `npm test`, then `node scripts/build.mjs` to rebuild the bundle and commit it with the sources (`node scripts/build.mjs --check` is what CI runs, and `go test ./test/repo/` fails on a stale bundle). The browser tour is in [ui/README.md](../../../ui/README.md).
4. `test/mcpconform` is a separate Go module (the MCP conformance oracle, never in the image): `go -C test/mcpconform get -u ./... && go -C test/mcpconform mod tidy`, then run T-MCP-10 ([12-testing.md](../../../docs/spec/12-testing.md): `go test -tags mcpconform -run TestConformanceOracle ./internal/mcp/ -count=1 -v`).

## 3. Have I missed anything?

Run all of these before calling an update done:

- [ ] `scripts/deps-check.sh` again: everything you meant to move shows current, and section G is empty.
- [ ] **The old version strings are gone or explained.** For each version you moved, grep the repo for the old one, outside `vendor/`, `test/spikes/` and `test/os/evidence/`: `git grep -n -F '<old version>' -- ':!vendor' ':!test/spikes' ':!test/os/evidence'`. Each hit is updated, or is history that should keep the old number (a decision, a dated result).
- [ ] Docs that state versions: [image/README.md](../../../image/README.md) (Go, Rust, branch), [09-updates.md](../../../docs/spec/09-updates.md) examples, [08-os-platform.md](../../../docs/spec/08-os-platform.md), [patches/README.md](../../../image/patches/README.md) ("Against BIRD 3.4.0"), and the settings catalogue's kernel notes.
- [ ] Anything else that pins a version you moved: setup notes, lab scripts and local tooling configuration. A `git grep` for the old version string finds the ones in the repo.
- [ ] `release.conf`: `severity`, and `advisories` for a security release. On a security release, `security-floor` is set to the release's own version (A-810).
- [ ] `test/lab/rust-audit.sh` (the `rustaudit` stage of `run-all.sh`, or by hand) is clean, or each advisory is answered in the decision record (A-1267).
- [ ] The build is reproducible: two builds match (09-updates "Build pipeline", step 4).
- [ ] The OS tests ([test/os/README.md](../../../test/os/README.md)), the network lab, and the e2e suite, on **IPv4 and IPv6**, results written to a results file with the commit (skill `flintwall-record`). Only then merge through `flintwall-merge`.

## 4. Record it

Use skill `flintwall-record` for formats and numbering.

- A decision (A-nnn) for anything chosen: a new kernel series, an Alpine branch move, a Go/Rust minor version, a budget raise, a dropped or new patch, a pin left behind on purpose with the reason.
- The Progress table in [13-roadmap.md](../../../docs/spec/13-roadmap.md#progress) if a revisit item closed.
- The dates in `support.conf`, `supply.pins` and the patch headers are part of the record, so keep them current.
- One pull request per area, its title saying old to new for each pin and what the diff review found, like `Go 1.27.3 to 1.27.4; x/crypto 0.58.0 to 0.59.0 (govulncheck clean)`.

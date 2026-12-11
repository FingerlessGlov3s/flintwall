> **Not adopted (decision A-5769).** No Alpine package download has failed, so the project keeps no mirror for now. The inventory and findings below stay true; build the mirror only if rebuilding an old release, the GPL source obligation or an upstream outage needs it.

# The project's source mirror: audit and design

The design for step 1 of the release process ([docs/maintainers/release.md](../maintainers/release.md)): a copy, kept by the project, of everything the image's build downloads, so that a release build fetches nothing from any upstream host. Written before any of it is built. Nothing here is decided until the owner answers the questions at the end; once answered, each answer becomes a decision row.

Why now: the spike that built the image on a GitHub-hosted runner (REL-BUILD-1, on the `release-build-spike` branch, not yet on master) lost one build to an upstream refusal (HTTP 403 from the BIRD project's GitLab host to BusyBox's `wget` in the builder VM, intermittent), and could not build from the repo's lockfile at all, because `image/packages.lock` had drifted from Alpine's mirror within days (`mdev-conf-4.10-r0` gone, `-r1` in its place). Both are faults of depending on upstream hosts at build time. Neither is a limit of the runner.

## What was read

- The build: `image/build/` (`setup-builder.sh`, `build-ours.sh`, `build-bird.sh`, `build-keepalived.sh`, `build-libnfct.sh`, `build-rootfs.sh`, `build-docs.sh`, `make-zbm.sh`, `build-container-component.sh`, `build-ctr.sh`, `supply-lib.sh`, `lock-lib.sh`, `supply.pins`, `container-component.lock`), `image/platform.conf`, `image/packages.lock`, `site/tools.pins`, `test/os/run-all.sh`'s build stage.
- CI: `.github/workflows/` (`ci.yml`, `ci-vm.yml`, `docs.yml`, `deps-watch.yml`), `.github/actions/docs-tools`, `test/ci/` on master, and on `release-build-spike`: `build-image.yml`, `.github/actions/build-in-vm`, `test/ci/vm-test.sh`, `vm-prepare.sh`, `vm-build-guest.sh`, `relbuild-binaries.sh`, `wget-shim.sh`, and the REL-BUILD-1 section of `test/spikes/README.md`.
- The pinned aports recipes, fetched from Alpine's GitHub mirror of aports at the pinned commits: all four hash to their `supply.pins` lines, and their `source=` lines name the upstream tarballs listed below.
- abuild's own source (`abuild.in`, `abuild-fetch.c`, master branch): `abuild-fetch` skips a download when the file is already in `SRCDEST`, and `DISTFILES_MIRROR` is tried before the recipe's URL **and then falls back to it** on failure. Whether Alpine 3.24's abuild has exactly this code is (unverified); the `SRCDEST` skip is old.
- Alpine's v3.24 `main` and `community` indexes, fetched on 2026-12-11, to size the mirror (below).
- GitHub's documentation, fetched on 2026-12-11: [About releases](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases) ("Up to 1000 release assets may be associated with a single release", "Each file included in a release must be under 2 GiB", "There is no limit on the total size of a release, nor bandwidth usage"), [REST rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api) (`GITHUB_TOKEN`: 1,000 requests per hour per repository; content-generating requests: no more than 80 a minute and 500 an hour), and [immutable releases](https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/immutable-releases) (assets and tag can't change after publication; a deleted immutable release's tag name can't be reused; an attestation is generated).

## 1. Every network fetch of the build

**Verified** says whether the bytes are compared with something held in this repository before use. **Override** is what exists today to point the fetch elsewhere.

### The image build (in the builder)

| # | What | Host | Pinned by | Verified | Override today |
|---|---|---|---|---|---|
| 1 | Alpine packages of the image (`apk --root`, `build-rootfs.sh`) | `dl-cdn.alpinelinux.org` | `packages.lock`: name and version only, no hash | Alpine's signed `APKINDEX` (keys from the builder); the version list after install | `MIRROR=` (any apk repository root) |
| 2 | Builder packages (`setup-builder.sh`: ZFS userland, `alpine-sdk`, podman, xorriso, curl and more) | `dl-cdn.alpinelinux.org` | **none** | Alpine's signature only | the builder's `/etc/apk/repositories` |
| 3 | abuild's build dependencies (`abuild -r`: bison, flex, ncurses-dev, readline-dev, linux-headers, the keepalived and libnfct makedepends, gcc) | `dl-cdn.alpinelinux.org` | **none** | Alpine's signature only | the builder's repositories |
| 4 | aports recipes and their local files for BIRD, keepalived, libnetfilter_conntrack | `gitlab.alpinelinux.org` (spike: rewritten to `raw.githubusercontent.com`) | aports commit, and SHA-256 per file in `supply.pins` | yes, `supply_verify` | `APORTS_REF` only (the host is fixed) |
| 5 | BIRD 3.4.0 tarball | `bird.nic.cz` (fetched by abuild) | the pinned recipe's `sha512sums` | yes, by abuild | none (abuild's `SRCDEST`, `DISTFILES_MIRROR`) |
| 6 | BIRD's four upstream fix patches | `gitlab.nic.cz` | SHA-256 in `supply.pins` | yes | `UPSTREAM=` (base URL) |
| 7 | keepalived 2.4.3 tarball | `www.keepalived.org` (abuild) | recipe `sha512sums` | yes, by abuild | none |
| 8 | libnetfilter_conntrack 1.1.1 tarball | `www.netfilter.org` (abuild) | recipe `sha512sums` | yes, by abuild | none |
| 9 | Hugo 0.170.0, Pagefind 1.6.0 | `github.com` releases | SHA-256 in `site/tools.pins` | yes, `supply_expect` | `DOCS_TOOLS` (a pre-filled cache), or on `PATH` |
| 10 | ZFSBootMenu `zbm-builder.sh` | `github.com` releases | `ZBM_BUILDER_SHA256` | yes, every run | a copy already in `ZBM_BUILD_DIR` |
| 11 | ZFSBootMenu source for the tag | `github.com` archive | `ZBM_SRC_SHA256` | yes | a copy already in `ZBM_BUILD_DIR` |
| 12 | ZFSBootMenu build container | `ghcr.io` | manifest digest and image id in `platform.conf` | yes | a local image of that digest |
| 13 | What the ZFSBootMenu container fetches while it runs | (unverified) | — | — | runs with `--network=host`, so it could; never proved not to |

### Outside the builder (runner or development PC)

| # | What | Host | Pinned by | Verified | Override today |
|---|---|---|---|---|---|
| 14 | Alpine minirootfs for the builder VM (`vm-test.sh`) | `dl-cdn.alpinelinux.org` | **none**: "latest" from `latest-releases.yaml` | against a SHA-256 read from the same host, so not independently | `MIRROR=` |
| 15 | The Go toolchain (`GOTOOLCHAIN` from `go.mod`, or `setup-go`) | `proxy.golang.org` / `go.dev` | `toolchain go1.27.4` | yes, by the go command against `sum.golang.org` | `GOPROXY`, `GOTOOLCHAIN=local` |
| 16 | Go modules | none at build: `vendor/` is committed (`vendor/modules.txt`), so the build uses it | `go.sum` | yes | — |
| 17 | The Rust toolchain (`rustup toolchain install`) | `static.rust-lang.org` | `rust-version` in `rust/Cargo.toml` | by rustup's manifest hashes, fetched from the same host (unverified whether it checks a signature) | `RUSTUP_DIST_SERVER` |
| 18 | Rust crates (`cargo build --locked`) | `index.crates.io`, `static.crates.io` | `Cargo.lock` checksums | yes | `cargo vendor` and a source replacement (not used) |
| 19 | npm for the web UI | none at build: the built UI is committed in `internal/web/ui` (A-4241) | `ui/package-lock.json` (CI's `npm ci` only) | yes, integrity hashes | — |
| 20 | Runner packages: QEMU, zstd, e2fsprogs, brotli (`apt-get`) | the runner image's Ubuntu archive | **none** | apt's signature only | — |
| 21 | Actions (`checkout`, `upload-artifact`, `setup-go`, `cache`) | `github.com` | full commit SHA | yes, by the runner | — |

`build-container-component.sh` (not part of the image, so not a release build's step today) fetches crun's recipe (pinned, verified, row 4's mechanism), crun's tarball from `github.com` (recipe `sha512`, with a `CRUN_TARBALL` override already), and its build packages from the builder's mirror, checked by version against `container-component.lock` (no hash).

### Findings

- **F1. The lockfile has no hashes.** `packages.lock` is name-version, and so is `container-component.lock`. Release step 5 says `lock-lib.sh` "checks every package against the lockfile hash": it doesn't. `lock-lib.sh` compares version lists, and only the container component uses it. Today a package's bytes are trusted because Alpine signed the index, with keys copied from the builder (row 14's unpinned minirootfs). Release step 5's sentence needs correcting when the mirror is built.
- **F2. The builder is unlocked** (rows 2, 3, 14). Its packages, abuild's build dependencies and its base are whatever Alpine has that day. They compile BIRD, keepalived and libnetfilter_conntrack, which the image ships, and make the ISO. This drifts silently; the image's lockfile only drifts loudly.
- **F3. The upstream tarballs (5, 7, 8) have no override.** abuild fetches them itself. `DISTFILES_MIRROR` would be tried first, but abuild falls back to the upstream URL, so it can't make a build fail closed; a file put in `SRCDEST` beforehand can.
- **F4. Row 13 is unproved.** The ZFSBootMenu container runs with the host's network. Nothing shows it makes no fetch.
- **F5. The 403 is an availability fault, not an integrity one.** Every source file is already pinned by a hash in the repo (rows 4 to 12). What is missing is a place the build can always reach.
- Unverified fetches with no repo pin are rows 2, 3, 14 and 20. Rows 15, 17 and 18 are pinned by their own ecosystems' checksums.

## 2. The spike's workarounds

`test/ci/wget-shim.sh`, first on the builder VM's `PATH` (`vm-prepare.sh` puts it there), does three things. Each stands in for a part of the mirror:

| Workaround | Why it was needed | What replaces it |
|---|---|---|
| Rewrites `gitlab.alpinelinux.org/alpine/aports/-/raw/<commit>/` to `raw.githubusercontent.com/alpinelinux/aports/<commit>/` | Alpine's GitLab answers hosted runners with HTTP 418 | The recipe files are in the mirror; `supply.pins` already checks them wherever they come from |
| Retries a failed fetch three more times (5, 15, 45 s) | `gitlab.nic.cz` answered one run with 403, later runs with 200 | One host the project relies on anyway (GitHub, which also runs the workflow) |
| Sends the plain `-q [-T s] -O file url` form through curl | BusyBox's `wget` met the 403 on every try in one run; curl from the same runner never did | Nothing: no upstream fetch is left to make |

`vm-prepare.sh`'s test role carries a second, simpler copy of the rewrite. Once the mirror is used, both go, and the VM can be run with no route out at all, which is the proof (slice 3).

## 3. The design

### The rule

A release build reads every input from a directory of files that have been downloaded from the project's mirror and checked against hashes **committed in this repository**. The build scripts take inputs from that directory and from nowhere else: a file that isn't there stops the build, with its name. No script falls back to an upstream URL when a mirror is given. Alpine's own repositories are read only by the dependency-update step that resolves a new lockfile, which is also the step that fills the mirror.

### Two anchors, not one

The mirror is untrusted storage. A build trusts a file because:

- **Alpine packages**: its SHA-256 is in a committed sums file (new, below), **and** apk checks it against Alpine's signed `APKINDEX`, which is mirrored too and listed in the sums file. A bad creation job could write wrong hashes into the pull request that commits them, but it can't make Alpine's signature cover a package Alpine didn't build.
- **Source inputs**: the hashes that exist today (`supply.pins`, the recipes' `sha512sums`, `platform.conf`, `site/tools.pins`), each committed when the pin was moved, independently of any mirror.

So no new trust is placed in the mirror, or in the job that fills it.

### What is mirrored, and how it is held

Three sets, each a release of its own, named by the hash of the committed file that lists it, so a name says exactly what it holds:

| Release (prerelease, never latest) | Holds | Listed and hashed by |
|---|---|---|
| `packages-<h>` | The image's `.apk` files exactly as `packages.lock` names them (Alpine's only: ours are built in the build), and the two signed `APKINDEX.tar.gz` they were resolved from | `image/packages.sums` (new) |
| `builder-<h>` | The builder's: the minirootfs, the packages `setup-builder.sh` and the VM need, abuild's build dependencies, the container component's build packages, and their two indexes | `image/build/builder.sums` (new) |
| `inputs-<h>` | Every source file: the aports recipe files (4), the BIRD, keepalived, libnetfilter_conntrack and crun tarballs (5, 7, 8), the four BIRD patches (6), Hugo and Pagefind (9), ZFSBootMenu's script, source and build container as a `podman save` archive (10 to 12) | The existing pins; `image/build/inputs.list` (new) names each file, its URL and which pin covers it |

`<h>` is the first 16 hex digits of the SHA-256 of the listing file. A sums line is `<sha256>  <size>  <path>`, where path is the file's place in the layout the build reads (`main/x86_64/linux-lts-6.18.67-r0.apk`, `bird/bird-3.4.0.tar.gz`). Release step 5 calls the first release `packages-<lockfile hash>`; the lockfile can't be the key, because it holds no hashes (F1) and two resolutions could give one lockfile with different bytes.

Each set is uploaded as **a few tar archives, not one asset per file**: the image's packages are one archive, the builder's one or two, the inputs one. The listing file still has a line per member, and each member is checked after unpacking. Reasons, from the documentation: a release holds at most 1,000 assets, and content-generating requests are capped at 500 an hour, so one asset per `.apk` (about 150 for the image, up to about 320 for the builder) would come close to the hourly cap in a single creation run, with retries. An archive also avoids any question of how GitHub renames asset names with characters such as `+` (`libstdc++`), which this design doesn't need to answer (unverified how it does). An archive must be under 2 GiB; the creation job splits a set into parts below 1.5 GiB and fails if it can't.

Sizes, from Alpine's v3.24 indexes on 2026-12-11: the 152 Alpine packages of today's lockfile that are still on the mirror total **223 MB** (`linux-lts` 147 MB, `zfs-lts` 35 MB, `intel-ucode` 15 MB). The builder's set, by a rough dependency walk of the indexes (it takes the first provider, so it overcounts), is at most **323 packages and 1.15 GB** (unverified). The inputs are tens of megabytes plus the ZFSBootMenu container archive, whose size is (unverified). Releases have no total size or bandwidth limit, so a new set per lockfile, even when one package changed, is acceptable.

On the same day, 152 of the lockfile's 153 Alpine lines were still on the mirror: only `mdev-conf-4.10-r0` had gone. Drift is one package at a time, but one is enough to stop a build.

### How a mirror is made

One workflow, `mirror.yml`, run by a maintainer (`workflow_dispatch`) on the main repository or a fork, from the default branch's workflow file. Two jobs, so the job that runs the build's scripts can't write anything:

1. **resolve** (`contents: read`): in the builder VM (the spike's machinery), with Alpine's repositories, runs the builder's setup and the image's root file system with `UPDATE_MANIFEST=1` and apk's cache kept (`--cache-dir`, in place of today's `--no-cache` for this step only), fetches every source input by its URL and checks it against its pin, and writes: the new `packages.lock` and manifest, `packages.sums`, `builder.sums`, and the archives. An input whose pin doesn't match stops the job. It uploads all of that as the run's artefact.
2. **publish** (`contents: write`, `GITHUB_TOKEN` only, no other secret): downloads the artefact, checks every archive member against the listing files once more, creates each release as a **draft**, attaches the archives, then publishes it as a prerelease with `--latest=false`. A release whose name already exists is left as it is (it holds the same bytes by construction) and the job says so.

The new lockfile and listing files come back as a pull request (or, on master today, a maintainer's commit, as the project takes commits now), read like any other dependency move: the package diff in `packages.lock` is what a reviewer reads. The mirror is built the same hour the lockfile is resolved, so the window in which Alpine can delete a package between the two is gone. A release can't be built until its listing files are on the branch it is built from.

`inputs-<h>` changes only when a pin changes, so the same job makes it when `inputs.list` names a set no release holds yet.

### How a build uses it

On the runner, before the VM starts, one script, `test/ci/fetch-mirror.sh <dir>`, downloads the three releases named by the committed listing files from `https://github.com/<repository>/releases/download/<tag>/<asset>` with curl (an anonymous download, not an API call, so the API rate limits don't apply; (unverified) that release downloads carry no limit of their own), unpacks them, checks every member against its listing line, and refuses any file that isn't listed and any listed file that is missing. The directory goes into the VM on the existing 9p share. `MIRROR_REPOSITORY` chooses the repository; it defaults to the one the workflow runs in.

Inside the builder, one variable, `SUPPLY_DIR`, names that directory, and each script honours it:

| Script | With `SUPPLY_DIR` set |
|---|---|
| `vm-test.sh` | The minirootfs is the one in `$SUPPLY_DIR/builder/`, checked against `builder.sums`, not "latest" from Alpine; `MIRROR` is the local builder repository |
| `vm-prepare.sh`, `setup-builder.sh` | `/etc/apk/repositories` names only the local builder repository |
| `supply-lib.sh` | A new `supply_fetch URL DEST PREFIX/FILE` copies `$SUPPLY_DIR/inputs/PREFIX/FILE`, or fetches the URL when no `SUPPLY_DIR` is set; with it set, a missing file stops the build and the URL is never tried. Then `supply_verify` as today |
| `build-bird.sh`, `build-keepalived.sh`, `build-libnfct.sh` | Recipe files and BIRD's patches through `supply_fetch`; the upstream tarball copied into abuild's `SRCDEST` before `abuild` runs, checked against the recipe's `sha512`, so abuild finds it and fetches nothing (F3). Not `DISTFILES_MIRROR`, which falls back to upstream |
| `build-rootfs.sh` | `MIRROR=$SUPPLY_DIR/packages` (already supported); the build checks every `.apk` in it against `packages.sums` first |
| `build-docs.sh` | Hugo and Pagefind through `supply_fetch` (in place of its own `fetch`) |
| `make-zbm.sh` | The script and source through `supply_fetch`; the container by `podman load` from the archive, then the existing image-id check; run with `--network=none` once that is proved to work (F4) |
| `build-container-component.sh` | `CRUN_TARBALL` from the inputs (the override exists) |

`run-all.sh` in the lab takes the same `SUPPLY_DIR`, so the lab's builds and CI's read the same bytes. Without `SUPPLY_DIR` every script behaves as today, so a contributor with no mirror can still build, and is told the build isn't a release build.

### When something is missing

Fail closed, every time, naming the file:

- A listing file names a release that doesn't exist, or an archive that isn't in it: `fetch-mirror.sh` stops before the VM starts.
- A member's hash differs, or a member isn't listed: stop. Nothing partial is left for the build.
- A script asks `supply_fetch` for a file the directory doesn't have: stop. No upstream retry.
- apk needs a package the local repository doesn't hold (the resolution differs from the one recorded): apk fails, and the build with it.
- `build-rootfs.sh`'s version check against `packages.lock` stays as the second check.

The remedy is the same in each case: run `mirror.yml`, which resolves afresh, and commit what it writes.

### Go, Rust and npm

- **npm** is outside the image build: the built UI is committed. Nothing to do.
- **Go modules** are vendored. Nothing to do.
- **The Go toolchain** comes from `proxy.golang.org`, checked by the go command against `sum.golang.org`; **Rust crates** from crates.io, checked against `Cargo.lock`; **the Rust toolchain** from `static.rust-lang.org`, checked by rustup. These are all checked against hashes that come from the repo or from a transparency log, so they are availability risks, not integrity ones, on hosts built for this traffic, and they run on the runner, not in the VM. The design allows a fourth set, `toolchains-<h>`, holding the Go toolchain archive, the Rust components for the pinned version and a `cargo vendor` archive of the crates; `relbuild-binaries.sh` would then use `GOTOOLCHAIN=local` with the unpacked Go and a cargo source replacement. Recommended later (slice 4), not first: none of them has failed a build.

### Retention and pruning

GitHub sets no quota on release storage. Keep every set a published `vX.Y.Z` release was built from for as long as that release is offered, and longer for the GPL's source obligation (the `packages-` set is part of it, though it isn't the corresponding source: see Q6). Each release's manifest records the three set names it was built from. A small `mirror-prune.yml` (dispatch, `contents: write`) deletes only sets that no published release names and that are older than 30 days. With immutable releases turned on, a deleted set's tag name can't be used again; since names are hashes, a set is only ever remade with the same contents, so the prune job must never delete a set a branch still names (it checks the default branch's listing files too). Whether immutability covers prereleases is (unverified).

### The fork and the public repository

The workflows are the same. On a fork, `mirror.yml` fills the fork's own releases with its own `GITHUB_TOKEN`; or a fork's build sets `MIRROR_REPOSITORY` to the public repository and reads its mirror anonymously, which is safe because every byte is checked against the fork's own committed listing files. The mirror holds only public upstream artefacts, the listing files only package names, sizes and hashes, and nothing from a real network goes in. Release step 5's text stays true once "lockfile hash" reads "the hash of `image/packages.sums`".

## 4. Slices

| Slice | What | Stops | Size (estimate) | Lab pass |
|---|---|---|---|---|
| **1. Inputs** | `supply_fetch` and `SUPPLY_DIR` in `supply-lib.sh`; the three package scripts, `build-docs.sh`, `make-zbm.sh` (script and source, not the container yet) use it; tarballs into `SRCDEST`; `inputs.list`; `mirror.yml` making `inputs-<h>` only; `fetch-mirror.sh`; the shim's rewrite and curl path removed from the builder role. Unit tests of `supply_fetch` (missing file fails, hash mismatch fails, no URL tried with `SUPPLY_DIR`, each with a positive control) | The 403, and the 418 | about 400 lines, one Sonnet branch | Yes: a lab build (`run-all.sh` build stage) with `SUPPLY_DIR`, and one without, since it changes the package builds; then one `build-image` run on the fork |
| **2. Packages** | `packages.sums` and `builder.sums`; the resolve job's apk cache; `packages-<h>` and `builder-<h>`; `build-rootfs.sh` and the VM reading only the local repositories; the pinned minirootfs | The lockfile drift, and the builder's silent drift (F2) | about 600 lines | Yes: a lab build from the local repository, and the fork's two-build comparison (REL-BUILD-1's open item) from one mirror |
| **3. No route out** | The ZFSBootMenu container from the archive, `--network=none` for it; the builder VM started with QEMU's `restrict=on` so it has no route out; the build passes, and a control run with one input removed fails naming it | Proves the rule; closes F4 | about 150 lines | Yes, on the fork (CI) and one lab build |
| **4. Toolchains and retention** | `toolchains-<h>` (Q4), the prune workflow, the release manifest naming its sets, release.md's step 1 and 5 text | Upstream outages on the runner side | about 300 lines | No lab pass for the toolchains (runner only); the prune job's dry run on the fork |
| **5. GPL source** | If Q6 is yes: the corresponding source of every shipped Alpine package (Alpine's distfiles and the aports recipe at each package's commit) as `sources-<h>` | The source obligation | about 300 lines, and a size measurement first (the kernel's source alone is large) | No |

Slices 1 and 2 together stop both failures seen so far. **Recommendation: build slice 1 first**, as it is small, it alone stops the failure that ended a build, and it needs no new package format; then slice 2 before the first release workflow, then 3. Slice 2 is the one that changes how every package reaches the image, so it gets the fuller lab pass.

## Questions for the owner

1. **Name the package release by the hash of a new `image/packages.sums`, not of `packages.lock`?** Recommended: yes. The lockfile holds no hashes, so it can't say which bytes.
2. **Upload each set as a few tar archives rather than one asset per file?** Recommended: yes. The 500-an-hour cap on content-generating requests, and the 1,000-asset limit, are close to one asset per `.apk`.
3. **Does the mirror hold the builder's own packages, minirootfs and abuild's build dependencies too (a `builder-<h>` set and `builder.sums`)?** Recommended: yes. Without it a release build still fetches from Alpine, and the compiler that builds BIRD drifts silently.
4. **Go and Rust toolchains and crates: mirror them (slice 4), or accept their own checksummed hosts as the one exception?** Recommended: mirror them in slice 4, and record the exception until then.
5. **The ZFSBootMenu build container: mirror it as a `podman save` archive, or keep pulling it from `ghcr.io` by digest?** Recommended: mirror it, so the builder needs no route out; the image-id check stays.
6. **Should the mirror also carry the corresponding source of every GPL package the image ships?** Recommended: yes, as slice 5, before the first public release.
7. **Retention: keep every set a published release names, and prune others after 30 days?** Recommended: yes.
8. **Turn on immutable releases for the repository?** Recommended: yes. Sets are named by their content, so no tag name ever needs reusing.
9. **The runner's own packages (QEMU and the like, from the runner image's archive): accept as part of the runner, with versions written to the build log?** Recommended: yes.

# Releasing Flintwall

How a release is built, signed and published, and the policy for the keys that sign it. For the design behind it, see [09-updates.md](../spec/09-updates.md) (the signed image, the build pipeline, key rotation) and [github-setup.md](github-setup.md) for the repository's settings.

Each section says what exists today and what is planned. Anything marked **planned** is not built.

## What exists today

- **Signatures** ([internal/update/sign](../../internal/update/sign/sign.go)): minisign's "ED" form, Ed25519 over a BLAKE2b-512 hash, with a second signature over a trusted comment. A file can be checked by hand with `minisign -Vm` from the public key. Secret keys are the project's own plain file made by `fw-release keygen`, so today nothing signs from hardware.
- **Trust list** ([internal/update/trust](../../internal/update/trust/trust.go)): the image carries the list. A key has roles, `image` (per channel, `testing` or `stable`), `index` and `keychain`. Any number of keys may hold a role, and any one trusted key holding it is enough to sign. A `testing` key can't sign a `stable` image.
- **Key changes**: adding or revoking a key is a numbered statement signed by a key already holding `keychain`, and an added key signs its own. Every release carries the whole chain, so a box that skipped releases walks it from the keys it has. The image's own list never loses a key.
- **The tools**: `fw-release` (keygen, pack, verify, inspect, minisig, statement, index) runs on the build machine and never on a box. `image/build/make-release.sh` signs through it ([image/README.md](../../image/README.md)).

So the format already allows redundancy: several keys, any one enough. What is missing is signing on hardware, and the policy below.

## The release process

This is the design. The pipeline steps are those of [09-updates.md](../spec/09-updates.md#build-pipeline).

1. **Resolve.** The lockfile ([image/packages.lock](../../image/packages.lock)) names every package by name and version, and holds no hashes. Alpine deletes superseded packages within days, so a lockfile goes stale: refresh it deliberately, as its own dependency update with its tests, before a release build. The project keeps no copy of the packages or the upstream sources for now. That means an old release can't be rebuilt once Alpine has dropped a package, and the source obligation for GPL software needs another answer before the first public release.
2. **Build, on a GitHub-hosted runner.** There is no self-hosted runner. The workflow is [build-image.yml](../../.github/workflows/build-image.yml), run by hand with `contents: read` and no secrets. The build scripts ([image/build](../../image/build)) need an Alpine builder with root and the userland ZFS tools, and a hosted runner gives that as an Alpine builder VM under KVM (hosted Linux runners expose `/dev/kvm`): the `ci-vm` machinery (`test/ci/vm-test.sh` with `VM_ROLE=build`) boots the image's own kernel and runs [vm-build-guest.sh](../../test/ci/vm-build-guest.sh), which builds our own packages, the docs site, the root file system, ZFSBootMenu, the installer media and the release file, and stops at the first stage that fails. No ZFS kernel module, loop device or privileged container is needed ([REL-BUILD-1](../../test/spikes/README.md#rel-build-1-the-images-build-on-a-github-hosted-runner-2026-12-10)). The Go and Rust programs are built on the runner, with the toolchains the repository pins, and given to the VM.
   - **Two builds, one lockfile.** Build A and build B run on two runners at the same time, both from `image/packages.lock` and its manifest exactly as committed. Neither can resolve packages afresh, so a lockfile that has drifted from Alpine's mirror stops both at the root file system's stage, and the run fails: the lockfile is refreshed on its own, then the run is repeated. Every file the build fetches from an upstream host is checked against the hashes committed in `image/build/supply.pins` and `site/tools.pins`; there is no project mirror for now.
   - **Timing, disk.** The measured run is under "Where it stands". The spike's serial builds took about 11 minutes a job; the runner's disk is not an issue (under 8 GB of its 83 GB free, with the VM's disk file at about 7.5 GB).
   - **The throwaway key.** The release file is signed by a key the first job makes, which is shared by both builds (a signature depends on its key) and is not in the image's trust list, so no real key is anywhere near a build. Nothing the workflow makes is a release. The real signing is step 4.
   - **What is compared**, byte for byte by [relbuild-compare.sh](../../test/ci/relbuild-compare.sh): `zfsbootmenu.efi`, the root file system's tar, the ZFS-module tar, the package list and the lock, the installer EFI file, the ISO, the USB image, the update file (`.fwi`, signature included, as Ed25519 is deterministic) and the 16 files of programs and versions beside them. A build that lacks any of them fails, whatever the other has. If only the `.fwi` differs, its content without the signature blocks is compared as well and the result says so. Our own `.apk` files are listed beside the hashes and not compared: `abuild` makes a fresh signing key on each builder, so they differ, and what they install does not.
   - **The wget shim.** The builder's `wget` is [wget-shim.sh](../../test/ci/wget-shim.sh), which does three jobs and logs each fetch on one line with the client it used: it reads Alpine's GitLab aports URLs from Alpine's GitHub copy (GitLab answers a hosted runner with HTTP 418; the build's pins check the contents); it sends the plain `wget -q [-T n] -O file url` form through curl (an upstream host answered BusyBox's wget in the VM with HTTP 403 and curl with 200); and it tries a failed fetch again at 5, 15 and 45 seconds, then fails the build. It and the comparison, and the guest script, have tests that can fail (`test/image/wget-shim-test.sh`, `relbuild-compare-test.sh`, `build-guest-test.sh`), which the workflow runs before it starts the builds.
   - **Where it stands.** REL-BUILD-2 (run 48745265114, one pair on one day, [test/spikes/README.md](../../test/spikes/README.md#rel-build-2-two-builds-on-hosted-runners-from-the-committed-lockfile-match-byte-for-byte-2026-12-11)): both builds, from the committed lockfile, gave identical `zfsbootmenu.efi`, root file system tar, ZFS-module tar, package list, lock, installer EFI, ISO, USB image, `.fwi` (signature included) and 16 program files, 0 of 26 names differing. Side by side, each build's job took about 7.5 minutes (programs on the runner about 1.5 minutes, the builder VM's own file system about 1 minute, the VM run about 4.5 minutes of which our own packages 90 s, ZFSBootMenu 25 to 30 s and the rest 15 to 30 s each), the whole run 9 minutes, and the runner kept 83 of 87 GB free. All 19 fetches in the VM went through curl on their first try. Not shown: repeat pairs or a pair on another day, a build whose upstream host refuses the runner (the retry path has only its unit test), a drifted lockfile in a real run, the container route, and signing with a real key (the build never sees one).
3. **Verify and test.** Two independent builds must match byte for byte. The docs build is one place they could not, as its search index followed the file system's order; `build-docs.sh` now indexes a sorted copy on a tmpfs (so it needs root and GNU tar), and the `docs-repro` job of `ci.yml` checks it on file systems with different orders. The test suite and the Rust dependency audit run against that image. An advisory is fixed or answered in writing first.
4. **Sign, locally, on hardware keys.** The release workflow doesn't sign. A maintainer fetches the built artefacts, checks them, signs with `fw-release` using a hardware key (see below), and uploads the signed files. The release and `stable` keys never go to GitHub.
5. **Publish, on GitHub Releases.** Everything is a release asset, so no storage credential exists:
   - a `vX.Y.Z` release carries the installer ISO and USB image (the bare installer EFI file is a build artefact the reproducibility check compares, and is not published), the update image (`.fwi`), manifest, SBOM, lockfile, test report and signatures, and a signed `SHA256SUMS` covering the ISO, images and packages for download tools;
   - the rolling `updates` release holds every `.fwi` and notes file under its own name, and the signed index (`index.json` and `index.json.minisig`). A box reads `<source>/<file>`, and a file name has no path, so one source must be one folder: a per-version release can't be one. Each image is uploaded to both its version's release and `updates`, and old testing builds are pruned from `updates` and the index (a release holds at most 1000 assets, from memory);
   - the same index is also served from the Pages site at `https://flintwall.org/update`, which is the first source a box tries. It is signed by the online `index` key and expires within 14 days, so a scheduled job re-signs and republishes both copies well before that (A-5756). Repointing that name later moves the project off one Git host without touching a box.
6. **Check it as a box would.** `fw-release verify` and `fw-update verify` on the published file, and `minisign -Vm` on the Ed25519 signature, before announcing.

The workflow that does steps 1 to 3 and 5 is `release.yml`, **planned**, and it uses the `release` environment described in [github-setup.md](github-setup.md#the-release-environment-later): a required reviewer, tags matching `v*` only, and the one secret `INDEX_SIGNING_KEY`.

## Signing keys

### Policy

The aim is that losing or breaking a key never stops releases and never strands a box.

- The project holds **two, ideally three, hardware keys**: YubiKey 5C, firmware 5.7 or later preferred. One is kept off-site as the spare.
- The image's trust list holds all of them from the first public release, each with the `keychain` and `image` roles on every channel.
- **Any one key signs a release alone.** Never all of them, and no M-of-N threshold: that would let one lost key block releases, which is the opposite of the aim.
- **A broken key**: nothing needs doing. Sign with another.
- **A lost key**, which someone could find and misuse: sign a revocation statement for it with a surviving key, and publish it in the next release's key chain. Announce it through the project's channels.
- **A stolen key**: the same, then follow the stolen-key row in [09-updates.md](../spec/09-updates.md#what-can-go-wrong): a box that installed a release signed by it is wiped and reinstalled.
- **Replacements** are made at leisure: generate on a new device, and add its key with a statement signed by a surviving key, and by the new key itself.
- The online `index` key is a software key in the `release` environment. A hardware `keychain` key grants its `index` role and can grant it again, so leaking it can't sign images.
- The development and test keys are test-only. The public image ships only the hardware keys.
- Keys are generated on the device. Each identity's public keys and the device's serial number are recorded in this file once they exist. PINs, PUKs and management keys are never written in the repository.

### Hardware signing

Planned, not yet built. `fw-release` gains a signer interface beside the file-key one:

- **Ed25519 on the device**: the YubiKey 5C's PIV applet through PKCS#11 (Yubico's `ykcs11`, `CKM_EDDSA`), firmware 5.7 or later. For an older 5-series key, the OpenPGP applet's Ed25519 through `gpg-agent` is the fallback.
- **A spike** proves that a signature made on the device verifies with the project's verifier and with `minisign -Vm`, and counts the touches a release needs, or uses a touch policy of "cached".
- A unit test with software stand-ins, a trust-list test of a release signed by key B after key A is revoked, and one maintainer-run check on real keys, whose result is recorded in [test/spikes/README.md](../../test/spikes/README.md).

### Hybrid signatures

Planned, not yet built. Ed25519 alone isn't safe against a quantum computer. The key exchange the box's TLS and SSH already offer (X25519MLKEM768 and its SSH counterpart) protects sessions, not signatures. The signature counterpart is ML-DSA (FIPS 204), so release signing gets a second algorithm:

- Every release, index and key-chain statement carries two signatures from the same identity: the existing minisign-form Ed25519, so by-hand checks keep working, and an ML-DSA-65 signature over the same data.
- A box accepts a file only if **both** verify against one trusted identity, so breaking one algorithm isn't enough. A file with only one valid half is refused.
- A trust-list entry gains an `mldsa=` public key. Ids and roles don't change. Go's standard library (`crypto/mldsa`, Go 1.27) provides ML-DSA, so no new dependency is needed.
- The YubiKey 5C has no ML-DSA. Each identity is therefore the Ed25519 key generated on the YubiKey, plus an ML-DSA-65 key wrapped to that same YubiKey (encrypted to its PIV key-agreement slot) and unwrapped in memory for one signing run, then zeroed. It can't be used without the key, its PIN and a touch.
- Each YubiKey is a complete identity, so either alone still signs a release. When devices with ML-DSA are generally available, a new identity can move it onto the device through the normal key-chain add, with no format change.
- This is settled before the first public release, while no boxes are in the field.

### Rotation and loss

Follow [09-updates.md](../spec/09-updates.md) (key rotation, and the failure-mode rows for a lost and a stolen key). The steps, once the hardware exists, are recorded here:

1. Revoke: `fw-release statement` with a surviving key, add it to the chain, and ship it in the next release.
2. Add: generate on the new device, `fw-release statement` signed by a surviving key and by the new key.
3. Update the recorded identities below, and the image's trust list at the next build.

If every key is lost, boxes can't walk the chain, and users must install a new trust list by hand. That is why there are at least two keys in different places.

### Recorded identities

None yet. When the keys exist, each gets a row: name, device serial, Ed25519 public key (and the ML-DSA one once built), roles, channels and where the device is kept.

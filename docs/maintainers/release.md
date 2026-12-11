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

1. **Resolve and mirror.** The lockfile ([image/packages.lock](../../image/packages.lock)) names every package. Alpine deletes superseded packages within days, so each release keeps its own copy of the exact `.apk` files and the upstream source tarballs. They are the project's copy for rebuilding an old release, and part of the source obligation for GPL software.
2. **Build, on a GitHub-hosted runner.** There is no self-hosted runner. The build scripts ([image/build](../../image/build)) need an Alpine builder with root and the userland ZFS tools. The first of the two routes tried works, a spike result ([REL-BUILD-1](../../test/spikes/README.md#rel-build-1-the-images-build-on-a-github-hosted-runner-2026-12-10)): an Alpine builder VM under KVM (hosted Linux runners expose `/dev/kvm`), built by the `ci-vm` machinery (`test/ci/vm-test.sh` with `VM_ROLE=build`), runs every stage in about 5 minutes (about 11 for a whole job), uses under 8 GB of the runner's 83 GB free, and needs no ZFS kernel module, no loop devices and no privileged container. The VM also lets a subset of the OS tests (boot, install, update, revert) run in CI. The privileged-container route was not tried. Two independent builds on two runners matched byte for byte for ZFSBootMenu, the boot environment's module tar, the package list and every program, and **did not match** for the root file system's tar, and so for the installer media and the `.fwi`. The cause was found: Pagefind's search index in the docs site follows the order the file system lists the HTML files in (ext4 orders a directory by a hash seeded per file system), not the content, so each builder VM made another index. A plain runner builds the docs identically every time, which hid it. The spike branch's fix, building the index on a sorted tmpfs, gives one result on four different file systems, and is not yet shown in a full two-build comparison: the third build stopped when an upstream host (the BIRD patches' `gitlab.nic.cz`) refused BusyBox's `wget` in the VM with HTTP 403, a refusal curl did not meet. So the steps between this and a release workflow are the project's source mirror in front of every upstream fetch (step 1 already plans it: a build must not depend on a host that can refuse a runner), and the lockfile drifting from Alpine within days (the build stops on it, correctly); neither is a runner limit. A self-hosted runner is not needed.
3. **Verify and test.** Two independent builds must match byte for byte. The test suite and the Rust dependency audit run against that image. An advisory is fixed or answered in writing first.
4. **Sign, locally, on hardware keys.** The release workflow doesn't sign. A maintainer fetches the built artefacts, checks them, signs with `fw-release` using a hardware key (see below), and uploads the signed files. The release and `stable` keys never go to GitHub.
5. **Publish, on GitHub Releases.** Everything is a release asset, so no storage credential exists:
   - a `vX.Y.Z` release carries the installer ISO and USB image, the update image (`.fwi`), manifest, SBOM, lockfile, test report and signatures, and a signed `SHA256SUMS` covering the ISO, images and packages for download tools;
   - a `packages-<lockfile hash>` release, a prerelease and never marked latest, holds that lockfile's `.apk` set and source tarballs. A build points `MIRROR=` at it, and `image/build/lock-lib.sh` checks every package against the lockfile hash;
   - the signed update index the boxes fetch is a fixed asset on a `channel-index` release, or on the Pages site. It is signed by the online `index` key, which expires within 14 days.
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

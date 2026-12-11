#!/bin/sh
# Tests: the script the release build's builder VM runs (test/ci/vm-build-guest.sh), on a made-up tree whose build
# scripts are stubs. A stage that fails ends the build at that stage, however it fails (a stage that failed once
# read as a pass, as set -e does not hold in a function called from a || list), so no later stage runs and the
# result says which stage it was; the lockfile is the checkout's, whatever the environment says; the update
# file's signature blocks are left out of its "unsigned" hash, and its content is not. The all-passing run is
# the positive control for each.
#   sh test/image/build-guest-test.sh
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
GUEST=$here/test/ci/vm-build-guest.sh
fails=0
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

# The tree the guest finds in the VM: the checkout in $ROOT/src, with programs and a key beside it.
mktree() {
	ROOT=$t/$1 SHARE=$t/$1-share
	rm -rf "$ROOT" "$SHARE"
	S=$ROOT/src
	mkdir -p "$S/image/build" "$S/site" "$S/cmd/flintwalld" "$S/internal" "$S/relbuild-bin" "$S/relbuild-key" "$SHARE"
	printf 'a-1.0-r0\nb-2.0-r0\n' >"$S/image/packages.lock"
	printf 'a\nb\n' >"$S/image/packages.manifest"
	for p in flint flint-auth flintwall-connlog flintwall-hook flintwall-kea-hook flintwall-logd flintwall-web flintwalld \
		fw-addon-run fw-notify fw-platform fw-release fw-update go-version rust-version schema-version; do
		echo "program $p" >"$S/relbuild-bin/$p"
	done
	echo key >"$S/relbuild-key/release.key"
	printf "VERSION='0.1.0'\nSOURCE_DATE_EPOCH='1700000000'\nGIT_COMMIT='0123456789abcdef'\nCOPY_OUTPUTS='1'\n" >"$SHARE/env"
	# Each stub notes that it ran (and what the environment said about the lockfile), fails when FAIL_AT names it,
	# and otherwise makes what the real script makes.
	stub() { # stub <name> <body>
		printf '#!/bin/sh\necho "%s UPDATE_MANIFEST=${UPDATE_MANIFEST:-unset} ALLOW_NEWER=${ALLOW_NEWER:-unset}" >>"$RAN"\n[ "${FAIL_AT:-}" != %s ] || { echo "stub %s fails" >&2; exit 3; }\n%s\n' "$1" "$1" "$1" "$2" >"$S/image/build/$1.sh"
	}
	stub build-ours ''
	stub build-docs 'mkdir -p "$OUT/docs-$VERSION" && echo page >"$OUT/docs-$VERSION/index.html"'
	stub build-rootfs 'echo rootfs >"$OUT/rootfs-$VERSION.tar"; echo zfs >"$OUT/rootfs-$VERSION.zfs-modules.tar"
cp image/packages.manifest "$OUT/rootfs-$VERSION.packages"
if [ -n "${DRIFT:-}" ]; then echo c-3.0-r0 >"$OUT/rootfs-$VERSION.lock"; else cp image/packages.lock "$OUT/rootfs-$VERSION.lock"; fi'
	stub make-zbm 'echo zbm >"$OUT/zfsbootmenu.efi"'
	stub make-installer 'echo i >"$OUT/flintwall-$VERSION-installer.efi"; echo iso >"$OUT/flintwall-$VERSION.iso"; echo usb >"$OUT/flintwall-$VERSION-usb.img"'
	# The update file: a 16-byte header, 2048 bytes of signature slots (SIG, repeated), then the content (BODY).
	stub make-release 'f="$OUT/flintwall-$VERSION-x86_64.fwi"
printf "HEADERHEADERHEAD" >"$f"
awk "BEGIN { for (i = 0; i < 2048; i++) printf \"%s\", ENVIRON[\"SIG\"] }" >>"$f"
printf "%s" "${BODY:-content}" >>"$f"'
}

# run <tree> [VAR=value ...]: the guest on that tree; sets $rc (its exit status) and reads its files.
run() {
	mktree "$1"
	shift
	RAN=$ROOT/ran
	: >"$RAN"
	rc=0
	env GUEST_ROOT="$ROOT" GUEST_SHARE="$SHARE" GUEST_TEST=1 RAN="$RAN" SIG=a "$@" sh "$GUEST" >"$ROOT/console" 2>&1 || rc=$?
	O=$SHARE/out
	# sha256sum marks a binary-mode name with a "*" in Git for Windows, where this test is also run.
	[ ! -f "$O/hashes.txt" ] || sed -i "s/^\([0-9a-f]\{64\}\) \*/\1  /" "$O/hashes.txt"
}
ran() { sed 's/ .*//' "$RAN" | tr '\n' ' '; }
stage_rc() { awk -F'\t' -v s="$1" '$1 == s { print $3 }' "$O/stages.tsv"; }

# 1. All passes: the control for the rest.
run pass
check "a build whose stages all pass runs them in order" '[ "$(ran)" = "build-ours build-docs build-rootfs make-zbm make-installer make-release " ]'
check "and exits 0, with rc 0 and every stage's exit code 0" '[ "$(cat "$O/rc")" = 0 ] && [ "$(cut -f1,3 "$O/stages.tsv" | tr "\t\n" "= ")" = "sync=0 ours=0 docs=0 rootfs=0 zbm=0 installer=0 release=0 " ]'
check "every output is hashed, with the 16 programs" '[ "$(grep -c "  out/" "$O/hashes.txt")" = 10 ] && [ "$(grep -c "  bin/" "$O/hashes.txt")" = 16 ]'
check "the hashes are of the files" '[ "$(grep "  out/zfsbootmenu.efi\$" "$O/hashes.txt" | cut -d" " -f1)" = "$(sha256sum "$ROOT/build/out/zfsbootmenu.efi" | cut -d" " -f1)" ]'
check "the outputs are copied with COPY_OUTPUTS=1" '[ -f "$O/artifacts/flintwall-0.1.0-x86_64.fwi" ] && [ -f "$O/artifacts/rootfs-0.1.0.lock" ]'
check "nothing is missing" '[ ! -s "$O/hashes-missing.txt" ]'

# 2. A stage fails: the build ends there, with that stage named, whichever stage it is.
all="build-ours build-docs build-rootfs make-zbm make-installer make-release"
for failing in build-ours build-docs build-rootfs make-zbm make-installer make-release; do
	run "fail-$failing" FAIL_AT=$failing
	before=""
	for s in $all; do
		[ "$s" = "$failing" ] && break
		before="$before$s "
	done
	check "a failing $failing stops the build there: nothing after it runs" '[ "$(ran)" = "$before$failing " ]'
	check "and rc is 1, and the stage's own exit code is not 0 in stages.tsv" 'stage=$(awk -F"\t" "\$3 != 0 { print \$1 }" "$O/stages.tsv"); [ "$(cat "$O/rc")" = 1 ] && [ "$(echo "$stage" | wc -l | tr -d " ")" = 1 ] && [ -n "$stage" ] && [ "$(tail -n 1 "$O/stages.tsv" | cut -f1)" = "$stage" ]'
	check "the failure is in the console" 'grep -q "stub $failing fails" "$ROOT/console"'
done
check "the failing stage of the last case is release (the stage names are the stages')" '[ "$(stage_rc release)" != 0 ] && [ "$(stage_rc installer)" = 0 ]'

# 3. A stage whose last command passes after an earlier one failed: the lockfile that drifted. The root file
# system's script is stubbed to pass and write another package list, which the stage's own check refuses.
run drift DRIFT=1
check "a root file system with other packages than the checkout's lockfile fails the build" '[ "$(cat "$O/rc")" = 1 ] && [ "$(stage_rc rootfs)" != 0 ] && [ "$(ran)" = "build-ours build-docs build-rootfs " ]'
check "and says why" 'grep -q "not the commit.s image/packages.lock" "$ROOT/console"'

# 4. The checkout is the lockfile's only source, whatever the environment asks.
run nomanifest UPDATE_MANIFEST=1 ALLOW_NEWER=1 BUILD_BRANCH=v3.23
check "UPDATE_MANIFEST, ALLOW_NEWER and BUILD_BRANCH from the environment don't reach the build scripts" '! grep -q "UPDATE_MANIFEST=1\|ALLOW_NEWER=1" "$RAN" && grep -q "^build-rootfs UPDATE_MANIFEST=0 ALLOW_NEWER=unset" "$RAN"'
check "the lockfile is the checkout's, unchanged" 'cmp -s "$ROOT/build/image/packages.lock" "$ROOT/src/image/packages.lock" && cmp -s "$ROOT/build/image/packages.manifest" "$ROOT/src/image/packages.manifest"'

# 5. The update file without its signature blocks.
run sig-a SIG=a
cp "$O/hashes.txt" "$t/h-a"
run sig-b SIG=b
cp "$O/hashes.txt" "$t/h-b"
run body-b SIG=a BODY=other
cp "$O/hashes.txt" "$t/h-c"
fwi() { grep "  out/flintwall-0.1.0-x86_64.fwi$1\$" "$2" | cut -d' ' -f1; }
check "other signature blocks make another update file" '[ "$(fwi "" "$t/h-a")" != "$(fwi "" "$t/h-b")" ]'
check "and the same unsigned hash" '[ -n "$(fwi .unsigned "$t/h-a")" ] && [ "$(fwi .unsigned "$t/h-a")" = "$(fwi .unsigned "$t/h-b")" ]'
check "other content makes another unsigned hash (control)" '[ "$(fwi .unsigned "$t/h-a")" != "$(fwi .unsigned "$t/h-c")" ]'
check "the same inputs make the same hashes" '[ -n "$(fwi "" "$t/h-a")" ] && run sig-a2 SIG=a && [ "$(fwi "" "$t/h-a")" = "$(fwi "" "$O/hashes.txt")" ]'

if [ "$fails" = 0 ]; then
	echo "all passed"
else
	echo "$fails failed"
	exit 1
fi

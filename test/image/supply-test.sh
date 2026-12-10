#!/bin/sh
# Tests for the supply-chain checks of the image build (A-890): the
# recipes and builder script the package scripts download must match a pin in the repo, and the
# build must never regenerate the recipe's checksums from what it downloaded.
#   sh test/image/supply-test.sh        needs only sh, sha256sum, sha512sum, awk
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
B=$here/image/build
fails=0
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }
# expect_pass/expect_fail "name" cmd...
expect_pass() { n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
expect_fail() { n=$1; shift; if "$@" >/dev/null 2>&1; then bad "$n"; else ok "$n"; fi; }

# --- the library
if [ ! -f "$B/supply-lib.sh" ]; then
	bad "image/build/supply-lib.sh exists"
else
	. "$B/supply-lib.sh"
	mkdir "$t/d"
	printf 'recipe\n' >"$t/d/APKBUILD"
	printf 'init\n' >"$t/d/x.initd"
	pins=$t/pins
	{
		echo "$(sha256sum "$t/d/APKBUILD" | cut -d' ' -f1)  c/APKBUILD"
		echo "$(sha256sum "$t/d/x.initd" | cut -d' ' -f1)  c/x.initd"
	} >"$pins"
	# (supply_verify dies with exit, so each call runs in a subshell)
	expect_pass "good files match their pins (positive control)" sh -c ". '$B/supply-lib.sh'; supply_verify '$pins' c '$t/d' APKBUILD x.initd"
	printf 'tampered\n' >"$t/d/x.initd"
	expect_fail "a tampered file is refused" sh -c ". '$B/supply-lib.sh'; supply_verify '$pins' c '$t/d' APKBUILD x.initd"
	printf 'init\n' >"$t/d/x.initd"
	printf 'other\n' >"$t/d/y.patch"
	expect_fail "a file with no pin is refused" sh -c ". '$B/supply-lib.sh'; supply_verify '$pins' c '$t/d' APKBUILD x.initd y.patch"
	expect_fail "a missing file is refused" sh -c ". '$B/supply-lib.sh'; supply_verify '$pins' c '$t/d' APKBUILD nothere"
	expect_fail "an empty pins file is refused" sh -c ". '$B/supply-lib.sh'; : >'$t/empty'; supply_verify '$t/empty' c '$t/d' APKBUILD"
	expect_pass "supply_expect accepts the right hash (positive control)" sh -c ". '$B/supply-lib.sh'; supply_expect '$t/d/APKBUILD' $(sha256sum "$t/d/APKBUILD" | cut -d' ' -f1) builder"
	expect_fail "supply_expect refuses another hash" sh -c ". '$B/supply-lib.sh'; supply_expect '$t/d/APKBUILD' $(printf x | sha256sum | cut -d' ' -f1) builder"
	expect_fail "supply_expect refuses an empty hash" sh -c ". '$B/supply-lib.sh'; supply_expect '$t/d/APKBUILD' '' builder"

	# sums: the recipe's own lines stay as they were, ours are appended
	cat >"$t/d/APKBUILD" <<'EOS'
pkgname=x
sha512sums="
aaaa  x-1.tar.gz
bbbb  x.initd
"
EOS
	printf 'ours\n' >"$t/d/ours.patch"
	( . "$B/supply-lib.sh"; supply_append_sums "$t/d/APKBUILD" "$t/d/ours.patch" ) >/dev/null 2>&1
	want=$(sha512sum "$t/d/ours.patch" | cut -d' ' -f1)
	if grep -q '^aaaa  x-1.tar.gz$' "$t/d/APKBUILD" && grep -q '^bbbb  x.initd$' "$t/d/APKBUILD" &&
		grep -q "^$want  ours.patch\$" "$t/d/APKBUILD" && [ "$(tail -1 "$t/d/APKBUILD")" = '"' ]; then
		ok "supply_append_sums keeps the recipe's hashes and adds ours"
	else
		bad "supply_append_sums keeps the recipe's hashes and adds ours"
	fi
fi

# --- the scripts use it (the findings themselves)
for s in build-bird.sh build-keepalived.sh build-libnfct.sh; do
	if grep -v '^[[:space:]]*#' "$B/$s" | grep -q 'abuild checksum'; then bad "$s doesn't run abuild checksum"; else ok "$s doesn't run abuild checksum"; fi
	if grep -q 'supply_verify' "$B/$s"; then ok "$s verifies its downloads against the pins"; else bad "$s verifies its downloads against the pins"; fi
done
if grep -q 'supply_expect.*ZBM_BUILDER_SHA256' "$B/make-zbm.sh"; then ok "make-zbm.sh checks zbm-builder.sh against ZBM_BUILDER_SHA256"; else bad "make-zbm.sh checks zbm-builder.sh against ZBM_BUILDER_SHA256"; fi
if grep -Eq '^ZBM_BUILDER_SHA256=[0-9a-f]{64}$' "$here/image/platform.conf"; then ok "platform.conf pins ZBM_BUILDER_SHA256"; else bad "platform.conf pins ZBM_BUILDER_SHA256"; fi
# The build container by digest (A-2250): pinned, run by that digest with no pull, and its image id checked.
if grep -Eq '^ZBM_BUILDER_DIGEST=sha256:[0-9a-f]{64}$' "$here/image/platform.conf" && grep -Eq '^ZBM_BUILDER_IMAGE_ID=sha256:[0-9a-f]{64}$' "$here/image/platform.conf"; then ok "platform.conf pins the ZFSBootMenu build container by digest and image id"; else bad "platform.conf pins the ZFSBootMenu build container by digest and image id"; fi
nc=$(grep -v '^[[:space:]]*#' "$B/make-zbm.sh")
if printf '%s\n' "$nc" | grep -q 'IMG=\$ZBM_BUILDER_IMAGE@\$ZBM_BUILDER_DIGEST' && printf '%s\n' "$nc" | grep -q '"\$BUILDER" .*-i "\$IMG" .*--pull=never' &&
	printf '%s\n' "$nc" | grep -q '\[ "\$got" = "\$ZBM_BUILDER_IMAGE_ID" \]'; then ok "make-zbm.sh runs the build container by its pinned digest and checks its image id"; else bad "make-zbm.sh runs the build container by its pinned digest and checks its image id"; fi
# The initramfs inside the menu is reproducible across builders (A-2251).
if printf '%s\n' "$nc" | grep -q '^reproducible="yes"$'; then ok "make-zbm.sh asks dracut for a reproducible initramfs"; else bad "make-zbm.sh asks dracut for a reproducible initramfs"; fi
if [ -s "$B/supply.pins" ] && [ -z "$(grep -v "^#" "$B/supply.pins" | grep -Ev "^[0-9a-f]{64}  [a-z]+/[A-Za-z0-9._-]+$")" ]; then ok "supply.pins is well formed"; else bad "supply.pins is well formed"; fi

# --- The containers component's recipe, and any other script that downloads
# Every build script that downloads something sources the library and checks what it fetched against a
# pin; none fetches a recipe from a branch (which moves) rather than a commit.
for f in "$B"/*.sh; do
	n=$(basename "$f")
	grep -v '^[[:space:]]*#' "$f" | grep -Eq '(^|[^a-z])wget ' || continue
	if grep -q 'supply-lib.sh' "$f" && grep -Eq 'supply_(verify|expect)' "$f"; then ok "$n sources supply-lib.sh and checks its downloads"; else bad "$n sources supply-lib.sh and checks its downloads"; fi
	if grep -v '^[[:space:]]*#' "$f" | grep -Eq 'aports/-/raw/[^$]*-stable|aports/-/raw/[$]\{?ALPINE'; then bad "$n fetches no recipe from a branch"; else ok "$n fetches no recipe from a branch"; fi
done
if grep -v '^[[:space:]]*#' "$B/build-container-component.sh" | grep -q 'supply_verify.*crun.*APKBUILD' && grep -q '  crun/APKBUILD$' "$B/supply.pins"; then ok "crun's recipe is pinned in supply.pins and checked"; else bad "crun's recipe is pinned in supply.pins and checked"; fi
if grep -Eq '^APORTS_REF=\$\{APORTS_REF:-[0-9a-f]{40}\}' "$B/build-container-component.sh"; then ok "the containers build names an aports commit"; else bad "the containers build names an aports commit"; fi

echo "$fails failed"
[ "$fails" -eq 0 ]

#!/bin/sh
# Builds libnetfilter_conntrack with our patch (A-84): Alpine's main/libnetfilter_conntrack recipe at
# the image's release, with image/patches/libnetfilter_conntrack/*.patch added to its source list,
# released as r100 and up so it's chosen over Alpine's. OUT/repo is the repository build-rootfs.sh
# takes as OURS, which packages.lock requires (A-774).
# Without it conntrackd aborts with nf_conntrack_timestamp=1, which Flintwall turns on. Run on the
# builder, as a user in the abuild group with a signing key, or as root (below). Writes the .apk
# files to OUT.
#
#   OUT=/root/m12/out/libnfct APORTS_REF=e15f85eaef7839e4970f79a067b818a266529c0b sh image/build/build-libnfct.sh
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${OUT:?set OUT}
# The recipe is pinned by commit (supply.pins holds the hashes of what it fetches): a branch name would move.
APORTS_REF=${APORTS_REF:-e15f85eaef7839e4970f79a067b818a266529c0b}
. "$here/image/build/supply-lib.sh"
PINS=$here/image/build/supply.pins
# As root, as the OS tests' builder runs it, the build runs as fwbuild (supply_as_build_user): abuild
# wants a user, and the library's own test_filter waits for ever as root (the lab, 2026-11-12).
if [ "$(id -u)" = 0 ]; then
	supply_as_build_user "$0" "$OUT" APORTS_REF
	exit 0
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

echo "--- recipe: aports $APORTS_REF main/libnetfilter_conntrack"
wget -q -O "$work/APKBUILD" "https://gitlab.alpinelinux.org/alpine/aports/-/raw/$APORTS_REF/main/libnetfilter_conntrack/APKBUILD"
supply_verify "$PINS" libnfct "$work" APKBUILD
for p in $(sed -n 's/^\s*\([A-Za-z0-9._-]*\.patch\)$/\1/p' "$work/APKBUILD"); do
	wget -q -O "$work/$p" "https://gitlab.alpinelinux.org/alpine/aports/-/raw/$APORTS_REF/main/libnetfilter_conntrack/$p"
	supply_verify "$PINS" libnfct "$work" "$p"
done

grep -q '^pkgver=1.1.1$' "$work/APKBUILD" || { echo "the recipe isn't 1.1.1: recheck our patch against upstream first"; exit 1; }
extra=""
for p in "$here"/image/patches/libnetfilter_conntrack/*.patch; do
	cp "$p" "$work/"
	extra="$extra $(basename "$p")"
done
if grep -q '^source="' "$work/APKBUILD"; then
	awk -v extra="$extra" '
		/^source="/ { insrc = 1 }
		insrc && /"$/ { sub(/"$/, ""); print; n = split(extra, a, " "); for (i = 1; i <= n; i++) print "\t" a[i]; print "\t\""; insrc = 0; next }
		{ print }
	' "$work/APKBUILD" > "$work/APKBUILD.new" && mv "$work/APKBUILD.new" "$work/APKBUILD"
fi
grep -q 'fix-nfct-copy-timestamp-event.patch' "$work/APKBUILD" || { echo "our patch isn't in the recipe's source list"; exit 1; }
pkgrel=$(sed -n 's/^pkgrel=//p' "$work/APKBUILD")
sed -i "s/^pkgrel=.*/pkgrel=$((pkgrel + 100))/" "$work/APKBUILD"

cd "$work"
supply_append_sums APKBUILD $(for p in "$here"/image/patches/libnetfilter_conntrack/*.patch; do basename "$p"; done)
abuild -r -P "$work/repo"
mkdir -p "$OUT"
find "$work/repo" -name 'libnetfilter_conntrack-*.apk' -exec cp {} "$OUT/" \;
# And as a repository build-rootfs.sh takes as OURS: the packages with abuild's signed index, and the
# public key that signed it.
supply_publish_repo "$work/repo" "$OUT"
echo "--- built"
ls -l "$OUT"
grep -A10 '^sha512sums=' APKBUILD > "$OUT/sha512sums"

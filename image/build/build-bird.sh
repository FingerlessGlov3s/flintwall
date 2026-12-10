#!/bin/sh
# Builds BIRD 3.4.0 the way D-78 and D-80 say: Alpine edge's community/bird recipe, through abuild,
# on the image's Alpine release, with --disable-libssh, the recipe's own two patches, our nine from
# image/patches/bird/, and upstream's fixes that 3.4.0 doesn't have, fetched by commit
# (test/spikes/memory/README.md#birds-repository-on-2026-11-05). Run on the builder, as root (it builds as
# fwbuild) or as a user in the abuild group with a signing key installed (abuild-keygen -a -i -n).
# Writes the .apk files to OUT, and OUT/repo, the repository build-rootfs.sh installs it from (OURS).
#
#   OUT=/root/m1/out/bird APORTS_REF=<commit of aports, default the pinned one> sh image/build/build-bird.sh
#
# Upstream's commits are fetched as patches from its git web view and kept beside ours in the
# recipe, each checked against supply.pins before use (the recipe's own sha512sums pin the tarball, and
# only ours are added to them: nothing is recomputed from a download). RPKI is in (A-358), so its two fixes come too.
# Flowspec's isn't taken, as flowspec isn't used.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${OUT:?set OUT}
# Pinned by commit; supply.pins holds the hashes of what is fetched from it (A-890).
APORTS_REF=${APORTS_REF:-ad6be0faa8ca2707e8b32faeb95b24d2f70aedee}
. "$here/image/build/supply-lib.sh"
PINS=$here/image/build/supply.pins
# As root, as the OS tests' builder runs it, the build runs as fwbuild (supply_as_build_user), as
# build-libnfct.sh's does.
if [ "$(id -u)" = 0 ]; then
	supply_as_build_user "$0" "$OUT" APORTS_REF UPSTREAM COMMITS
	exit 0
fi
UPSTREAM=${UPSTREAM:-https://gitlab.nic.cz/labs/bird/-/commit}
COMMITS=${COMMITS:-"40e011d04 c5f368437 c341848eb ca89e524d"}
# A fixed path, not mktemp's: the build's debug info records the source directory and the linker's
# build-id covers it, so two builders' binaries differed in the build-id and the debug link's checksum, 24
# bytes, and nothing else (BUILD-REPRO-1). One build at a time runs here, as this user.
work=${TMPDIR:-/tmp}/fw-build-bird.$(id -u)
rm -rf "$work"
mkdir -m 700 "$work"
trap 'rm -rf "$work"' EXIT

echo "--- recipe: aports $APORTS_REF community/bird"
wget -q -O "$work/APKBUILD" "https://gitlab.alpinelinux.org/alpine/aports/-/raw/$APORTS_REF/community/bird/APKBUILD"
supply_verify "$PINS" bird "$work" APKBUILD
# Every local file the recipe names, not only its patches: the init script, its conf.d file and the
# install scripts too (round 1 found bird.initd, bird.confd, bird.pre-install and bird.pre-upgrade
# missing). A source entry with :// is fetched by abuild itself.
local_files=$(awk '/^source="/ { insrc = 1 } insrc { print } insrc && /"$/ && !/^source="$/ { insrc = 0 }' "$work/APKBUILD" |
	sed -e 's/^source=//' -e 's/"//g' -e 's/\$pkgname/bird/g' | tr ' \t' '\n\n' | grep -v '://' | grep -v '^$' || true)
install_files=$(sed -n 's/^install="\(.*\)"$/\1/p' "$work/APKBUILD" | sed 's/\$pkgname/bird/g')
for p in $local_files $install_files; do
	p=${p##*::}
	wget -q -O "$work/$p" "https://gitlab.alpinelinux.org/alpine/aports/-/raw/$APORTS_REF/community/bird/$p"
	supply_verify "$PINS" bird "$work" "$p"
	echo "fetched $p"
done
grep -q '^pkgver=3.4.0$' "$work/APKBUILD" || { echo "the recipe isn't 3.4.0: recheck our patches first (D-80)"; exit 1; }

echo "--- upstream's fixes"
extra=""
for c in $COMMITS; do
	wget -q -O "$work/upstream-$c.patch" "$UPSTREAM/$c.patch"
	supply_verify "$PINS" bird "$work" "upstream-$c.patch"
	extra="$extra upstream-$c.patch"
done
echo "--- ours"
for p in "$here"/image/patches/bird/*.patch; do
	cp "$p" "$work/"
	extra="$extra $(basename "$p")"
done

# No libssh: the daemon then links only musl, and RPKI uses TCP (the memory spike, A-358).
sed -i -e 's/--enable-libssh/--disable-libssh/' -e 's/ libssh-dev//' "$work/APKBUILD"
# Ours go after the recipe's two, upstream's first, in the order above.
awk -v extra="$extra" '
	/^source="/ { insrc = 1; print; next }
	insrc && /"$/ { sub(/"$/, ""); print; n = split(extra, a, " "); for (i = 1; i <= n; i++) print "\t" a[i]; print "\t\""; insrc = 0; next }
	{ print }
' "$work/APKBUILD" > "$work/APKBUILD.new" && mv "$work/APKBUILD.new" "$work/APKBUILD"
# Ours is the recipe's release + 100 + OURS_REL. OURS_REL goes up by one whenever our patches or upstream's
# commits change, so a box with the old build takes the new one as an upgrade (apk sees the same version and
# release as the same package) and the lockfile says which build is in the image. 1 added the OSPF neighbour BFD
# free order and the graceful restart interfaces, 2 the BFD neighbour reconfigure (A-3130; 1 was only on the lab), 3 the kernel protocol's seen bit of a
# reused route id (A-3147), 4 the kernel scan comparing the metric and a freed id's synced bit (A-3353), 5 the I/O loop not reading a
# socket its rx hook closed (A-3580).
OURS_REL=5
pkgrel=$(sed -n 's/^pkgrel=//p' "$work/APKBUILD")
sed -i "s/^pkgrel=.*/pkgrel=$((pkgrel + 100 + OURS_REL))/" "$work/APKBUILD"

cd "$work"
# The index is signed with the builder's key, and apk refuses it as UNTRUSTED unless the public half
# is in /etc/apk/keys: abuild-keygen -a -n doesn't put it there, -i does (round 1).
for k in "$HOME"/.abuild/*.rsa.pub; do
	[ -f "/etc/apk/keys/$(basename "$k")" ] || { echo "$k isn't in /etc/apk/keys: run abuild-keygen -a -i -n, or copy it there as root"; exit 1; }
done
supply_append_sums APKBUILD $extra
abuild -F -r -P "$work/repo"
mkdir -p "$OUT"
find "$work/repo" -name 'bird-*.apk' -exec cp {} "$OUT/" \;
# And as a repository build-rootfs.sh takes as OURS, beside build-libnfct.sh's (A-1699).
supply_publish_repo "$work/repo" "$OUT"
echo "--- built"
ls -l "$OUT"
grep -A30 '^sha512sums=' APKBUILD > "$OUT/sha512sums"

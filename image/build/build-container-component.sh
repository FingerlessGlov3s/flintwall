#!/bin/sh
# Builds the containers component (settings/containers.md, "Delivery"): crun built by the project,
# statically, from Alpine's recipe at the pinned version (A-11), flintwall-ctr (built beforehand on
# the development PC, A-2835), the default seccomp
# profile, and the signed index over them, packed as one bundle the core verifies before it writes a
# file (A-690). Nothing here goes in the base image.
#
#   COMPONENT_VERSION=1.0.0 CORE_MIN=1.0.0 CORE_MAX=1.9.99 KEY=<minisign secret key> OUT=<dir> \
#     CTR_BINARY=<flintwall-ctr built by build-ctr.sh> sh build-container-component.sh
#
# Run on an Alpine 3.24 builder (setup-builder.sh). The builder compiles no Go (A-162, A-2835):
# flintwall-ctr is built on the development PC with the toolchain go.mod pins (build-ctr.sh) and given
# here as CTR_BINARY. The Go version in the lock is the one recorded in that binary. Output: $OUT/containers-$COMPONENT_VERSION.fwc,
# its .sizes, and its .build, the versions of the libraries, compiler and Go it was built with. They
# must match container-component.lock; UPDATE_MANIFEST=1 writes a new lock to $OUT instead of checking. The first run is the lab's.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$HERE/../..
. "$HERE/../platform.conf"
: "${COMPONENT_VERSION:?set COMPONENT_VERSION, such as 1.0.0}"
: "${CORE_MIN:?set CORE_MIN, the oldest control plane it fits}"
: "${CORE_MAX:?set CORE_MAX, the newest control plane it fits}"
: "${KEY:?set KEY to the minisign secret key that signs it}"
: "${OUT:?set OUT to the output directory}"
: "${CTR_BINARY:?set CTR_BINARY to the flintwall-ctr that image/build/build-ctr.sh built on the development PC}"
CRUN_VERSION=${CRUN_VERSION:-1.31}
# The recipe is fetched at a fixed aports commit (the commit that took crun 1.31 into 3.24-stable),
# never from the branch, which moves, and is compared with supply.pins before anything is read from
# it (the fault in the script that A-890 missed). The recipe's own sha512 then pins the
# source tarball, so pinning the recipe pins the source.
APORTS_REF=${APORTS_REF:-267ae2d4995f339f1d9fa82cb5bdab2510e28329}
APORTS=${APORTS:-https://gitlab.alpinelinux.org/alpine/aports/-/raw/$APORTS_REF/community/crun}
PINS=$HERE/supply.pins
. "$HERE/supply-lib.sh"
. "$HERE/epoch-lib.sh"
. "$HERE/lock-lib.sh"
# What is linked in and what compiles it is locked: container-component.lock, checked as
# packages.lock is, and written to $OUT with UPDATE_MANIFEST=1 to copy back.
LOCK=$HERE/container-component.lock
LOCKED_PKGS="gcc binutils musl musl-dev make patch automake autoconf libtool libcap-dev libcap-static libseccomp-dev libseccomp-static json-c json-c-dev yajl yajl-dev yajl-static argp-standalone"
EPOCH=$(build_epoch "$HERE") || exit 1
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

die() {
	echo "build-container-component: $*" >&2
	exit 1
}

# crun, from Alpine's recipe: its source and checksum, configured as Alpine does (--disable-systemd,
# no CRIU, libkrun or WebAssembly), and linked statically against the static libraries Alpine ships.
# GNU wget and tar: busybox's wget doesn't fall back to IPv4 when IPv6 has no route, and its tar
# can't read the .tar.zst the recipe names.
apk add --no-cache build-base automake autoconf libtool pkgconf python3 go-md2man \
	libcap-dev libcap-static libseccomp-dev libseccomp-static json-c-dev yajl-dev yajl-static argp-standalone \
	minisign file wget tar zstd >/dev/null
# The Go toolchain is not the builder's: it has none, and flintwall-ctr comes built. The version in the
# lock is the one the binary says it was built with, read from its build information (A-2835).
[ -f "$CTR_BINARY" ] || die "CTR_BINARY $CTR_BINARY isn't a file"
CTR_GO=$(lock_binary_go_version "$CTR_BINARY") || die "can't read the Go version from $CTR_BINARY: it isn't a Go program"
file "$CTR_BINARY" | grep -Eq "ELF 64-bit.*x86-64.*statically linked" || die "$CTR_BINARY isn't a static x86-64 Linux program: $(file "$CTR_BINARY")"
{
	# shellcheck disable=SC2086
	lock_pkg_versions $LOCKED_PKGS
	echo "go-$CTR_GO"
} >"$WORK/builder.versions"
mkdir -p "$OUT"
if [ "${UPDATE_MANIFEST:-0}" = 1 ]; then
	sort "$WORK/builder.versions" >"$OUT/container-component.lock"
	echo "wrote $OUT/container-component.lock for copying to image/build/"
else
	lock_check "$LOCK" "$WORK/builder.versions"
fi
wget -q -O "$WORK/APKBUILD" "$APORTS/APKBUILD" || die "can't fetch Alpine's recipe from $APORTS"
supply_verify "$PINS" crun "$WORK" APKBUILD
grep -q "^pkgver=$CRUN_VERSION\$" "$WORK/APKBUILD" || die "Alpine's recipe isn't crun $CRUN_VERSION: update CRUN_VERSION or the pin"
# The source's name and checksum as the recipe has them (crun-1.31.tar.zst for 3.24).
LINE=$(sed -n '/^sha512sums="/,/"/p' "$WORK/APKBUILD" | grep "crun-$CRUN_VERSION\.tar")
SUM=$(echo "$LINE" | awk '{print $1}' | tr -d '"')
SRC=$(echo "$LINE" | awk '{print $2}' | tr -d '"')
[ -n "$SUM" ] && [ -n "$SRC" ] || die "no checksum for crun-$CRUN_VERSION in the recipe"
# CRUN_TARBALL names a copy fetched before, checked against the recipe the same way.
if [ -n "${CRUN_TARBALL:-}" ]; then
	cp "$CRUN_TARBALL" "$WORK/$SRC"
else
	for try in 1 2 3; do
		wget -q -T 60 -O "$WORK/$SRC" "https://github.com/containers/crun/releases/download/$CRUN_VERSION/$SRC" && break
		[ "$try" = 3 ] && die "can't fetch $SRC"
		sleep 5
	done
fi
echo "$SUM  $WORK/$SRC" | sha512sum -c - >/dev/null || die "crun's tarball isn't the one Alpine's recipe names"
tar -xaf "$WORK/$SRC" -C "$WORK"
for p in "$REPO"/image/patches/crun/*.patch; do
	[ -e "$p" ] && (cd "$WORK/crun-$CRUN_VERSION" && patch -p1 <"$p")
done
(
	cd "$WORK/crun-$CRUN_VERSION"
	./configure --disable-systemd --disable-criu --enable-static --disable-shared >/dev/null
	# The whole build first, as Alpine's recipe does: the crun target alone skips the generated
	# git-version.h it includes. Then crun linked again fully static: libtool drops a plain
	# -static for a program, and takes -all-static (measured on the 3.24 builder: static-pie).
	make -j"$(nproc)" >/dev/null 2>&1
	rm -f crun
	make LDFLAGS="-all-static -s" crun >/dev/null
)
CRUN=$WORK/crun-$CRUN_VERSION/crun
file "$CRUN" | grep -Eq "statically linked|static-pie linked" || die "crun isn't static: $(file "$CRUN")"
# The runtime must have no firewall path: the only one upstream is checkpoint's CRIU network lock.
if "$CRUN" --version | grep -q '+CRIU'; then die "crun was built with CRIU"; fi

# flintwall-ctr, as built beforehand, and the default seccomp profile it writes.
STAGE=$WORK/stage
mkdir -p "$STAGE/bin" "$STAGE/share"
cp "$CRUN" "$STAGE/bin/crun"
cp "$CTR_BINARY" "$STAGE/bin/flintwall-ctr"
"$STAGE/bin/flintwall-ctr" seccomp >"$STAGE/share/seccomp.json"
chmod 0755 "$STAGE/bin/crun" "$STAGE/bin/flintwall-ctr"
chmod 0644 "$STAGE/share/seccomp.json"

# The index, in internal/container/component's format, then its signature.
{
	echo "flintwall-component-index 1"
	echo "name containers"
	echo "version $COMPONENT_VERSION"
	echo "arch x86_64"
	echo "core $CORE_MIN $CORE_MAX"
	for f in bin/crun bin/flintwall-ctr share/seccomp.json; do
		printf 'file %s %s %04o %s\n' "$(sha256sum "$STAGE/$f" | cut -d' ' -f1)" "$(stat -c %s "$STAGE/$f")" "0$(stat -c %a "$STAGE/$f")" "$f"
	done
} >"$STAGE/INDEX"
minisign -S -s "$KEY" -m "$STAGE/INDEX" -x "$STAGE/INDEX.minisig" -t "name containers version $COMPONENT_VERSION" >/dev/null

# INDEX first and its signature second, as the core reads them, with fixed owners and times.
mkdir -p "$OUT"
BUNDLE=$OUT/containers-$COMPONENT_VERSION.fwc
(cd "$STAGE" && tar --format=ustar --owner=0 --group=0 --numeric-owner --mtime="@$EPOCH" --no-recursion \
	-cf "$BUNDLE" INDEX INDEX.minisig bin/crun bin/flintwall-ctr share/seccomp.json)
(cd "$STAGE" && du -b bin/crun bin/flintwall-ctr share/seccomp.json) >"$OUT/containers-$COMPONENT_VERSION.sizes"
# What this bundle was built from, beside it: the versions of what was linked in and what compiled it,
# the recipe's commit and crun's version.
{
	echo "# build inputs of containers-$COMPONENT_VERSION.fwc"
	echo "crun-$CRUN_VERSION"
	echo "aports-$APORTS_REF"
	echo "flintwall-ctr-sha256-$(sha256sum "$CTR_BINARY" | cut -d' ' -f1)"
	sort "$WORK/builder.versions"
} >"$OUT/containers-$COMPONENT_VERSION.build"
echo "$BUNDLE"

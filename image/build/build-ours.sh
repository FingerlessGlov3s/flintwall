#!/bin/sh
# Builds the packages we build ourselves that this build's lockfile names (A-774, A-1699), each into
# DIR/<name>, and prints the repositories for build-rootfs.sh's OURS, separated by spaces. A build is
# kept and reused until what it is made from changes: its script, supply-lib.sh, supply.pins and its
# patches (DIR/<name>/inputs). Run on the builder, as root, from the image's source tree. Everything
# but the list goes to stderr.
#
#   OURS=$(sh image/build/build-ours.sh /root/m1/ours)
#
# A package is built when the lockfile names our release of it (-r1nn), or with UPDATE_MANIFEST=1 when
# packages.txt asks for it, which is how it first gets into the lockfile.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
DIR=${1:?the directory to keep the builds in}
LOCK=$here/image/packages.lock
[ -z "${BUILD_BRANCH:-}" ] || [ ! -d "$here/image/branches/$BUILD_BRANCH" ] || LOCK=$here/image/branches/$BUILD_BRANCH/packages.lock
ours=""
# name of the build script, and the package it makes
for c in libnfct:libnetfilter_conntrack bird:bird keepalived:keepalived; do
	n=${c%%:*} pkg=${c#*:}
	wanted=0
	grep -q -- "^$pkg-[0-9].*-r1[0-9][0-9]\$" "$LOCK" 2>/dev/null && wanted=1
	[ "${UPDATE_MANIFEST:-0}" = 1 ] && [ -z "${BUILD_BRANCH:-}" ] && grep -qx "$pkg" "$here/image/packages.txt" && wanted=1
	[ "$wanted" = 1 ] || continue
	inputs=$({
		cat "$here/image/build/build-$n.sh" "$here/image/build/supply-lib.sh" "$here/image/build/supply.pins"
		[ ! -d "$here/image/patches/$pkg" ] || cat "$here/image/patches/$pkg"/*
	} | sha256sum | cut -c1-64)
	if [ ! -f "$DIR/$n/repo/x86_64/APKINDEX.tar.gz" ] || [ "$(cat "$DIR/$n/inputs" 2>/dev/null)" != "$inputs" ]; then
		# A builder set up before A-774 has no abuild: setup-builder.sh is safe to run again.
		command -v abuild-keygen >/dev/null || sh "$here/image/build/setup-builder.sh" >&2
		rm -rf "${DIR:?}/$n"
		echo "build-ours: building $pkg" >&2
		OUT=$DIR/$n sh "$here/image/build/build-$n.sh" >&2
		[ -f "$DIR/$n/repo/x86_64/APKINDEX.tar.gz" ] || {
			echo "build-ours: build-$n.sh made no repository" >&2
			exit 1
		}
		echo "$inputs" >"$DIR/$n/inputs"
	else
		echo "build-ours: $pkg is built already, from the same inputs" >&2
	fi
	ours="$ours $DIR/$n/repo"
done
echo "$ours"

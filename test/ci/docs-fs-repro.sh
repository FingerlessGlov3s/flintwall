#!/bin/sh
# Does the docs site (image/build/build-docs.sh) come out the same on file systems that list a directory in a
# different order? Pagefind's index follows the file system's order of the HTML files, as far as the results show
# (its reads were not traced), and ext4 lists a directory by a hash seeded per file system (mkfs.ext4 -E
# hash_seed=), so one site was indexed two ways on two builders. This builds the site on the machine's own disk,
# twice on an ext4 image with one seed, twice on one with another, and twice on a tmpfs (whose order follows
# Hugo's racy creation order), with the build's temporary files there, and fails if any two results differ.
#
#   sudo sh test/ci/docs-fs-repro.sh <work directory>             must pass: exit 0
#   sudo sh test/ci/docs-fs-repro.sh --control <work directory>   the same check on a build made deliberately
#                                                                 unfixed (the sorted copy removed); passes only
#                                                                 if the check FAILS on it, so it is shown able to
#
# The unfixed build is made from the real script by deleting the block between its "docs-index-order" markers,
# so it can't drift from it. Needs root (mount, loop), mkfs.ext4, hugo and pagefind (or the network, for the
# pinned ones), brotli, GNU tar.
set -eu
REPO=$(cd "$(dirname "$0")/../.." && pwd)
CONTROL=0
if [ "${1:-}" = --control ]; then
	CONTROL=1
	shift
fi
[ "$(id -u)" = 0 ] || {
	echo "docs-fs-repro: needs root (mount, loop devices): run it with sudo" >&2
	exit 2
}
W=${1:?work directory}
mkdir -p "$W/mnt" "$W/out"
W=$(cd "$W" && pwd)
BUILD_DOCS=$REPO/image/build/build-docs.sh
if [ "$CONTROL" = 1 ]; then
	# Beside the real script, as it finds its helpers from where it is.
	UNFIXED=$REPO/image/build/.build-docs-unfixed.sh
	trap 'rm -f "$UNFIXED"' EXIT
	sed -e '/^# docs-index-order: begin/,/^# docs-index-order: end/c\
pagefind --site "$W/out" --quiet >/dev/null' "$BUILD_DOCS" >"$UNFIXED"
	# The control must be a real change: the block is gone, nothing else.
	grep -q 'mount -t tmpfs -o size=1g tmpfs "\$W/idx"' "$BUILD_DOCS" || { echo "docs-fs-repro: the build script has no sorted-copy block" >&2; exit 2; }
	! grep -q 'tar --sort=name --format' "$UNFIXED" || { echo "docs-fs-repro: the control still sorts" >&2; exit 2; }
	grep -q 'pagefind --site "\$W/out"' "$UNFIXED" || { echo "docs-fs-repro: the control does not index" >&2; exit 2; }
	BUILD_DOCS=$UNFIXED
fi
export VERSION=0.1.0 SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$REPO" log -1 --format=%ct)} DOCS_TOOLS=${DOCS_TOOLS:-$W/tools}
SEEDA=11111111-2222-4333-8444-555555555555
SEEDB=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee

mount_fs() { # name kind seed
	m=$W/mnt/$1
	mkdir -p "$m"
	case $2 in
	ext4)
		truncate -s 1G "$W/$1.img"
		mkfs.ext4 -q -F -E "hash_seed=$3" "$W/$1.img"
		mount -o loop "$W/$1.img" "$m"
		;;
	tmpfs) mount -t tmpfs -o size=1g tmpfs "$m" ;;
	esac
}
: >"$W/hashes"
build() { # label tmpdir n
	d=$W/out/$1-$3
	mkdir -p "$d"
	TMPDIR=$2 OUT=$d sh "$BUILD_DOCS" >"$d.log" 2>&1 || {
		cat "$d.log"
		exit 1
	}
	(cd "$d/docs-$VERSION" && find . -type f | LC_ALL=C sort | xargs sha256sum) >"$W/out/$1-$3.files"
	h=$(sha256sum <"$W/out/$1-$3.files" | cut -c1-16)
	echo "$1 #$3: $h ($(wc -l <"$W/out/$1-$3.files") files)"
	echo "$h" >>"$W/hashes"
	rm -rf "$d"
}
mkdir -p "$W/plain"
build plain "$W/plain" 1
mount_fs seedA ext4 "$SEEDA"
mount_fs seedB ext4 "$SEEDB"
mount_fs ram tmpfs ""
for n in 1 2; do
	build seedA "$W/mnt/seedA" "$n"
	build seedB "$W/mnt/seedB" "$n"
	build ram "$W/mnt/ram" "$n"
done
umount "$W/mnt/seedA" "$W/mnt/seedB" "$W/mnt/ram"
n=$(sort -u "$W/hashes" | wc -l)
[ "$(wc -l <"$W/hashes")" -eq 7 ] || {
	echo "docs-fs-repro: fewer builds than expected" >&2
	exit 1
}
if [ "$CONTROL" = 1 ]; then
	if [ "$n" -eq 1 ]; then
		echo "docs-fs-repro: CONTROL FAIL: the unfixed build gave one result on every file system, so this check cannot tell a fixed build from an unfixed one" >&2
		exit 1
	fi
	echo "docs-fs-repro: control ok: the unfixed build gave $n different results in 7 builds, so the check can fail"
	exit 0
fi
if [ "$n" -ne 1 ]; then
	echo "docs-fs-repro: FAIL: the docs site differs between file systems ($n different results in 7 builds)" >&2
	exit 1
fi
echo "docs-fs-repro: the same result on every file system, in 7 builds"

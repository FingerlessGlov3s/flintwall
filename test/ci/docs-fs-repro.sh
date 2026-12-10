#!/bin/sh
# Does the docs site (image/build/build-docs.sh) come out the same on file systems that list a directory in a
# different order? Pagefind lays its index out in the order it is shown the HTML files, and ext4 lists a
# directory by a hash seeded per file system (mkfs.ext4 -E hash_seed=), so the same site was indexed two ways on
# two builders (REL-BUILD-1). This builds the site on the machine's own disk, twice on an ext4 image with one
# seed, twice on one with another, and twice on a tmpfs (whose order follows Hugo's racy creation order), with the
# build's temporary files there, and fails if any two results differ.
#
#   sudo sh test/ci/docs-fs-repro.sh <work directory>
#
# BUILD_DOCS names the build script (default image/build/build-docs.sh): the check is shown able to fail by
# running it on the script as it was before the fix. Needs root (mount, loop), brotli, GNU tar.
set -eu
REPO=$(cd "$(dirname "$0")/../.." && pwd)
W=${1:?work directory}
mkdir -p "$W/mnt" "$W/out"
W=$(cd "$W" && pwd)
BUILD_DOCS=${BUILD_DOCS:-$REPO/image/build/build-docs.sh}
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
if [ "$n" -ne 1 ]; then
	echo "docs-fs-repro: FAIL: the docs site differs between file systems ($n different results in 7 builds)" >&2
	exit 1
fi
echo "docs-fs-repro: the same result on every file system, in 7 builds"

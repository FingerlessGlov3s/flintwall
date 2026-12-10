#!/bin/sh
# Does the docs site (image/build/build-docs.sh) come out the same on file systems that list a directory in
# a different order? An ext4 directory of more than a block is read back in the order of a hash that is
# seeded per file system (mkfs.ext4 -E hash_seed=), and a tool that walks a directory without sorting it
# then sees its files in another order on each builder. This builds the docs twice on each of: the machine's
# own disk, an ext4 image with one seed, one with another, and a tmpfs; prints each build's hash; and for each
# file system lists the order Hugo's output is read back in and the order Pagefind opens its HTML files in
# (strace). Needs root (mount, loop), strace, brotli. A spike's tool (REL-BUILD-1); informational, it exits 0.
#
#   sudo sh test/ci/docs-fs-repro.sh <work directory> <owner user>
set -eu
REPO=$(cd "$(dirname "$0")/../.." && pwd)
W=${1:?work directory}
U=${2:?the user the builds run as}
mkdir -p "$W/mnt" "$W/out"
W=$(cd "$W" && pwd)
export VERSION=0.1.0 SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$REPO" log -1 --format=%ct)} DOCS_TOOLS=$W/tools
SEEDA=11111111-2222-4333-8444-555555555555
SEEDB=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee

mkfs_mount() { # name kind seed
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
	chown "$U" "$m"
}
as() { su "$U" -s /bin/sh -c "$*"; }
# One build on a file system: its temporary files, the tree Hugo writes and Pagefind reads, are there.
build() { # label mountdir n
	d=$W/out/$1-$3
	mkdir -p "$d"
	chown "$U" "$d"
	as "TMPDIR=$2 OUT=$d VERSION=$VERSION SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH DOCS_TOOLS=$DOCS_TOOLS PATH=$PATH sh $REPO/image/build/build-docs.sh >$d.log 2>&1" || {
		cat "$d.log"
		return 1
	}
	(cd "$d/docs-$VERSION" && find . -type f | LC_ALL=C sort | xargs sha256sum) >"$W/out/$1-$3.files"
	echo "$1 #$3: $(sha256sum <"$W/out/$1-$3.files" | cut -c1-16)"
	rm -rf "$d"
}
# The first build fetches the pinned tools; it is on the machine's own disk and counts as plain #0.
mkdir -p "$W/plain"
chown "$U" "$W/plain" "$W/out" "$W"
build plain "$W/plain" 0
for n in 1 2; do build plain "$W/plain" "$n"; done
mkfs_mount seedA ext4 "$SEEDA"
mkfs_mount seedB ext4 "$SEEDB"
mkfs_mount ram tmpfs ""
for n in 1 2; do
	build seedA "$W/mnt/seedA" "$n"
	build seedB "$W/mnt/seedB" "$n"
	build ram "$W/mnt/ram" "$n"
done

echo "== the order each file system reads Hugo's output back in, and the order Pagefind opens its HTML files in"
H=$(ls -d "$DOCS_TOOLS"/hugo-*/hugo)
P=$(ls -d "$DOCS_TOOLS"/pagefind-*/pagefind)
for f in plain seedA seedB ram; do
	m=$W/mnt/$f
	[ "$f" != plain ] || m=$W/plain
	as "rm -rf $m/o; mkdir -p $m/s; (cd $REPO/site && tar -cf - --exclude=public --exclude=resources --exclude=.hugo_build.lock .) | tar -xf - -C $m/s; HUGO_PARAMS_VERSION=$VERSION $H --source $m/s --destination $m/o --baseURL /docs/$VERSION/ --minify --panicOnWarning --quiet"
	(cd "$m/o" && find . -type f) >"$W/out/$f.readdir"
	as "strace -f -o $W/out/$f.strace -e trace=openat $P --site $m/o --quiet >/dev/null"
	grep -o 'openat([^"]*"[^"]*\.html"' "$W/out/$f.strace" | sed 's/.*"\(.*\)"/\1/' | sed "s|^$m/o||" >"$W/out/$f.pforder"
	echo "$f: $(wc -l <"$W/out/$f.readdir") files read back, $(wc -l <"$W/out/$f.pforder") HTML files opened by Pagefind, order hash readdir $(sha256sum <"$W/out/$f.readdir" | cut -c1-12), pagefind $(sha256sum <"$W/out/$f.pforder" | cut -c1-12)"
done
for f in seedA seedB ram; do
	echo "pagefind's order, plain against $f: $(diff "$W/out/plain.pforder" "$W/out/$f.pforder" >/dev/null && echo same || echo DIFFERENT)"
	echo "hugo's output read back, plain against $f: $(diff "$W/out/plain.readdir" "$W/out/$f.readdir" >/dev/null && echo same || echo DIFFERENT)"
done
umount "$W/mnt/seedA" "$W/mnt/seedB" "$W/mnt/ram"

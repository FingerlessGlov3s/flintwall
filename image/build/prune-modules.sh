#!/bin/sh
# Removes every kernel module that isn't on the allowlist or needed by something on it, then rebuilds
# the module index. Module files aren't touched, so Alpine's signatures stay valid.
#
#   sh prune-modules.sh <rootfs> <kernel-version> <allowlist>
#
# This shell has no pipefail, so a step that fails inside a pipe says nothing: an allowlist that
# couldn't be read, or paths printed in another form than find's (a merged /usr), would give an empty
# keep list and every module would go, with the build passing. So nothing is removed until the list is
# known to be right: the allowlist read and not empty, and every module it keeps found on disk
# CHROOT is the chroot program, for a test.
set -eu

R=$1
KVER=$2
ALLOW=$3
CHROOT=${CHROOT:-chroot}
MODDIR=/lib/modules/$KVER
KEEP=$(mktemp)
FOUND=$KEEP.found
MISSING=$KEEP.missing
NAMES=$KEEP.names
BOTH=$KEEP.both
DROP=$KEEP.drop
trap 'rm -f "$KEEP" "$FOUND" "$MISSING" "$NAMES" "$BOTH" "$DROP"' EXIT
die() {
	echo "prune-modules: $*" >&2
	exit 1
}

[ -r "$ALLOW" ] || die "the allowlist $ALLOW can't be read, so nothing is removed"
[ -d "$R$MODDIR" ] || die "$R$MODDIR isn't a directory, so nothing is removed"
before_bytes=$(du -sb "$R$MODDIR" | cut -f1)
before_files=$(find "$R$MODDIR" -name '*.ko*' | wc -l)

grep -v '^#' "$ALLOW" | awk 'NF { print $1 }' >"$NAMES" || :
[ -s "$NAMES" ] || die "the allowlist $ALLOW names no module, so nothing is removed"

while read -r m; do
	# Lines are "insmod /path/x.ko.gz [params]" or "builtin x". --ignore-install: modprobe.d's install
	# lines for the watchdog drivers would otherwise print instead of the module's path.
	if ! out=$("$CHROOT" "$R" /sbin/modprobe -S "$KVER" --ignore-install --show-depends "$m" 2>&1); then
		echo "not found: $m"
		echo "$m" >>"$MISSING"
		continue
	fi
	echo "$out" | awk '$1 == "insmod" { print $2 }' >>"$KEEP"
	if echo "$out" | grep -q '^builtin'; then echo "built in: $m"; fi
done <"$NAMES"

if [ -s "$MISSING" ]; then
	echo "the allowlist names modules that don't exist"
	exit 1
fi

sort -u "$KEEP" -o "$KEEP"
[ -s "$KEEP" ] || die "the allowlist keeps no module file, so nothing is removed"
find "$R$MODDIR" -name '*.ko*' | while read -r f; do echo "${f#"$R"}"; done | sort -u >"$FOUND"
[ -s "$FOUND" ] || die "no module file found under $R$MODDIR, so nothing is removed"
# Every path the allowlist keeps has to be one find sees; else the paths are in a form that would make
# the removal below take every module.
comm -12 "$FOUND" "$KEEP" >"$BOTH"
if ! cmp -s "$BOTH" "$KEEP"; then
	die "modprobe names module paths that aren't on disk as it says: $(comm -13 "$FOUND" "$KEEP" | head -n 3 | tr '\n' ' '), so nothing is removed"
fi
comm -23 "$FOUND" "$KEEP" >"$DROP"
while read -r f; do
	rm -f "$R$f"
done <"$DROP"
find "$R$MODDIR" -mindepth 1 -type d -empty -delete
# Whatever was kept is still there
while read -r f; do
	[ -e "$R$f" ] || die "$f was kept and is gone"
done <"$KEEP"
"$CHROOT" "$R" /sbin/depmod "$KVER"

echo "modules: $before_files files, $before_bytes bytes, before"
echo "modules: $(find "$R$MODDIR" -name '*.ko*' | wc -l) files, $(du -sb "$R$MODDIR" | cut -f1) bytes, after"

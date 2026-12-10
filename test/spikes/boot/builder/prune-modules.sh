#!/bin/sh
# Removes every kernel module that isn't on the allowlist or needed by something on it, then rebuilds
# the module index. Module files aren't touched, so Alpine's signatures stay valid.
#
#   sh prune-modules.sh <rootfs> <kernel-version>
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
R=$1
KVER=$2
MODDIR=/lib/modules/$KVER
KEEP=$(mktemp)
before_bytes=$(du -sb "$R$MODDIR" | cut -f1)
before_files=$(find "$R$MODDIR" -name '*.ko*' | wc -l)

grep -v '^#' "$HERE/module-allowlist.txt" | while read -r m; do
	[ -n "$m" ] || continue
	# Lines are "insmod /path/x.ko.gz [params]" or "builtin x". --ignore-install: modprobe.d's install
	# lines for the watchdog drivers would otherwise print instead of the module's path.
	if ! out=$(chroot "$R" /sbin/modprobe -S "$KVER" --ignore-install --show-depends "$m" 2>&1); then
		echo "not found: $m"
		echo "$m" >>"$KEEP.missing"
		continue
	fi
	echo "$out" | awk '$1 == "insmod" { print $2 }' >>"$KEEP"
	if echo "$out" | grep -q '^builtin'; then echo "built in: $m"; fi
done

if [ -s "$KEEP.missing" ]; then
	echo "allowlist names modules that don't exist"
	exit 1
fi

sort -u "$KEEP" -o "$KEEP"
find "$R$MODDIR" -name '*.ko*' | while read -r f; do
	grep -qxF "${f#"$R"}" "$KEEP" || rm -f "$f"
done
find "$R$MODDIR" -mindepth 1 -type d -empty -delete
chroot "$R" /sbin/depmod "$KVER"

echo "modules: $before_files files, $before_bytes bytes, before"
echo "modules: $(find "$R$MODDIR" -name '*.ko*' | wc -l) files, $(du -sb "$R$MODDIR" | cut -f1) bytes, after"
echo "largest:"
find "$R$MODDIR" -name '*.ko*' -exec stat -c '%s %n' {} + | sort -rn | head -5 | sed "s|$R$MODDIR/||"
rm -f "$KEEP" "$KEEP.missing"

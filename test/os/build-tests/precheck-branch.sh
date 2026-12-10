#!/bin/sh
# Read-only: checks a root apk has filled for another Alpine branch against what build-rootfs.sh
# assumes of the packages' own files, before a full build finds them one at a time. Nothing in the
# root changes: the init is patched on a copy.
#
#   sh build-tests/precheck-branch.sh <root, such as /root/m1-rootfs-1.0.0> <image dir, such as /root/m1/image>
R=${1:?usage: precheck-branch.sh <root> <image dir>}
IMAGE=${2:?usage: precheck-branch.sh <root> <image dir>}
bad=0
# A path inside the root, with its links followed inside the root too: /etc/passwd links to
# /var/lib/flintwall/accounts, which on the builder would be the builder's own, or nothing.
inroot() {
	p=$1
	for _ in 1 2 3 4 5 6 7 8; do
		l=$(readlink "$R$p") || break
		[ -n "$l" ] || break
		case "$l" in /*) p=$l ;; *) p=$(dirname "$p")/$l ;; esac
	done
	# The accounts on the state dataset are made at boot from the image's own copy.
	case "$p" in /var/lib/flintwall/accounts/*) [ -e "$R$p" ] || p=/usr/share/flintwall/accounts/${p##*/} ;; esac
	echo "$R$p"
}
PASSWD=$(inroot /etc/passwd) GROUP=$(inroot /etc/group) SHADOW=$(inroot /etc/shadow)
ok() { echo "ok      $*"; }
no() { echo "PROBLEM $*"; bad=$((bad + 1)); }

t=$(mktemp)
cp "$R/usr/share/mkinitfs/initramfs-init" "$t" && sh "$IMAGE/build/patch-init.sh" "$t" >/dev/null 2>"$t.err" &&
	ok "initramfs-init patches: $(grep -c '_fw_pool_id:-' "$t") lines" || no "initramfs-init: $(cat "$t.err")"
rm -f "$t" "$t.err"
for s in devfs mdev sysfs hwdrivers seedrng sysctl hostname sshd killprocs mount-ro; do
	[ -e "$R/etc/init.d/$s" ] && ok "service $s" || no "no service $s in /etc/init.d"
done
if grep -q '^flintlog:' "$PASSWD"; then
	echo "skipped uid and gid checks: a build already added its own accounts to this root"
else
	for id in 990 950; do
		[ -z "$(awk -F: -v u="$id" '$3 == u' "$PASSWD" "$GROUP")" ] && ok "uid and gid $id free" || no "uid or gid $id is taken"
	done
	[ -z "$(awk -F: '$3 == 2000' "$GROUP")" ] && ok "gid 2000 free" || no "gid 2000 is taken"
fi
grep -q '^root:' "$SHADOW" && ok "shadow has root" || no "shadow has no root line"
[ ! -e "$R/etc/iproute2" ] && ok "no /etc/iproute2" || no "the packages ship /etc/iproute2"
[ -z "$(find "$R/run" -mindepth 1 ! -type d 2>/dev/null)" ] && ok "nothing under /run" || no "files under /run: $(find "$R/run" -mindepth 1 ! -type d | head -3)"
case "$(readlink "$R/var/run")" in ../run | /run) ok "/var/run links to /run" ;; *) no "/var/run is $(readlink "$R/var/run")" ;; esac
[ -L "$R/var/lock" ] && ok "/var/lock is a link" || no "/var/lock isn't a link"
[ -z "$(ls -A "$R/etc/ssh/sshd_config.d" 2>/dev/null)" ] && ok "sshd_config.d empty" || no "something is in sshd_config.d"
[ -f "$R/boot/intel-ucode.img" ] && [ -f "$R/boot/amd-ucode.img" ] && ok "microcode images" || no "no microcode images in /boot (they're removed after a full build: run this on apk's root before the build ends)"
[ -d "$R/etc/mkinitfs/features.d" ] && ok "mkinitfs features.d" || no "no /etc/mkinitfs/features.d"
echo "$bad problems"
[ "$bad" -eq 0 ]

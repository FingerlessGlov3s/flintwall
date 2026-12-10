#!/bin/sh
# Patches Alpine's initramfs init to import the root's pool by its GUID, when the command line gives
# one as flintwall.pool=, so a stale pool with the same name on another disk can't stop the boot
# (A-82). build-rootfs.sh runs it on the init it built. It also runs alone on a copy, to check
# another branch's init before a build:
#
#   sh image/build/patch-init.sh <copy of usr/share/mkinitfs/initramfs-init>
#
# Alpine's init has written the import with the pool quoted (v3.24) and unquoted (v3.23), with and
# without -f. Every form becomes the quoted ${_fw_pool_id:-$_root_pool}, and the patch stops with the
# lines it found if it can't account for each one.
set -eu
f=${1:?usage: patch-init.sh <init>}
die() {
	echo "patch-init: $*" >&2
	exit 1
}
import='zpool import -N -d /dev( -f)? "?\$_root_pool"?([[:space:]]|$)'
count() { grep -o"$1" "$2" "$f" | wc -l | tr -d ' '; }
n=$(count E "$import")
# Every import line there is, whatever its form: the ones counted above are the ones this patch knows,
# and a new form in a later init would be left unpatched, importing the pool by name, with the build
# passing. Comment lines aren't imports.
all=$(grep -v '^[[:space:]]*#' "$f" | grep -c 'zpool import' || true)
[ "$all" -eq "$n" ] || die "$f has $all 'zpool import' lines and this patch knows the form of $n: $(grep -n 'zpool import' "$f" | tr '\n' ';')"
[ "$n" -gt 0 ] || die "$f has no 'zpool import -N -d /dev [-f] \$_root_pool' line. Its imports are: $(grep -n 'zpool import' "$f" | tr '\n' ';')"
grep -q 'local _root_pool=' "$f" || die "$f has no 'local _root_pool=' line to add the GUID's variable after"
sed -i -E \
	-e 's#zpool import -N -d /dev( -f)? "?\$_root_pool"?([[:space:]]|$)#zpool import -N -d /dev\1 "${_fw_pool_id:-$_root_pool}"\2#g' \
	-e '/local _root_pool=/a\	local _fw_pool_id _a; for _a in $(cat /proc/cmdline); do case "$_a" in flintwall.pool=*) _fw_pool_id=${_a#*=} ;; esac; done' "$f"
left=$(count E "$import")
patched=$(count F '"${_fw_pool_id:-$_root_pool}"')
[ "$left" -eq 0 ] || die "$left import lines are still unpatched: $(grep -nE "$import" "$f" | tr '\n' ';')"
[ "$patched" -eq "$n" ] || die "found $n import lines and patched $patched"
[ "$(grep -c 'local _fw_pool_id' "$f")" -ge 1 ] || die "the GUID's variable wasn't added"
echo "patch-init: $n import lines patched in $f"
grep -n '_fw_pool_id' "$f"

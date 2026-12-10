#!/bin/sh
# T-OS-2, at build time, on the builder. The checks are in build-rootfs.sh, so here they're made to
# fail: an extra package, a package gone and a size over budget must each stop the build. Then two
# builds are compared, byte for byte.
#
#   VERSION=1.0.0 sh build-tests/t-os-2.sh     from the build directory
set -u
: "${VERSION:?set VERSION}"
FAILED=0
pass() { echo "PASS: $*"; }
fail() {
	echo "FAIL: $*"
	FAILED=1
}
BASE=$(pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
EPOCH=$(tar -tvf out/rootfs-$VERSION.tar --full-time ./etc/fstab | awk '{ print $4 "T" $5 }')
EPOCH=$(date -d "$EPOCH" +%s)

# build <dir> <extra edit command>: a copy of the image's source, changed, and built to its own place.
build() {
	name=$1
	mkdir -p "$T/$name"
	cp -r image "$T/$name/image"
	# check-helpers.sh reads the core's defaults from ../../cmd/flintwalld and ../../internal (A-1700)
	mkdir -p "$T/$name/cmd" && cp -r cmd/flintwalld "$T/$name/cmd/" && cp -r internal "$T/$name/"
	(cd "$T/$name" && eval "$2")
	(
		# The docs site the build stage made (A-4373): the checks here are about packages, sizes and bytes.
		export DOCS="$BASE/out/docs-$VERSION"
		export VERSION BIN="$BASE/bin" OUT="$T/$name/out" ROOTFS_DIR="$T/$name/rootfs" SOURCE_DATE_EPOCH="$EPOCH" GIT_COMMIT="$(cat commit)"
		# Our own builds the lockfile names (A-774, A-1699), which run-all.sh's build stage made
		OURS=
		for o in libnfct bird keepalived; do
			[ ! -d "$BASE/ours/$o/repo" ] || OURS="$OURS $BASE/ours/$o/repo"
		done
		export OURS
		sh "$T/$name/image/build/build-rootfs.sh" >"$T/$name/log" 2>&1
	)
}

echo "== an extra package is refused"
build extra 'echo jq >>image/packages.txt'
rc=$?
if [ "$rc" -ne 0 ] && grep -q 'differs from packages.manifest' "$T/extra/log"; then pass "a build with an extra package stops"; else
	fail "a build with an extra package: exit $rc"
	tail -5 "$T/extra/log"
fi
rm -rf "$T/extra"

echo "== a package gone is refused"
build gone 'sed -i "/^tcpdump$/d" image/packages.txt'
rc=$?
if [ "$rc" -ne 0 ] && grep -q 'differs from packages.manifest' "$T/gone/log"; then pass "a build with a package missing stops"; else
	fail "a build with a package gone: exit $rc"
	tail -5 "$T/gone/log"
fi
rm -rf "$T/gone"

echo "== over the budget is refused"
build budget 'echo BOOT_ENVIRONMENT_MAX_BYTES=1000 >image/budget.conf'
rc=$?
if [ "$rc" -ne 0 ] && grep -q 'and the budget is 1000' "$T/budget/log"; then pass "a build over budget stops"; else
	fail "a build over budget: exit $rc"
	tail -5 "$T/budget/log"
fi
rm -rf "$T/budget"

echo "== a module that doesn't exist is refused"
build module 'echo nosuchmodule >>image/modules.allow'
rc=$?
if [ "$rc" -ne 0 ] && grep -q "modules that don't exist" "$T/module/log"; then pass "an allowlist with a bad name stops the build"; else
	fail "an allowlist with a bad name: exit $rc"
	tail -5 "$T/module/log"
fi
rm -rf "$T/module"

echo "== control, and the first of two: the same source, unchanged, builds"
if build one ':'; then pass "control: the unchanged source builds"; else
	fail "control: the unchanged source doesn't build"
	tail -5 "$T/one/log"
fi
build two ':' || fail "the second build failed"
one=$T/one/out/rootfs-$VERSION.tar
two=$T/two/out/rootfs-$VERSION.tar
if cmp -s "$one" "$two"; then
	pass "two builds match, byte for byte: $(sha256sum "$one" | cut -c1-16)"
else
	fail "two builds differ. The files that differ:"
	mkdir "$T/x1" "$T/x2"
	tar -C "$T/x1" -xf "$one"
	tar -C "$T/x2" -xf "$two"
	diff -rq --no-dereference "$T/x1" "$T/x2" | head -20
fi

echo "== what the tar holds"
list=$T/list
tar -tf "$one" >"$list"
for f in ./usr/sbin/apk ./usr/bin/apk ./usr/sbin/mkinitfs ./usr/lib/apk/ ./etc/apk/ ./boot/intel-ucode.img; do
	if grep -qx "$f" "$list"; then fail "$f is in the image"; else pass "$f isn't in the image"; fi
done
if grep -q '^./usr/sbin/fw-platform$' "$list"; then pass "control: fw-platform is in the image"; else fail "control: no fw-platform"; fi
if tar -xOf "$one" ./etc/init.d/flintwalld | grep -q 'no-firewall'; then fail "the image's service runs the core with no firewall"; else pass "the image's service leaves the core's firewall on"; fi
if tar -xOf "$one" ./etc/init.d/flintwalld | grep -q 'first-config='; then pass "control: that's the service, and it names the first config"; else fail "control: the service doesn't name the first config"; fi
if grep -q '^./etc/runlevels/default/flintwalld$' "$list"; then pass "the core is in its runlevel"; else fail "the core isn't in a runlevel"; fi
for f in run-core core-prepare core-state; do
	case "$(tar -tvf "$one" "./usr/libexec/flintwall/$f" | cut -c1-10)" in
	-rwx*) pass "$f is there, and runs" ;;
	*) fail "$f is missing, or can't run" ;;
	esac
done
if grep -q 'br_netfilter' "$list"; then fail "br_netfilter is in the image"; else pass "br_netfilter isn't in the image"; fi
if grep -qE 'zfs\.ko' "$list"; then fail "a second copy of ZFS is in the image"; else pass "ZFS isn't in /lib/modules"; fi
for l in bin sbin lib; do
	[ "$(tar -tvf "$one" "./$l" | awk '{ print $NF }')" = "usr/$l" ] && pass "/$l is a link into /usr" || fail "/$l isn't merged"
done
echo "suid and sgid files, which a BusyBox tar keeps:"
tar -tvf "$one" | awk '$1 ~ /[sS]/ { print $1, $6 }'
secrets=$(tar -xOf "$one" ./usr/share/flintwall/accounts/shadow | awk -F: '$2 != "*" && $2 != "!" && $2 != "!!" { print $1 }')
[ -z "$secrets" ] && pass "the image has no password in it" || fail "accounts with a password field: $secrets"
check_has_root=$(tar -xOf "$one" ./usr/share/flintwall/accounts/shadow | grep -c '^root:\*:')
[ "$check_has_root" = 1 ] && pass "control: that read is the base's shadow, with root's * in it" || fail "control: no root line in the base's shadow"
for f in passwd group shadow; do
	[ "$(tar -tvf "$one" ./etc/$f | awk '{ print $NF }')" = /var/lib/flintwall/accounts/$f ] && pass "/etc/$f is a link to the state dataset's account files (A-467)" || fail "/etc/$f isn't the link"
	[ "$(tar -tvf "$one" ./var/lib/flintwall/accounts/$f | awk '{ print $NF }')" = /usr/share/flintwall/accounts/$f ] && pass "and under its mountpoint, the base's $f" || fail "no link to the base's $f under the mountpoint"
done
[ "$(tar -tvf "$one" ./usr/libexec/flintwall/flint-auth | awk '{ print $1, $2 }')" = "-rwsr-xr-x 0/0" ] && pass "flint-auth is setuid root, the only setuid file of ours (A-462)" || fail "flint-auth's mode: $(tar -tvf "$one" ./usr/libexec/flintwall/flint-auth | awk '{ print $1, $2 }')"
[ -z "$(tar -tf "$one" ./etc/init.d/unbound 2>/dev/null)" ] && pass "Alpine's unbound service isn't in the image (A-461)" || fail "Alpine's unbound service is in the image"
if tar -tf "$one" | grep -q 'root/.ssh'; then fail "the image has SSH keys for root"; else pass "the image has no SSH keys"; fi
if tar -tf "$one" | grep -q 'ssh_host_.*key$'; then fail "the image has SSH host keys"; else pass "the image has no host keys"; fi

echo "== the ISO"
iso=out/flintwall-$VERSION.iso
xorriso -indev "$iso" -report_el_torito plain 2>/dev/null | grep -E 'El Torito (boot img|img blks)|cat path' | head -6
xorriso -indev "$iso" -report_system_area plain 2>/dev/null | grep -E 'GPT partname|MBR partition ' | head -6
if xorriso -indev "$iso" -report_el_torito plain 2>/dev/null | grep -q 'UEFI'; then pass "the ISO's boot entry is for UEFI"; else fail "no UEFI boot entry on the ISO"; fi
usb=out/flintwall-$VERSION-usb.img
if sgdisk -p "$usb" 2>/dev/null | grep -q 'EF00'; then pass "the USB image has an EFI partition"; else fail "the USB image has no EFI partition"; fi
if mdir -i "$usb@@1M" ::/EFI/BOOT 2>/dev/null | grep -qi 'BOOTX64'; then pass "and the fallback path is on it"; else fail "no fallback path on the USB image"; fi
ls -l "$iso" "$usb" out/flintwall-$VERSION-installer.efi out/rootfs-$VERSION.tar out/zfsbootmenu.efi

if [ "$FAILED" -eq 0 ]; then echo "RESULT: all passed"; else echo "RESULT: FAILED"; fi
exit "$FAILED"

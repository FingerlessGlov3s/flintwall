#!/bin/sh
# Builds ZFSBootMenu from a pinned upstream tag, with upstream's own build container, adding the
# drivers and hook Flintwall needs. This is the "we build it ourselves" of 08-os-platform.md.
#
#   OUT=<dir> [VERSION=<Flintwall version>] [GIT_COMMIT=<commit>] sh make-zbm.sh
#   sh make-zbm.sh inputs     prints a hash of what the menu is built from, which run-all.sh keeps
#
# Output: $OUT/zfsbootmenu.efi, and $OUT/zfsbootmenu.inputs with that hash
#
# What differs from upstream's release EFI:
#   the watchdog drivers  whatever a box has. iTCO_wdt can't bind without lpc_ich or i2c_i801
#   the hook              inside the image, so it can't go missing from the ESP
#   the command line      padded, so fw-platform can rewrite it with no objcopy on the box
#   the name              Flintwall on its screens, with ZFSBootMenu credited (A-840): patch-zbm.sh,
#                         on upstream's tarball for the tag, pinned by its hash in platform.conf. Its
#                         stamp says which build made the menu: VERSION and the commit, or the
#                         commit alone for a build with no version
#
# watchdog.stop_on_reboot=0 is deliberately not here. Only a trial's EFI has it. On a normal boot,
# any watchdog ZFSBootMenu's kernel has running must stop at kexec, or a healthy box resets itself.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
IMAGE=$HERE/..
. "$IMAGE/platform.conf"
. "$HERE/supply-lib.sh"
die() {
	echo "make-zbm: $*" >&2
	exit 1
}
# What the menu is built from: when this changes, run-all.sh builds it again.
inputs() {
	cat "$HERE/make-zbm.sh" "$HERE/patch-zbm.sh" "$IMAGE/zbm/hooks/early-setup.d/05-trial-watchdog.sh" \
		"$IMAGE/platform.conf" | sha256sum | cut -d' ' -f1
}
if [ "${1:-}" = inputs ]; then
	inputs
	exit 0
fi
: "${OUT:?set OUT to the output directory}"
V=$ZBM_VERSION
BUILD=${ZBM_BUILD_DIR:-/root/m1-zbm-build}
BUILDER=$BUILD/zbm-builder.sh
CMDLINE="loglevel=4 panic=10 console=tty0 console=ttyS0,115200n8 zbm.timeout=5 watchdog.handle_boot_enabled=1 $ZBM_HEARTBEATS"

rm -rf "$BUILD/build" "$BUILD/src"
mkdir -p "$BUILD/dracut.conf.d" "$BUILD/hooks" "$BUILD/src" "$OUT"
[ -f "$BUILDER" ] || wget -q -O "$BUILDER" \
	"https://github.com/zbm-dev/zfsbootmenu/releases/download/$V/zbm-builder.sh"
# Checked every time, a cached copy too: it runs as root.
supply_expect "$BUILDER" "$ZBM_BUILDER_SHA256" "zbm-builder.sh $V (platform.conf ZBM_BUILDER_SHA256)"

# Upstream's source for the tag, the tarball its container would fetch for -t, checked against the
# pinned hash and patched with Flintwall's name. The container builds this tree, with -l.
TARBALL=$BUILD/zfsbootmenu-$V.tar.gz
if ! { [ -f "$TARBALL" ] && [ "$(sha256sum "$TARBALL" | cut -d' ' -f1)" = "$ZBM_SRC_SHA256" ]; }; then
	rm -f "$TARBALL"
	wget -q -O "$TARBALL" "https://github.com/zbm-dev/zfsbootmenu/archive/$V.tar.gz" ||
		die "couldn't fetch ZFSBootMenu $V's source"
fi
got=$(sha256sum "$TARBALL" | cut -d' ' -f1)
[ "$got" = "$ZBM_SRC_SHA256" ] || die "ZFSBootMenu $V's source is $got, not platform.conf's ZBM_SRC_SHA256 $ZBM_SRC_SHA256"
tar -xzf "$TARBALL" -C "$BUILD/src" --strip-components=1
commit=$(printf '%s' "${GIT_COMMIT:-}" | cut -c1-12)
case "$commit" in
"" | unknown) commit=$(git -C "$IMAGE/.." rev-parse --short=12 HEAD 2>/dev/null) || commit=unknown ;;
esac
if [ -n "${VERSION:-}" ]; then
	STAMP="Flintwall $VERSION, commit $commit"
else
	STAMP="Flintwall commit $commit, no version"
fi
sh "$HERE/patch-zbm.sh" "$BUILD/src" "$STAMP"

cp "$IMAGE/zbm/hooks/early-setup.d/05-trial-watchdog.sh" "$BUILD/hooks/"
chmod +x "$BUILD/hooks/05-trial-watchdog.sh"
# reproducible: the initramfs is the same on every builder (A-2251). Without it the cpio carries each
# build's file times and inode numbers (the two-builder build of 2026-11-19 differed only there). With
# it, dracut sets every file newer than its own dracut-functions.sh to that file's time, which comes
# from the pinned container, and writes the cpio with --reproducible (inodes numbered from 1, no device).
cat >"$BUILD/dracut.conf.d/flintwall.conf" <<'CONF'
reproducible="yes"
add_drivers+=" i6300esb iTCO_wdt iTCO_vendor_support lpc_ich i2c_i801 sp5100_tco wdat_wdt it87_wdt w83627hf_wdt f71808e_wdt ipmi_watchdog ipmi_si "
install_optional_items+=" /usr/bin/sha256sum /usr/bin/xargs /usr/bin/find /usr/bin/sort /usr/bin/cut "
zfsbootmenu_early_setup+=" /build/hooks/05-trial-watchdog.sh "
CONF

# The hostid every box uses, so the first import doesn't fail and retry
zgenhostid -f -o "$BUILD/hostid" "$HOSTID"

# Upstream's build container, by the digest platform.conf pins, never by its tag (A-2250). podman pulls
# a digest reference by content, and the image id (the config's digest) is checked again here, so a
# local image under that name that isn't the pinned one stops the build. --pull=never: the run uses
# exactly the image checked.
command -v podman >/dev/null 2>&1 || die "podman isn't installed here: run image/build/setup-builder.sh"
case "$ZBM_BUILDER_DIGEST" in sha256:????????????????????????????????????????????????????????????????) ;;
*) die "no usable pin for the build container (platform.conf ZBM_BUILDER_DIGEST '$ZBM_BUILDER_DIGEST')" ;;
esac
IMG=$ZBM_BUILDER_IMAGE@$ZBM_BUILDER_DIGEST
podman image exists "$IMG" || podman pull -q "$IMG" >/dev/null || die "couldn't pull the build container $IMG"
got=$(podman image inspect --format '{{.Id}}' "$IMG") || die "couldn't read the build container $IMG"
case "$got" in sha256:*) ;; *) got=sha256:$got ;; esac
[ "$got" = "$ZBM_BUILDER_IMAGE_ID" ] ||
	die "the build container $IMG is image $got, not platform.conf's ZBM_BUILDER_IMAGE_ID $ZBM_BUILDER_IMAGE_ID: refusing to build with it"
echo "make-zbm: build container $IMG, image $got"

# The container's network setup wants iptables. Host networking avoids needing it on a build machine.
bash "$BUILDER" -d podman -i "$IMG" -b "$BUILD" -l "$BUILD/src" -O --network=host -O --pull=never -- \
	-e '.EFI.Enabled = true' \
	-e '.Components.Enabled = false' \
	-e ".Kernel.CommandLine = \"$CMDLINE\"" \
	-e '.Kernel.Prefix = "zfsbootmenu"' \
	-e '.EFI.Versions = false'

efi=$(ls -t "$BUILD"/build/*.EFI | head -n 1)
tmp=$(mktemp -d)
# Padding the command line lets fw-platform rewrite it in place, with no PE layout changes.
printf '%-1024s' "$CMDLINE" >"$tmp/cmdline"
[ "$(wc -c <"$tmp/cmdline")" -eq 1024 ] || {
	echo "command line too long"
	exit 1
}
vma=$(objdump -h "$efi" | awk '$2 == ".cmdline" { print $4 }')
objcopy --remove-section .cmdline "$efi" "$tmp/nocl.efi"
objcopy --add-section .cmdline="$tmp/cmdline" --change-section-vma ".cmdline=0x$vma" \
	"$tmp/nocl.efi" "$OUT/zfsbootmenu.efi"
objdump -h "$OUT/zfsbootmenu.efi" | grep -E ' \.(cmdline|initrd|linux) '
rm -rf "$tmp"
inputs >"$OUT/zfsbootmenu.inputs"
ls -l "$OUT/zfsbootmenu.efi"
echo "make-zbm: ZFSBootMenu $V, stamped '$STAMP'"

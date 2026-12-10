#!/bin/sh
# Builds the installer: one EFI file holding a kernel and everything else in its initramfs, so it
# runs from RAM, and needs nothing from the media it came from. The ISO and the USB image are that
# file in a FAT image. It boots from either, or copied to an existing ESP.
#
#   VERSION=1.0.0 OUT=<dir> sh make-installer.sh
#
# Needs $OUT/rootfs-$VERSION.tar and $OUT/zfsbootmenu.efi.
# Output: $OUT/flintwall-$VERSION-installer.efi, $OUT/flintwall-$VERSION.iso and
# $OUT/flintwall-$VERSION-usb.img
#
# With ANSWER=<file>, that file goes on the ISO, for an unattended install from the media alone.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
IMAGE=$HERE/..
: "${VERSION:?set VERSION}"
: "${OUT:?set OUT}"
TAR=$OUT/rootfs-$VERSION.tar
ZBM=$OUT/zfsbootmenu.efi
. "$HERE/epoch-lib.sh"
EPOCH=$(build_epoch "$HERE") || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

# Both consoles, serial last, so both see the kernel and installer messages. fw-platform runs a
# wizard on each if there's no answer file. memhp_default_state=online, so the installer runs from
# and sizes the ARC by all the memory a VM was given, not the 1 GiB it has without hotplug's (A-103).
CMDLINE="console=tty0 console=ttyS0,115200n8 panic=10 module.sig_enforce=1 watchdog.handle_boot_enabled=1 memhp_default_state=online loglevel=5 rdinit=/sbin/init"

echo "== the installer's own tree: the image, with its overlay on top"
mkdir "$T/tree"
tar -C "$T/tree" -xpf "$TAR" --exclude='./boot/*'
tar -C "$IMAGE/installer/overlay" --owner=0 --group=0 -cf - etc usr | tar -C "$T/tree" --no-overwrite-dir -xf -
chmod +x "$T"/tree/usr/libexec/flintwall/*
# The image only has ZFS in its initramfs. The installer has no such thing, so it gets them back.
KVER=$(ls "$T/tree/lib/modules")
tar -C "$T/tree/lib/modules/$KVER" -xf "$OUT/rootfs-$VERSION.zfs-modules.tar"
chroot "$T/tree" /sbin/depmod "$KVER"
# Its firmware-facing parts come from the tar, untouched: installed bytes are the update's bytes.
P=$T/tree/usr/share/flintwall/payload
mkdir -p "$P"
cp "$TAR" "$P/rootfs.tar"
cp "$ZBM" "$P/zfsbootmenu.efi"
echo "$VERSION" >"$P/VERSION"
(cd "$P" && sha256sum rootfs.tar zfsbootmenu.efi >SHA256SUMS)
# A tmpfs root, so these can't be links to datasets that don't exist yet.
# The installer lets hardware matching load watchdog drivers, for the kernel to feed what's running.
sed -i '/^install .* \/bin\/true$/d' "$T/tree/etc/modprobe.d/flintwall.conf"
rm -f "$T/tree/etc/hostname"
echo flintwall-install >"$T/tree/etc/hostname"
# The installer's own accounts are the image's base, as files: it has no state dataset to link to.
for f in passwd group shadow; do
	rm -f "$T/tree/etc/$f"
	cp "$T/tree/usr/share/flintwall/accounts/$f" "$T/tree/etc/$f"
done

echo "== initramfs"
# Fixed order and times. zstd, as the kernel unpacks it far faster than gzip and it's a big archive.
find "$T/tree" -exec touch -h -d "@$EPOCH" {} +
(cd "$T/tree" && find . | LC_ALL=C sort | cpio -o -H newc --quiet --reproducible --owner 0:0) |
	zstd -T0 -12 -q >"$T/initramfs.zst"
ls -l "$T/initramfs.zst"

echo "== EFI file"
tar -C "$T" -xf "$TAR" ./boot/vmlinuz-lts
efi-mkuki -c "$CMDLINE" -S /usr/lib/systemd/boot/efi/linuxx64.efi.stub -o "$OUT/flintwall-$VERSION-installer.efi" \
	"$T/boot/vmlinuz-lts" "$T/initramfs.zst"
ls -l "$OUT/flintwall-$VERSION-installer.efi"

echo "== ISO"
efi=$OUT/flintwall-$VERSION-installer.efi
size_kib=$(($(stat -c %s "$efi") / 1024 + 8192))
truncate -s "${size_kib}K" "$T/efi.img"
# The same media from the same EFI file on every builder (A-2252). The FAT volume's id and the GPT's
# GUIDs come from the EFI file's hash, not from randomness, and the FAT's times are mkfs.fat's
# constants (--invariant) and the epoch (mtools reads SOURCE_DATE_EPOCH); the ISO's files carry the
# epoch, as xorriso's volume dates already do.
export SOURCE_DATE_EPOCH="$EPOCH"
h=$(sha256sum "$efi" | cut -d' ' -f1)
# A GUID's 32 hex digits from a hash of what it names and the EFI file's hash.
guid_of() { printf '%s %s' "$1" "$h" | sha256sum | sed -E 's/^(.{8})(.{4})(.{4})(.{4})(.{12}).*/\1-\2-\3-\4-\5/'; }
mkfs.vfat -F 32 -n FLINTWALL --invariant -i "$(echo "$h" | cut -c1-8)" "$T/efi.img" >/dev/null
mmd -i "$T/efi.img" ::/EFI ::/EFI/BOOT
mcopy -i "$T/efi.img" "$efi" ::/EFI/BOOT/BOOTX64.EFI
mkdir -p "$T/iso/flintwall"
cat >"$T/iso/flintwall/README" <<EOF
Flintwall $VERSION installer. An answer file goes at flintwall/answer.conf, on this media or
on any FAT or ISO volume the machine can see.
EOF
if [ -n "${ANSWER:-}" ]; then
	cp "$ANSWER" "$T/iso/flintwall/answer.conf"
fi
# The boot catalogue counts an image's size in 16 bits of 512-byte sectors, 32 MiB at most, and this
# one is far bigger. A count of 1 tells UEFI to read on to the end of the volume, so the image has
# to be inside it, not appended.
mkdir -p "$T/iso/boot"
cp "$T/efi.img" "$T/iso/boot/efi.img"
find "$T/iso" -exec touch -h -d "@$EPOCH" {} +
xorriso -as mkisofs -quiet -o "$OUT/flintwall-$VERSION.iso" -iso-level 3 -full-iso9660-filenames -r \
	-volid "FLINTWALL" -e boot/efi.img -no-emul-boot -boot-load-size 1 "$T/iso"
ls -l "$OUT/flintwall-$VERSION.iso"

echo "== USB image"
# One partition, a real ESP, starting at 1 MiB. Write it to a stick, and the answer file can go on it.
usb=$OUT/flintwall-$VERSION-usb.img
efi_bytes=$(stat -c %s "$T/efi.img")
rm -f "$usb"
truncate -s $((efi_bytes + 2 * 1024 * 1024)) "$usb"
sgdisk -n 1:2048:+$((efi_bytes / 512 - 1)) -t 1:EF00 -c 1:FLINTWALL -U "$(guid_of disk)" -u "1:$(guid_of esp)" "$usb" >/dev/null
dd if="$T/efi.img" of="$usb" bs=1M seek=1 conv=notrunc status=none
sgdisk -v "$usb" | grep -q 'No problems found' || {
	echo "the USB image's partition table doesn't verify"
	exit 1
}
ls -l "$usb"

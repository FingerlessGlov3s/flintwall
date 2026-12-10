#!/bin/sh
# Makes a whole-disk image: ESP plus pool, with one boot environment, the layout in
# docs/spec/08-os-platform.md. In the real product the installer does this on a real disk.
#
#   VERSION=1.0.0 ZBM_EFI=/path/zfsbootmenu.efi sh make-disk.sh
#
# Output: /root/out/disk.img (16 GiB, sparse), ready to write to a disk.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
: "${VERSION:?set VERSION}"
: "${ZBM_EFI:?set ZBM_EFI to the ZFSBootMenu EFI file}"
OUT=/root/out
IMG=$OUT/disk.img
BE=fw-$VERSION
HOSTID=0f1157a1
SIZE=${SIZE:-16G}
ALT=/mnt/target

# The pool records the hostid of whoever created it. Imports later use the same value, so nothing
# ever needs -f. This is the build machine pretending to be a Flintwall box.
zgenhostid -f -o /etc/hostid "$HOSTID"

rm -f "$IMG"
truncate -s "$SIZE" "$IMG"
sgdisk -n 1:1M:+512M -t 1:EF00 -c 1:ESP -n 2:0:0 -t 2:BF00 -c 2:zroot "$IMG" >/dev/null
LOOP=$(losetup -f)
losetup -P "$LOOP" "$IMG"
trap 'umount -R "$ALT" 2>/dev/null; zpool export zroot 2>/dev/null; losetup -d "$LOOP"' EXIT
sleep 1

mkfs.vfat -F 32 -n FLINTWALL "${LOOP}p1" >/dev/null

# Pool settings from the spec. compatibility= limits features to what OpenZFS 2.3 knows, so an older
# boot environment and ZFSBootMenu can always read the pool.
zpool create -f -R "$ALT" -m none \
	-o ashift=12 -o autotrim=on -o compatibility=openzfs-2.3-linux \
	-O compression=lz4 -O atime=off -O xattr=sa -O acltype=posixacl -O dnodesize=auto \
	zroot "${LOOP}p2"

zfs create -o mountpoint=none zroot/ROOT
# Kernel arguments for every boot environment, unless one overrides it. ZFSBootMenu adds root= itself.
zfs set "org.zfsbootmenu:commandline=console=tty0 console=ttyS0,115200 panic=10 zfs.zfs_arc_max=490733568 init_on_free=1" zroot/ROOT
# ZFSBootMenu guesses the root= format from /etc/os-release. The image has no alpine-release package,
# so it guessed root=zfs:, which Alpine's init reads as a host called zfs. Say it explicitly.
zfs set "org.zfsbootmenu:rootprefix=root=ZFS=" zroot/ROOT

zfs create -o mountpoint=none zroot/data
zfs create -o canmount=noauto -o mountpoint=/config "zroot/data/config-$BE"
zfs create -o mountpoint=/var/log -o compression=zstd -o quota=2G -o sync=disabled zroot/data/log
zfs create -o mountpoint=/var/lib/flintwall/metrics -o quota=2G zroot/data/metrics
zfs create -o mountpoint=/var/lib/flintwall/state zroot/data/state
zfs create -o mountpoint=/var/lib/flintwall/ip-database -o com.sun:auto-snapshot=false zroot/data/ip-database
zfs create -o mountpoint=none -o refreservation=512M zroot/reserved

# Filled from the same tar as an update
sh "$HERE/install-be.sh" "$OUT/rootfs-$VERSION.tar" "$BE"
zpool set "bootfs=zroot/ROOT/$BE" zroot

# First config
zfs mount "zroot/data/config-$BE"
echo "schema=1" >"$ALT/config/flintwall.conf"
zfs unmount "zroot/data/config-$BE"

echo "== ESP"
mkdir -p /mnt/esp
mount "${LOOP}p1" /mnt/esp
mkdir -p /mnt/esp/EFI/ZBM /mnt/esp/EFI/BOOT
cp "$ZBM_EFI" /mnt/esp/EFI/ZBM/ZFSBOOTMENU.EFI
# The fallback path: boots with no NVRAM entries at all, as on a first boot or a replaced board
cp "$ZBM_EFI" /mnt/esp/EFI/BOOT/BOOTX64.EFI
if [ -d "$HERE/../zbm/hooks" ]; then cp -r "$HERE/../zbm/hooks" /mnt/esp/EFI/ZBM/hooks; fi
df -k /mnt/esp | tail -1
umount /mnt/esp

zfs list -o name,used,refer,mountpoint,canmount,readonly -r zroot
zpool get -H compatibility,ashift,autotrim,bootfs zroot
zpool export zroot
trap - EXIT
losetup -d "$LOOP"
ls -ls "$IMG"

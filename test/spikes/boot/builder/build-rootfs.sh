#!/bin/sh
# Builds a boot environment's contents from Alpine packages, with apk --root, and packs them as a
# tar. This is the "Build" step of the release pipeline in docs/spec/09-updates.md, without the
# lockfile and private mirror, which M1 adds.
#
#   VERSION=1.0.0 AUTHORIZED_KEYS=/root/keys sh build-rootfs.sh
#
# Output: /root/out/rootfs-$VERSION.tar and /root/out/rootfs-$VERSION.sizes
#
# Options, as environment variables:
#   PRUNE=1   keep only the spec's module allowlist in /lib/modules (see prune-modules.sh)
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OVERLAY=$HERE/../overlay
: "${VERSION:?set VERSION, such as 1.0.0}"
: "${AUTHORIZED_KEYS:?set AUTHORIZED_KEYS to a file of SSH public keys for the spike image}"
MIRROR=${MIRROR:-https://dl-cdn.alpinelinux.org/alpine/v3.24}
PRUNE=${PRUNE:-0}
OUT=/root/out
R=/root/rootfs-$VERSION
HOSTID=0f1157a1 # One fixed value for every Flintwall box. See make-disk.sh

# From the package table in docs/spec/08-os-platform.md, leaving out only what we build ourselves
# (bird, keepalived). Packages the spec doesn't list are in EXTRA, each with its reason.
BASE="alpine-baselayout busybox musl openrc ca-certificates-bundle kmod"
KERNEL="linux-lts linux-firmware-none intel-ucode amd-ucode"
ZFS="zfs zfs-libs zfs-lts"
FIREWALL="nftables"
PPP="ppp-daemon ppp-pppoe ppp-l2tp"
SERVICES="unbound dnsmasq radvd chrony-nts openssh-server dhcpcd"
OPTIONAL="net-snmp conntrack-tools"
TOOLS="efibootmgr smartmontools tcpdump bash"
DEBUG="iproute2-minimal iproute2-ss iproute2-tc ethtool wireguard-tools-wg"
# busybox-openrc: sysctl, syslog and similar services. busybox-mdev-openrc: fills /dev.
# Neither is in the spec's list, and the box doesn't come up without them.
EXTRA="busybox-openrc busybox-mdev-openrc"
BUILD_ONLY="apk-tools mkinitfs" # removed before packing

rm -rf "$R"
mkdir -p "$R/etc/apk/keys"
cp /etc/apk/keys/* "$R/etc/apk/keys/"
printf '%s/main\n' "$MIRROR" >"$R/etc/apk/repositories"

echo "== installing packages"
# shellcheck disable=SC2086
apk --root "$R" --initdb --arch x86_64 --no-cache --no-interactive add \
	$BASE $KERNEL $ZFS $FIREWALL $PPP $SERVICES $OPTIONAL $TOOLS $DEBUG $EXTRA $BUILD_ONLY

KVER=$(ls "$R/lib/modules")
echo "kernel: $KVER"

echo "== overlay"
# Owned by root, whoever checked this out. --no-overwrite-dir keeps / and /etc as the packages made them.
tar -C "$OVERLAY" --owner=0 --group=0 -cf - etc usr | tar -C "$R" --no-overwrite-dir -xf -
chmod +x "$R"/etc/init.d/fw-* "$R"/usr/sbin/fw-*

# What preload-modules=all loads. Module names from the same list the image is pruned to.
grep -v '^#' "$HERE/module-allowlist.txt" | grep -v '^$' >"$R/etc/flintwall/modules.allow"

echo "== update tool and trust list"
# Static, as all Flintwall Go binaries are. The release key is made once and kept outside the image.
(cd "$HERE/../update/fwimage" && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$OUT/fwimage" .)
cp "$OUT/fwimage" "$R/usr/sbin/fwimage"
[ -f "$OUT/release.key" ] || "$OUT/fwimage" keygen "$OUT/release.key" "$OUT/release.pub"
cp "$OUT/release.pub" "$R/etc/flintwall/release.pub"
# The same command line ZFSBootMenu is built with, which fw-update needs for trial entries
echo "ZBM_CMDLINE=\"$(cat "$OUT/zbm-cmdline")\"" >"$R/etc/flintwall/zbm.conf"

mkdir -p "$R/root/.ssh"
chmod 700 "$R/root/.ssh"
cp "$AUTHORIZED_KEYS" "$R/root/.ssh/authorized_keys"
chmod 600 "$R/root/.ssh/authorized_keys"
echo "flintwall" >"$R/etc/hostname"
printf 'FLINTWALL_VERSION=%s\nBUILD_DATE=%s\n' "$VERSION" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
	>"$R/etc/flintwall-release"

# Spike only: passwordless root on the serial console, on a private lab bridge. The real image has
# no default credential.
sed -i 's/^root:[^:]*:/root::/' "$R/etc/shadow"

# Generated into /run at boot, since / is read-only
ln -sf /run/resolv.conf "$R/etc/resolv.conf"

# Mountpoints have to exist in the image. ZFS can't create them under a read-only root.
mkdir -p "$R/config" "$R/var/log" "$R/var/lib/flintwall/metrics" "$R/var/lib/flintwall/state" \
	"$R/var/lib/flintwall/ip-database"

# The pool's compatibility= names this file. It comes from zfs-scripts, which is 33 MiB, so copy
# only this one, as the research recommends.
mkdir -p "$R/etc/zfs/compatibility.d"
cp /usr/share/zfs/compatibility.d/openzfs-2.3-linux "$R/etc/zfs/compatibility.d/"

echo "== hostid"
zgenhostid -f -o "$R/etc/hostid" "$HOSTID"

echo "== runlevels"
add_service() { ln -sf "/etc/init.d/$1" "$R/etc/runlevels/$2/$1"; }
mkdir -p "$R/etc/runlevels/sysinit" "$R/etc/runlevels/boot" "$R/etc/runlevels/default" "$R/etc/runlevels/shutdown"
for s in devfs dmesg mdev sysfs fw-fault fw-watchdog fw-modules; do add_service "$s" sysinit; done
for s in fw-mounts sysctl hostname bootmisc syslog; do add_service "$s" boot; done
for s in fw-net sshd fw-trial; do add_service "$s" default; done
for s in killprocs mount-ro; do add_service "$s" shutdown; done

if [ "$PRUNE" = 1 ]; then
	echo "== pruning modules to the allowlist"
	sh "$HERE/prune-modules.sh" "$R" "$KVER"
fi

echo "== initramfs"
# zfs is the feature the research found missing from the default list. zfshost adds /etc/hostid:
# without it the initramfs imports under another hostid, and the pool looks like someone else's.
echo /etc/hostid >"$R/etc/mkinitfs/features.d/zfshost.files"
echo 'features="base ata scsi nvme usb virtio zfs zfshost"' >"$R/etc/mkinitfs/mkinitfs.conf"
mount --bind /dev "$R/dev"
mount -t proc proc "$R/proc"
chroot "$R" mkinitfs -o /boot/initramfs-lts "$KVER"
umount "$R/proc" "$R/dev"

echo "== removing build-only packages"
# After this, nothing on the box can install or change software outside the update path.
# apk del refuses: linux-lts, zfs-lts and zfs all depend on mkinitfs, which depends on apk-tools.
# So the build deletes their files by list. The package database still shows them as installed.
for pkg in $BUILD_ONLY; do
	apk --root "$R" --no-cache info -L "$pkg" | grep -v 'contains:' | while read -r f; do
		if [ -n "$f" ] && { [ -f "$R/$f" ] || [ -L "$R/$f" ]; }; then rm -f "$R/$f"; fi
	done
done
rm -rf "$R/var/cache/apk" "$R/etc/apk/cache"
[ ! -e "$R/sbin/apk" ] && [ ! -e "$R/sbin/mkinitfs" ] || { echo "build-only files remain"; exit 1; }

echo "== sizes"
{
	echo "version $VERSION"
	echo "kernel $KVER"
	echo "packages $(wc -l <"$R/etc/apk/world") in world, $(grep -c '^P:' "$R/lib/apk/db/installed") installed"
	echo "total_bytes $(du -sb "$R" | cut -f1)"
	echo "lib_modules_bytes $(du -sb "$R/lib/modules" | cut -f1)"
	echo "lib_firmware_bytes $(du -sb "$R/lib/firmware" 2>/dev/null | cut -f1)"
	echo "boot_bytes $(du -sb "$R/boot" | cut -f1)"
	echo "vmlinuz_bytes $(stat -c %s "$R/boot/vmlinuz-lts")"
	echo "initramfs_bytes $(stat -c %s "$R/boot/initramfs-lts")"
	echo "module_files $(find "$R/lib/modules" -name '*.ko*' | wc -l)"
} | tee "$OUT/rootfs-$VERSION.sizes"

echo "== checks"
# A wrong owner on these is a security bug that nothing else would notice
for d in "$R" "$R/etc" "$R/usr" "$R/usr/sbin" "$R/etc/init.d" "$R/etc/ssh"; do
	[ "$(stat -c %u "$d")" = 0 ] || { echo "$d is not owned by root"; exit 1; }
done

echo "== packing"
tar -C "$R" --numeric-owner --xattrs --sort=name -cf "$OUT/rootfs-$VERSION.tar" .
ls -l "$OUT/rootfs-$VERSION.tar"

#!/bin/sh
# A stand-in for "a box that already runs something": Alpine on ext4, a swap partition and a FAT ESP
# with a boot file at the fallback path, set up the way an ordinary install is. The rehearsal of the
# real box's phases starts from this. Runs on the builder. Nothing from it reaches an image.
#
#   KEYS=<authorized_keys> ADDR=<address/len> GW=<gateway> OUT=<dir> sh make-old-os.sh
set -eu
: "${KEYS:?}"
: "${ADDR:?}"
: "${GW:?}"
: "${OUT:?}"
MIRROR=https://dl-cdn.alpinelinux.org/alpine/v3.24
IMG=$OUT/old-os.img
R=$(mktemp -d)
E=$(mktemp -d)

apk add -q e2fsprogs >/dev/null
rm -f "$IMG"
truncate -s 16G "$IMG"
# A 1 GiB ESP (A-5581): the phases put the whole installer on it (355 MB at 1.1.0) beside the old system's own boot file
# and the beside install's two boot menus (69 MB each), and the menu-wait phase rewrites a menu through a temporary
# copy, so another 69 MB. On 512 MiB that left about 21 MB, and the rewrite failed with no space left on the device.
sgdisk -n 1:1M:+1G -t 1:EF00 -c 1:esp -n 2:0:+4G -t 2:8200 -c 2:swap -n 3:0:0 -t 3:8300 -c 3:root "$IMG" >/dev/null
LOOP=$(losetup -f)
losetup -P "$LOOP" "$IMG"
trap 'set +e; umount "$E" 2>/dev/null; umount "$R" 2>/dev/null; losetup -d "$LOOP"; rmdir "$E" "$R" 2>/dev/null' EXIT
sleep 1
mkfs.vfat -F 32 "${LOOP}p1" >/dev/null
mkswap "${LOOP}p2" >/dev/null
mkfs.ext4 -q "${LOOP}p3"
mount "${LOOP}p3" "$R"
mkdir -p "$R/etc/apk/keys" "$R/boot/efi"
mount "${LOOP}p1" "$E"
cp /etc/apk/keys/* "$R/etc/apk/keys/"
printf '%s/main\n' "$MIRROR" >"$R/etc/apk/repositories"
apk --root "$R" --initdb --arch x86_64 --no-cache --no-interactive add alpine-base linux-virt openssh e2fsprogs dosfstools >/dev/null

cat >"$R/etc/fstab" <<EOF
/dev/sda3 / ext4 rw,relatime 0 1
/dev/sda1 /boot/efi vfat rw,relatime 0 2
/dev/sda2 none swap defaults 0 0
EOF
cat >"$R/etc/network/interfaces" <<EOF
auto lo
iface lo inet loopback

auto eth0
iface eth0 inet static
	address $ADDR
	gateway $GW
EOF
# The builder's own resolver, or NAMESERVER: no public resolver is built in.
if [ -n "${NAMESERVER:-}" ]; then echo "nameserver $NAMESERVER" >"$R/etc/resolv.conf"; else cp /etc/resolv.conf "$R/etc/resolv.conf"; fi
mkdir -p "$R/root/.ssh"
cp "$KEYS" "$R/root/.ssh/authorized_keys"
chmod 700 "$R/root/.ssh"
chmod 600 "$R/root/.ssh/authorized_keys"
echo old-system >"$R/etc/hostname"
mkdir -p "$R/etc/runlevels/sysinit" "$R/etc/runlevels/boot" "$R/etc/runlevels/default" "$R/etc/runlevels/shutdown"
for s in devfs dmesg mdev hwdrivers modules; do ln -sf "/etc/init.d/$s" "$R/etc/runlevels/sysinit/$s"; done
for s in hwclock modules sysctl hostname bootmisc syslog swap localmount; do ln -sf "/etc/init.d/$s" "$R/etc/runlevels/boot/$s"; done
for s in networking sshd; do ln -sf "/etc/init.d/$s" "$R/etc/runlevels/default/$s"; done
for s in killprocs savecache mount-ro; do ln -sf "/etc/init.d/$s" "$R/etc/runlevels/shutdown/$s"; done
sed -i 's/^#PermitRootLogin.*/PermitRootLogin prohibit-password/' "$R/etc/ssh/sshd_config"
sed -i 's/^root:[^:]*:/root:*:/' "$R/etc/shadow"
sed -i 's/^#*ttyS0.*/ttyS0::respawn:\/sbin\/getty -L 115200 ttyS0 vt100/' "$R/etc/inittab"

KVER=$(ls "$R/lib/modules")
echo 'features="base ext4 scsi virtio"' >"$R/etc/mkinitfs/mkinitfs.conf"
mount --bind /dev "$R/dev"
mount -t proc proc "$R/proc"
chroot "$R" mkinitfs -o /boot/initramfs-virt "$KVER" >/dev/null
umount "$R/proc" "$R/dev"
mkdir -p "$E/EFI/BOOT"
efi-mkuki -c "root=/dev/sda3 rootfstype=ext4 modules=sd-mod,virtio_scsi,ext4 console=ttyS0,115200 ro" \
	-S /usr/lib/systemd/boot/efi/linuxx64.efi.stub -o "$E/EFI/BOOT/BOOTX64.EFI" \
	"$R/boot/vmlinuz-virt" "$R/boot/initramfs-virt"
ls -l "$E/EFI/BOOT"
sync

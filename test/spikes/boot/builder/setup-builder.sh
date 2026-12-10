#!/bin/sh
# Prepares the build VM: an Alpine 3.24 cloud image, with ZFS to write the pool and the tools to
# partition, sign and repack EFI files. Run once, as root, on the build VM.
set -eu

# The cloud image leaves no resolver when cloud-init's network config has only static addresses
[ -s /etc/resolv.conf ] || echo "nameserver ${NAMESERVER:?set NAMESERVER: this machine has no resolver}" >/etc/resolv.conf

sed -i 's|^#\(.*/community\)$|\1|' /etc/apk/repositories
apk update
apk upgrade --no-interactive
# The kernel may have just moved. zfs-virt is built for exactly one linux-virt.
apk add linux-virt zfs zfs-virt zfs-scripts sgdisk dosfstools mtools openssl binutils xz zstd tar \
	coreutils util-linux-misc go
modprobe zfs 2>/dev/null || { echo "zfs did not load, reboot onto the upgraded kernel first"; exit 1; }
zfs version

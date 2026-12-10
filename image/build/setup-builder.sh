#!/bin/sh
# Prepares a build machine: an Alpine VM of the image's branch, with ZFS to read the compatibility
# file, tools to make EFI files and an ISO, and podman for ZFSBootMenu's own build container.
# Run once, as root. Any Linux with these tools works.
set -eu
[ -s /etc/resolv.conf ] || echo "nameserver ${NAMESERVER:?set NAMESERVER: this machine has no resolver}" >/etc/resolv.conf
sed -i 's|^#\(.*/community\)$|\1|' /etc/apk/repositories
apk update
apk add --no-interactive zfs zfs-scripts sgdisk dosfstools mtools openssl binutils xz zstd tar coreutils \
	util-linux-misc cpio efi-mkuki systemd-efistub merge-usr xorriso libcap-utils pax-utils bash podman \
	fuse-overlayfs
# The docs site the image carries (A-4373): compressed copies of its files, and fetching the pinned Hugo and Pagefind.
apk add --no-interactive brotli curl
# abuild, for our own builds of Alpine's packages (build-libnfct.sh, A-774), which makes its own user.
apk add --no-interactive alpine-sdk
# podman needs cgroups at every boot, not only this one, and its storage needs overlay and fuse.
rc-update add cgroups default >/dev/null 2>&1 || true
rc-service cgroups start 2>/dev/null || true
# A cloud image's kernel can move on with these packages, which leaves the running one with no modules.
if ! modprobe overlay 2>/dev/null || ! modprobe fuse 2>/dev/null; then
	echo "setup-builder: the running kernel, $(uname -r), has no overlay or fuse module: reboot into the one just installed"
fi

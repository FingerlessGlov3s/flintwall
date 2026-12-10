#!/bin/sh
# Prepares the VM: packages, a ZFS pool on the second disk, and data to fill the ARC with.
# Run once, on a 4 GB Alpine VM with linux-lts and an empty second disk. See README.md.
set -eu
DISK=${DISK:-/dev/sdb}
FILL_GB=${FILL_GB:-5}
SMALL_FILES=${SMALL_FILES:-100000}

apk add --no-progress zfs zfs-lts nftables conntrack-tools iproute2 iproute2-ss time >/dev/null
modprobe zfs

if ! zpool list mem >/dev/null 2>&1; then
	# The pool settings from docs/spec/08-os-platform.md
	zpool create -f -o ashift=12 -O compression=lz4 -O atime=off -O xattr=sa -m /mem mem "$DISK"
fi
mkdir -p /mem/fill /mem/small

# Incompressible data, so compressed ARC can't hide how much was read
i=1
while [ "$i" -le "$FILL_GB" ]; do
	[ -s "/mem/fill/$i" ] || dd if=/dev/urandom of="/mem/fill/$i" bs=1M count=1024 2>/dev/null
	i=$((i + 1))
done

# Small files, because a filesystem with many of them costs metadata rather than data
if [ ! -f /mem/small/done ]; then
	awk -v n="$SMALL_FILES" 'BEGIN { for (i = 0; i < n; i++) { d = int(i / 1000); if (i % 1000 == 0) printf "mkdir -p /mem/small/%d\n", d; printf "echo %d-%d > /mem/small/%d/%d\n", i, i * 7, d, i } }' | sh
	touch /mem/small/done
fi
sync
zpool list mem
zfs list mem

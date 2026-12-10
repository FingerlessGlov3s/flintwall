#!/bin/sh
# Writes the builder's disk image onto the box's disk, and resets NVRAM, so firmware starts as it would
# on a new machine, with no boot entries. Run on the Proxmox host, with no snapshots on the box.
#
#   sh write-disk.sh [disk.img on the builder]
set -eu

VMID=${VMID:-902}
BUILDER=${BUILDER_ADDR:-10.90.0.22}
IMG=${1:-/root/out/disk.img}
qm stop "$VMID" 2>/dev/null || true
sleep 1
DEV=$(pvesm path "local-lvm:vm-$VMID-disk-1")
lvchange -ay "$DEV"
# Sparse copy: the thin volume only takes space for what's really used
ssh -o BatchMode=yes -o StrictHostKeyChecking=no "root@$BUILDER" \
	"zstd -1 -c -T0 $IMG" | zstd -d -c | dd of="$DEV" bs=1M conv=sparse iflag=fullblock status=none
# A new NVRAM from the firmware's template. Delete any snapshots before this.
EFI=$(pvesm path "local-lvm:vm-$VMID-disk-0")
lvchange -ay "$EFI"
dd if=/usr/share/pve-edk2-firmware/OVMF_VARS_4M.fd of="$EFI" bs=1M status=none
sync
echo "written to $DEV"

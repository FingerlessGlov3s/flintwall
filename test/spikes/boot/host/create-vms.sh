#!/bin/sh
# Creates the two disposable VMs for the boot spike. Run on the Proxmox host, as root.
#
#   PUBKEYS=/path/to/authorized_keys sh create-vms.sh
#
# 902 is the box under test: UEFI, 4 GB, a virtual i6300esb watchdog, serial console, one 16 GiB
# disk. It has no OS until builder/make-disk.sh's image is written to its disk.
# 912 is the build machine: Alpine's cloud image, on the same private bridge.
#
# Remove them with: qm destroy 902 --purge; qm destroy 912 --purge
set -eu

: "${PUBKEYS:?set PUBKEYS to a file of SSH public keys}"
TARGET=${TARGET:-902}
BUILDER=${BUILDER:-912}
IMG=generic_alpine-3.24.1-x86_64-uefi-cloudinit-r0.qcow2
URL=https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/cloud/$IMG

ip link show vmbr90 >/dev/null || { echo "vmbr90 missing: see test/lab/proxmox-vm.sh"; exit 1; }

# VM ids are shared with other lab work. Never adopt a VM with the same id and a different name.
check_owner() {
	if qm status "$1" >/dev/null 2>&1 && ! qm config "$1" | grep -q "^name: $2$"; then
		echo "VM $1 exists and is not $2: pick another id"; exit 1
	fi
}
check_owner "$TARGET" flintwall-boot
check_owner "$BUILDER" flintwall-builder
[ -f "/var/lib/vz/$IMG" ] || curl -fsSL --max-time 300 -o "/var/lib/vz/$IMG" "$URL"

if ! qm status "$TARGET" >/dev/null 2>&1; then
	# --vga serial0 means no display, so firmware, menu and kernel have only the serial port.
	# --boot order= is deliberately left off: with a bootindex, OVMF rewrites BootOrder from QEMU's
	# list on every boot, which a real board doesn't do and which hides how NVRAM entries behave.
	qm create "$TARGET" --name flintwall-boot --memory 4096 --cores 4 --cpu host --machine q35 \
		--bios ovmf --ostype l26 --net0 virtio,bridge=vmbr90 --serial0 socket --vga serial0 \
		--scsihw virtio-scsi-single --onboot 0
	qm set "$TARGET" --efidisk0 local-lvm:1,efitype=4m,pre-enrolled-keys=0
	qm set "$TARGET" --scsi0 local-lvm:16
	qm set "$TARGET" --watchdog model=i6300esb,action=reset
	sed -i "/^boot:/d" "/etc/pve/qemu-server/$TARGET.conf"
fi

if ! qm status "$BUILDER" >/dev/null 2>&1; then
	qm create "$BUILDER" --name flintwall-builder --memory 4096 --cores 4 --cpu host --machine q35 \
		--bios ovmf --ostype l26 --net0 virtio,bridge=vmbr90 --serial0 socket --vga serial0 \
		--scsihw virtio-scsi-single --onboot 0
	qm set "$BUILDER" --efidisk0 local-lvm:1,efitype=4m,pre-enrolled-keys=0
	qm importdisk "$BUILDER" "/var/lib/vz/$IMG" local-lvm
	qm set "$BUILDER" --scsi0 "local-lvm:vm-$BUILDER-disk-1" --boot order=scsi0
	qm resize "$BUILDER" scsi0 40G
	qm set "$BUILDER" --ide2 local-lvm:cloudinit --ipconfig0 ip=10.90.0.22/24,gw=10.90.0.1 \
		--nameserver "${NAMESERVER:?set NAMESERVER to the lab resolver}" --ciuser root --sshkeys "$PUBKEYS"
	qm start "$BUILDER"
fi
qm config "$TARGET"

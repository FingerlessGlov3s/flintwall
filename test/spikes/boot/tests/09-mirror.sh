#!/bin/sh
# Question 9: single disk to mirror with zpool attach, an ESP on both, and booting with either removed,
# from a named entry and from the fallback path alone.
# Run on the Proxmox host, after 00-baseline.sh. Adds a second disk to the VM.
cd "$(dirname "$0")/.." || exit 1
. host/lib.sh
. tests/lib-trial.sh
serial_start

power_off() {
	box poweroff 2>/dev/null
	for _ in $(seq 1 60); do qm status "$VMID" | grep -q stopped && return 0; sleep 1; done
	qm stop "$VMID"
}
boot_and_report() {
	serial_mark "$1"
	T0=$(date +%s)
	qm start "$VMID" >/dev/null
	expect_be "$OLD" "${BOOT_WAIT:-120}"
	echo "up $(($(date +%s) - T0)) s after power on"
	box "zpool list -H -o health zroot; ls /sys/block | grep -vE 'loop|ram' | tr '
' ' '; efibootmgr | grep -E 'BootCurrent'"
	serial_since | grep 'BdsDxe: starting' | cut -c14-120
	# fw-health counts DEGRADED as passing: a dead disk shouldn't stop the box
	box 'fw-health | grep -E "pool|FAIL"; zpool status zroot | sed -n "/config:/,/errors/p"'
}

fresh_box "mirror"
power_off
note "second disk: partition table copied on the host, because the image has no partitioning tool"
qm set "$VMID" --scsi1 local-lvm:16 >/dev/null
DISK1=$(qm config "$VMID" | sed -n 's/^scsi0: \(local-lvm:[^,]*\).*/\1/p')
DISK2=$(qm config "$VMID" | sed -n 's/^scsi1: \(local-lvm:[^,]*\).*/\1/p')
D1=$(pvesm path "$DISK1")
D2=$(pvesm path "$DISK2")
lvchange -ay "$D1" "$D2" 2>/dev/null
sgdisk -R "$D2" "$D1" >/dev/null && sgdisk -G "$D2" >/dev/null
lvchange -an "$D2" 2>/dev/null
qm start "$VMID" >/dev/null
expect_be "$OLD" 120

note "attach: the commands /system/disk attach would run"
box 'cat <<"EOS" | sh -e
blkid /dev/sdb1 /dev/sdb2 || true
which mkfs.vfat mkdosfs sgdisk 2>&1 | head -3
mkfs.vfat -n FLINTWALL /dev/sdb1 >/dev/null
mkdir -p /tmp/a /tmp/b; mount -t vfat /dev/sda1 /tmp/a; mount -t vfat /dev/sdb1 /tmp/b
cp -r /tmp/a/* /tmp/b/
sync; diff -r /tmp/a /tmp/b && echo "ESPs match"
df -k /tmp/b | tail -1
umount /tmp/a /tmp/b
s=$(date +%s)
zpool attach zroot sda2 sdb2
zpool status zroot | sed -n "/scan:/,/errors/p"
zpool wait -t resilver zroot
echo "resilver_seconds=$(( $(date +%s) - s ))"
zpool status zroot | sed -n "/scan:/,/errors/p"
efibootmgr -q -c -d /dev/sdb -p 1 -L "Flintwall disk 2" -l "\\EFI\\ZBM\\ZFSBOOTMENU.EFI"
efibootmgr | grep -E "BootOrder|Flintwall"
EOS'
[ "$(box zpool list -H -o health zroot)" = ONLINE ] && pass "mirror online" || fail "mirror not online"
box 'zpool status zroot | grep -q mirror' && pass "pool is a mirror" || fail "not a mirror"

note "the trial path writes TRIAL.EFI to both ESPs"
box 'fw-update trial 1.1.0 copy; for d in sda1 sdb1; do mkdir -p /tmp/x; mount -t vfat /dev/$d /tmp/x; ls -l /tmp/x/EFI/ZBM/TRIAL.EFI; rm /tmp/x/EFI/ZBM/TRIAL.EFI; umount /tmp/x; done; efibootmgr -q -N; zfs inherit org.flintwall:trial zroot/ROOT/fw-1.1.0; sync'
qm snapshot "$VMID" mirror >/dev/null 2>&1

echo
echo "=== both disks, plain boot"
power_off
boot_and_report "both disks"

echo
echo "=== disk 1 removed. Its entry is in BootOrder and now points nowhere"
power_off
qm set "$VMID" --delete scsi0 >/dev/null
boot_and_report "disk 1 removed"
[ "$(box zpool list -H -o health zroot)" = DEGRADED ] && pass "pool DEGRADED, box running" || fail "pool not degraded"
box 'cat /var/log/flintwall-boot.log | tail -2; zfs list -H -o name,mounted zroot/data/log'

echo
echo "=== disk 1 back, resilver, then disk 2 removed"
power_off
qm set "$VMID" --scsi0 "$DISK1" >/dev/null
boot_and_report "disk 1 back"
box 'zpool status zroot | sed -n "/scan:/,/errors/p"; zpool online zroot sda2 2>&1 | tail -1; zpool wait -t resilver zroot; zpool status zroot | sed -n "/scan:/,/errors/p"'
power_off
qm set "$VMID" --delete scsi1 >/dev/null
boot_and_report "disk 2 removed"
[ "$(box zpool list -H -o health zroot)" = DEGRADED ] && pass "pool DEGRADED on the other side" || fail "pool not degraded"

echo
echo "=== fallback path 1: Flintwall's entries deleted from NVRAM, disk 1 only. The firmware's own list still has network boot in it"
for n in $(box "efibootmgr | sed -n 's/^Boot\([0-9A-F]\{4\}\)\*\{0,1\} Flintwall.*/\1/p'"); do box "efibootmgr -q -B -b $n"; done
box "efibootmgr | grep -E 'Flintwall|BootOrder'"
power_off
BOOT_WAIT=420 boot_and_report "fallback with old NVRAM, disk 1 only"
keep_evidence 09-fallback-network-first
serial_since | grep -E 'Start |failed to load|Boot0' | cut -c14-90 | head -12
power_off

echo
echo "=== fallback path 2: blank NVRAM, as on a replaced board, each disk alone"
nvram_reset() {
	efi=$(pvesm path "local-lvm:vm-$VMID-disk-0")
	lvchange -ay "$efi" 2>/dev/null
	dd if=/usr/share/pve-edk2-firmware/OVMF_VARS_4M.fd of="$efi" bs=1M status=none
	sync
}
nvram_reset
boot_and_report "fallback, blank NVRAM, disk 1 only"
keep_evidence 09-fallback-disk1
power_off
qm set "$VMID" --delete scsi0 >/dev/null
qm set "$VMID" --scsi1 "$DISK2" >/dev/null
nvram_reset
boot_and_report "fallback, blank NVRAM, disk 2 only"
keep_evidence 09-fallback-disk2
power_off

echo
echo "=== put the VM back as it was: one disk"
qm set "$VMID" --scsi0 "$DISK1" >/dev/null
qm delsnapshot "$VMID" mirror >/dev/null 2>&1
qm set "$VMID" --delete scsi1 >/dev/null
for u in $(qm config "$VMID" | cut -d: -f1 | grep '^unused'); do qm set "$VMID" --delete "$u" >/dev/null; done
qm config "$VMID" | grep -E '^(scsi|unused)'
results

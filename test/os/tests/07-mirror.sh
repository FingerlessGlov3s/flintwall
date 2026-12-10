#!/bin/sh
# A mirror: from the installer, and later with the tools in the image, as /system/disk attach will
# run them. Each disk must boot the box alone, from a named entry and from the fallback path.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start

BE=zroot/ROOT/fw-$IMG_VERSION
second_disk() {
	qm stop "$VMID" >/dev/null 2>&1
	wait_stopped 30
	for u in $(qm config "$VMID" | cut -d: -f1 | grep '^unused'); do
		qm set "$VMID" --delete "$u" >/dev/null 2>&1
	done
	if ! qm config "$VMID" | grep -q '^scsi1:'; then
		qm set "$VMID" --scsi1 "$DISK_STORE:$(partner_gb)" >/dev/null
	fi
	DISK1=$(qm config "$VMID" | sed -n "s/^scsi0: \($DISK_STORE:[^,]*\).*/\1/p")
	DISK2=$(qm config "$VMID" | sed -n "s/^scsi1: \($DISK_STORE:[^,]*\).*/\1/p")
	qm set "$VMID" --scsi0 "$DISK1,serial=FWLABMIRRORAAA" --scsi1 "$DISK2,serial=FWLABMIRRORBBB" >/dev/null
}
health() { box 'zpool get -H -o value health zroot'; }
pool_state() {
	box 'zpool status zroot | sed -n "/config:/,/errors/p"' | cut -c1-60
}
booted_root() { box "awk '\$2 == \"/\" { print \$1 }' /proc/mounts"; }
boot_and_check() {
	label=$1
	qm stop "$VMID" >/dev/null 2>&1
	wait_stopped 20
	cold_boot "$label"
	t0=$(date +%s)
	if wait_ssh 420; then pass "$label: up in $(($(date +%s) - t0)) s"; else
		fail "$label: no SSH"
		serial_since | tail -20 | cut -c1-120
		return 1
	fi
	check "$label: on the right root" "$BE" "$(booted_root)"
	serial_since | grep -a 'BdsDxe: starting' | cut -c14-90
}

note "the installer, with two disks"
second_disk
export DISKS="serial:FWLABMIRRORAAA serial:FWLABMIRRORBBB"
PASS_HASH=$(test_password_hash)
export PASS_HASH
LABEL=mirror install_and_boot || results
unset DISKS
check "the pool is healthy" ONLINE "$(health)"
pool_state
check_has "the pool is a mirror" mirror-0 "$(box 'zpool status zroot')"
check "two partitions in it" 2 "$(box 'zpool list -vHP zroot' | grep -c '/dev/sd')"
box 'efibootmgr' | grep -aE '^Boot(Order|Current)|Flintwall' | cut -c1-70
check "two boot entries" 2 "$(box 'efibootmgr' | grep -ac 'Flintwall disk')"
for d in sda sdb; do
	out=$(box "mkdir -p /tmp/e; mount -t vfat -o ro /dev/${d}1 /tmp/e; sha256sum /tmp/e/EFI/ZBM/ZFSBOOTMENU.EFI /tmp/e/EFI/BOOT/BOOTX64.EFI | cut -d' ' -f1 | sort -u | wc -l; fw-platform efi-cmdline get /tmp/e/EFI/ZBM/ZFSBOOTMENU.EFI; umount /tmp/e")
	check_has "$d has an ESP, with its two copies the same" "1" "$(echo "$out" | head -1)"
	check_has "$d's boot menu has the answer's console" "console=ttyS0,115200n8" "$out"
done

note "disk 1 gone: the entry for it is dead, and the box boots from disk 2"
box poweroff
wait_stopped 60
qm set "$VMID" --delete scsi0 >/dev/null
boot_and_check "disk 1 removed"
check "degraded, and running" DEGRADED "$(health)"
box 'zpool status zroot | sed -n "/config:/,/errors/p"' | cut -c1-60

note "disk 1 back: it rejoins, and catches up"
box 'echo written-while-degraded >/var/log/while-degraded; zpool sync'
box poweroff
wait_stopped 60
qm set "$VMID" --scsi0 "$DISK1" >/dev/null
boot_and_check "disk 1 back"
box 'zpool online zroot sda2 2>/dev/null; zpool online zroot sdb2 2>/dev/null; zpool wait -t resilver zroot; true'
check "healthy again" ONLINE "$(health)"
check "with what was written meanwhile" written-while-degraded "$(box cat /var/log/while-degraded)"

note "disk 2 gone"
box poweroff
wait_stopped 60
qm set "$VMID" --delete scsi1 >/dev/null
boot_and_check "disk 2 removed"
check "degraded, on the other side" DEGRADED "$(health)"

note "blank NVRAM, as on a replaced board: the fallback path, each disk alone"
box poweroff
wait_stopped 60
reset_nvram
boot_and_check "blank NVRAM, disk 1 only"
check "no entries of ours, so this was the fallback path" 0 "$(box efibootmgr | grep -ac 'Flintwall')"
box poweroff
wait_stopped 60
qm set "$VMID" --delete scsi0 >/dev/null
qm set "$VMID" --scsi1 "$DISK2" >/dev/null
reset_nvram
boot_and_check "blank NVRAM, disk 2 only"
box poweroff
wait_stopped 60
qm set "$VMID" --scsi0 "$DISK1" >/dev/null

note "a single-disk box, then attach a second with what's in the image"
# Parked as unused while the single-disk install runs, which blanks only attached disks.
LABEL=single-then-attach
PASS_HASH=$(test_password_hash)
qm set "$VMID" --delete scsi1 >/dev/null 2>&1
install_and_boot || results
check_hasnt "it isn't a mirror yet" mirror "$(box 'zpool status zroot')"
box poweroff
wait_stopped 60
# That disk still holds the old mirror's half: another pool called zroot, with another GUID.
qm set "$VMID" --scsi1 "$DISK2" >/dev/null
cold_boot "with a second disk, holding another Flintwall pool"
if wait_ssh 120; then pass "it boots, with another zroot on the second disk"; else
	fail "no SSH with another zroot on the second disk"
	serial_since | grep -a 'more than one\|Kernel panic' | cut -c1-120 | head -4
fi
check_hasnt "and no init complained of two pools" "more than one matching pool" "$(serial_since)"
check "on the right root" "$BE" "$(booted_root)"
guid=$(box 'zpool get -H -o value guid zroot')
check_has "the pool imported is the one the command line names" "flintwall.pool=$guid" "$(box cat /proc/cmdline)"
check "one pool imported" 1 "$(box 'zpool list -H -o name | wc -l')"
# These disks have no serial, and one controller probes in either order, so which name each has
# this boot is read from the pool, never assumed. A run once found them the other way round.
OWN=$(box "zpool list -vHP zroot | awk '\$1 ~ /^\\/dev\\// { print \$1 }' | sed -E 's/[0-9]+\$//'")
case "$OWN" in
/dev/sda) OTHER=/dev/sdb ;;
/dev/sdb) OTHER=/dev/sda ;;
*)
	fail "the pool is on '$OWN', not one of the two disks"
	results
	;;
esac
note "this boot the pool is on $OWN, and the other disk is $OTHER"
check_has "control: the other is really there, unimported" "pool: zroot" "$(box "zpool import -d ${OTHER}2 2>/dev/null")"

note "attach refuses what it should"
out=$(box "fw-platform disk-attach $OWN $OTHER" 2>&1) && fail "attach took a disk that holds a filesystem" || check_has "attach refuses a disk holding something" "holds something" "$out"
check_has "control: the disk is untouched, its pool still there" "pool: zroot" "$(box "zpool import -d ${OTHER}2 2>/dev/null")"
out=$(box "fw-platform disk-attach $OWN $OWN" 2>&1) && fail "attach took the pool's own disk" || check_has "attach refuses the pool's own disk" "already in the pool" "$out"
out=$(box "fw-platform disk-attach $OTHER $OWN force" 2>&1) && fail "attach accepted a source not in the pool" || check_has "attach refuses a source not in the pool" "isn't in the pool" "$out"
out=$(box "fw-platform disk-attach /dev/sdz $OTHER force" 2>&1) && fail "attach accepted a disk that isn't there" || check_has "attach refuses a disk that isn't there" "isn't on this machine" "$out"
check "control: after all that, still one disk in the pool" "$OWN" "$(box "zpool list -vHP zroot | awk '\$1 ~ /^\\/dev\\// { print \$1 }' | sed -E 's/[0-9]+\$//'")"

note "attach, by the tools in the image"
box 'which sgdisk mkfs.vfat zpool efibootmgr'
box "fw-platform disk-attach $OWN $OTHER force" | grep -vE '^\s*$' | cut -c1-110 | tail -12
check "attach cleared the old pool's label: nothing else to import" "" "$(box 'zpool import 2>/dev/null | grep "pool:"')"
box 'zpool wait -t resilver zroot'
check "healthy, as a mirror" ONLINE "$(health)"
check_has "the pool is a mirror" mirror-0 "$(box 'zpool status zroot')"
box "sgdisk -v $OTHER" | tail -2 | cut -c1-80
check "the new disk's GPT verifies, by sgdisk" "No problems found" "$(box "sgdisk -v $OTHER" | grep -o 'No problems found' | head -1)"
check "the new ESP is FAT, labelled" FLINTWALL "$(box "blkid ${OTHER}1" | sed -n 's/.*LABEL="\([^"]*\)".*/\1/p')"
out=$(box "mkdir -p /tmp/a /tmp/b; mount -t vfat -o ro ${OWN}1 /tmp/a; mount -t vfat -o ro ${OTHER}1 /tmp/b; diff -r /tmp/a /tmp/b && echo same; umount /tmp/a /tmp/b")
check "the ESPs match" same "$out"
box efibootmgr | grep -aE '^BootOrder|Flintwall' | cut -c1-70
check_has "a boot entry for the new disk" "Flintwall disk 2" "$(box efibootmgr)"

note "an old copy of this box's own pool: a mirror member removed, then back, behind the other's writes"
box 'echo before-removal >/var/log/own-copy; zpool sync'
box poweroff
wait_stopped 60
qm set "$VMID" --delete scsi1 >/dev/null
boot_and_check "member removed"
check "degraded" DEGRADED "$(health)"
box 'echo after-removal >/var/log/own-copy; zpool sync'
box poweroff
wait_stopped 60
qm set "$VMID" --scsi1 "$DISK2" >/dev/null
boot_and_check "old member back"
check_hasnt "no init complained" "more than one matching pool" "$(serial_since)"
check "the newer data won" after-removal "$(box cat /var/log/own-copy)"
box 'zpool online zroot sda2 2>/dev/null; zpool online zroot sdb2 2>/dev/null; zpool wait -t resilver zroot; true'
check "and the old copy caught up" ONLINE "$(health)"

note "the new disk boots the box alone"
box poweroff
wait_stopped 60
qm set "$VMID" --delete scsi0 >/dev/null
boot_and_check "attached disk alone"
check "degraded, and running" DEGRADED "$(health)"
box poweroff
wait_stopped 60

note "put the VM back as it was: one disk"
qm set "$VMID" --scsi0 "$DISK1" >/dev/null
qm set "$VMID" --delete scsi1 >/dev/null 2>&1
for u in $(qm config "$VMID" | cut -d: -f1 | grep '^unused'); do qm set "$VMID" --delete "$u" >/dev/null 2>&1; done
qm config "$VMID" | grep -E '^(scsi|unused)'
results

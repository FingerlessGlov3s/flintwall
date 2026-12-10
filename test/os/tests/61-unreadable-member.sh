#!/bin/sh
# And A-3296 on a box: a pool member whose disk answers on the bus and fails every read (the SCSI
# device is set offline, which fails reads and writes with an I/O error and leaves the disk listed). A mirror
# of two disks and a blank third. The checks read the kernel, `zpool` and the partition tables.
#   1. control: both members are listed by their serial, and a wipe of a pool partition is refused
#   2. the member's disk made unreadable: ZFS faults it, and still
#        - the listing keeps it, by its serial and its kernel name (it is not reclassified as a gone disk)
#        - the wipe of its pool partition is refused as a pool member, even with force
#        - the third disk is not taken for the member's replacement by accident, and `replace old=serial:`
#          names the member and ends with the new disk in the mirror, the pool ONLINE
#   3. the new member made unreadable the same way: `detach` takes it out of the mirror, and what is left is
#      the first disk alone, ONLINE
#   4. the disk that was detached is a disk with a partition table and a leftover ZFS label: after it is back
#      readable, its pool partition is no longer a pool member's, and the wipe is accepted with force and
#      clears the label (the other kind of disk, A-3296)
# Nothing here reads a network (disk paths), so IPv6 has no part but the box's own management reads.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start
need_checks 17

BOX6=${BOX6:-2001:db8:90::11}
HOST6=${HOST6:-2001:db8:90::1}
DA=FWLABUNRAAAA
DB=FWLABUNRBBBB
DC=FWLABUNRCCCC
DD=FWLABUNRDDDD
disks_attach() {
	qm stop "$VMID" >/dev/null 2>&1
	wait_stopped 30
	qm config "$VMID" | grep -q "^scsi1:" || qm set "$VMID" --scsi1 "$DISK_STORE:$(partner_gb)" >/dev/null
	qm config "$VMID" | grep -q "^scsi2:" || qm set "$VMID" --scsi2 "$DISK_STORE:$(partner_gb)" >/dev/null
	qm config "$VMID" | grep -q "^scsi3:" || qm set "$VMID" --scsi3 "$DISK_STORE:8" >/dev/null
	V3=$(qm config "$VMID" | sed -n "s/^scsi3: \($DISK_STORE:[^,]*\).*/\1/p")
	V0=$(qm config "$VMID" | sed -n "s/^scsi0: \($DISK_STORE:[^,]*\).*/\1/p")
	V1=$(qm config "$VMID" | sed -n "s/^scsi1: \($DISK_STORE:[^,]*\).*/\1/p")
	V2=$(qm config "$VMID" | sed -n "s/^scsi2: \($DISK_STORE:[^,]*\).*/\1/p")
	qm set "$VMID" --scsi0 "$V0,serial=$DA" --scsi1 "$V1,serial=$DB" --scsi2 "$V2,serial=$DC" --scsi3 "$V3,serial=$DD" >/dev/null
}
disks_restore() {
	note "putting the box's disks back as they were"
	qm stop "$VMID" >/dev/null 2>&1
	wait_stopped 30
	qm set "$VMID" --delete scsi1 >/dev/null 2>&1
	qm set "$VMID" --delete scsi2 >/dev/null 2>&1
	qm set "$VMID" --delete scsi3 >/dev/null 2>&1
	for u in $(qm config "$VMID" | cut -d: -f1 | grep '^unused'); do qm set "$VMID" --delete "$u" >/dev/null 2>&1; done
	qm set "$VMID" --scsi0 "$V0" >/dev/null 2>&1
	check "the box has one disk again" "0" "$(qm config "$VMID" | grep -c '^scsi[123]:')"
}
kname() { box "for d in /sys/block/sd*; do grep -aq $1 \$d/device/vpd_pg80 2>/dev/null && echo \${d##*/}; done"; }
fl() { box "flint $* 2>&1; echo rc=\$?"; }
members() { box "zpool status -P zroot | awk '\$1 ~ /^\\/dev\\// || \$1 ~ /^[0-9]+\$/ { print \$1 \" \" \$2 }'"; }
wait_member_bad() { # <kernel disk name>
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt 120 ]; do
		box "dd if=/dev/zero of=/var/tmp/p9fill bs=1M count=8 conv=fsync 2>/dev/null; rm -f /var/tmp/p9fill; zpool status -P zroot" | grep "/dev/$1" | grep -qv ONLINE && return 0
		box "zpool status -P zroot | grep -c '/dev/$1'" | grep -q '^0$' && return 0
		sleep 3
	done
	return 1
}

note "a mirror of two disks from the installer, a blank third"
disks_attach
export DISKS="serial:$DA serial:$DB"
export PASS_HASH
PASS_HASH=$(test_password_hash)
ip -6 addr replace "$HOST6/64" dev vmbr90 nodad 2>/dev/null
LABEL=unreadable-member install_and_boot "mgmt-ipv6=$BOX6/64" || {
	disks_restore
	results
}
unset DISKS
check_has "the pool is a mirror" mirror-0 "$(box 'zpool status zroot')"
KA=$(kname $DA)
KB=$(kname $DB)
KC=$(kname $DC)
echo "    kernel names: A=$KA B=$KB C=$KC"
check "control: the third disk has no partition" "" "$(box "sgdisk -p /dev/$KC 2>&1 | awk '\$1 == 1 { print \$1 }'")"
LIST=$(box 'flint status /system/disk 2>&1')
check_has "control: the listing has B's serial" "$DB" "$LIST"
out=$(fl /system/disk wipe partition=serial:$DB:2 force=yes)
check_has "control: a wipe of a pool partition is refused" "pool" "$out"
KD=$(kname $DD)
out=$(fl /system/disk attach new=serial:$DD existing=serial:$DA force=yes)
echo "      attach of the 8 GB disk: $(echo "$out" | tr '\n' ' ' | cut -c1-260)"
check_has "E-DISK-4: a new disk smaller than the pool's device is refused, with its text" "E-DISK-4" "$out"
check_has "and the text names both sizes in bytes" "bytes" "$out"
check "the small disk was not touched (no partition table)" "0" "$(box "sgdisk -p /dev/$KD 2>&1 | grep -c '^ *[0-9]'")"

note "2. B's disk fails every read"
box "echo offline > /sys/block/$KB/device/state"
wait_member_bad "${KB}2" && pass "ZFS faulted B's member" || fail "B's member stayed ONLINE"
box 'zpool status -P zroot' | sed 's/^/      /'
LIST=$(box 'flint status /system/disk 2>&1')
check_has "the listing keeps B by its serial" "$DB" "$LIST"
check_has "and by its kernel name" "$KB" "$LIST"
out=$(fl /system/disk wipe partition=serial:$DB:2 force=yes)
check_has "a wipe of B's pool partition is refused as a pool member" "pool" "$out"
check_hasnt "and it did not run" "rc=0" "$out"
check "the third disk was not taken for the replacement by accident: it still has no partition after B failed" "" "$(box "sgdisk -p /dev/$KC 2>&1 | awk '\$1 == 1 { print \$1 }'")"
out=$(fl /system/disk replace old=serial:$DB new=serial:$DC)
check_has "replace names B by its serial and is accepted" "rc=0" "$out"
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 400 ]; do
	box 'zpool status -P zroot' | grep -q "/dev/${KC}2" && box 'zpool wait -t resilver zroot' && break
	sleep 5
done
box 'zpool status -P zroot' | sed 's/^/      /'
check "the new member is C's pool partition" "1" "$(box "zpool status -P zroot | grep -c '/dev/${KC}2'")"
check "B's member has left the pool" "0" "$(box "zpool status -P zroot | grep -c '/dev/${KB}2'")"
check "the pool is ONLINE" ONLINE "$(box 'zpool get -H -o value health zroot')"

note "3. C's disk fails every read, and is detached"
box "echo offline > /sys/block/$KC/device/state"
wait_member_bad "${KC}2" && pass "ZFS faulted C's member" || fail "C's member stayed ONLINE"
out=$(fl /system/disk detach disk=serial:$DC)
check_has "detach names C by its serial and is accepted" "rc=0" "$out"
sleep 5
check "C has left the pool" "0" "$(box "zpool status -P zroot | grep -c '/dev/${KC}2'")"
check "A is still in it" "1" "$(box "zpool status -P zroot | grep -c '/dev/${KA}2'")"
check "ONLINE on the one disk" ONLINE "$(box 'zpool get -H -o value health zroot')"
check_has "IPv6 management read answers (the box is up)" "NAME" "$(ADMIN_ADDR=$BOX6 admin '/system/identity print' 2>&1)"

note "4. the other kind: B's disk is readable again, with its old label and partitions"
box "echo running > /sys/block/$KB/device/state"
sleep 3
out=$(fl /system/disk wipe partition=serial:$DB:2 force=yes)
echo "$out" | sed 's/^/      /'
check_has "its pool partition is no pool member's now, and the wipe is accepted" "rc=0" "$out"
check "and its label is gone: no label read succeeds" "0" "$(box "zdb -l /dev/${KB}2 2>&1 | grep -c 'version:'")"

disks_restore
results

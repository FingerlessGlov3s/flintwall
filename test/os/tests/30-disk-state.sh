#!/bin/sh
# T-DISK-1, T-DISK-2 and T-DISK-3 (A-1498 to A-1505): the pool's state on a real box, with real ZFS, three
# virtual disks and the firmware's own boot entries. Nothing here reads a network (the box is reached on
# its management address only to run commands), so IPv4 and IPv6 are not separate cases; T-DISK-4, which
# forwards traffic, is test 31.
#
#   1. a mirror: offline and online, a scrub that repairs, detach of the last disk refused
#   2. replace with a third disk, its boot partition and entry, sync-esp and the disk-esp alarm, and a
#      boot from the new disk alone
#   3. space and quota alarms against the capacity zpool reports
#
# DISK_GB=64 (through TEST_ENV) grows the three disks to that size, so the error level of 3 can be reached: the core
# gives the pool's reserve back there (DISK-FULL-1, A-1816). Without it that part is a GAP. The disks stay that size.
#
# Everything is read from the box: the alarm list from the core's own view at /system/health, the pool
# from zpool, the boot entries from efibootmgr. A pass reads the value it claims to check.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start

BE=zroot/ROOT/fw-$IMG_VERSION
DA=FWLABSTATEAAA
DB=FWLABSTATEBBB
DC=FWLABSTATECCC

pb() { box "$@"; }
fl() { pb "flint $* 2>&1"; }
health() { pb 'flint get /system/health 2>&1'; }
# alarm ids in the list, sorted
alarms() {
	_h=$(health)
	case "$_h" in
	*'"rows"'*) echo "$_h" | grep -o '"id": *"[^"]*"' | sed 's/"id": *//; s/"//g' | sort -u | tr '\n' ' ' ;;
	*) echo "UNREADABLE" ;;
	esac
}
# a fresh look at the boot partitions and the drives. The alarm uses the last reading of the boot partitions, kept
# ten minutes, and a status read uses it too, as it must so that a page polling it does not mount every partition
# each time: only check-esp reads them now (A-2343).
read_now() { pb 'flint /system/disk check-esp >/dev/null 2>&1; flint /system/disk/health read-now >/dev/null 2>&1'; }
# wait_alarm <seconds> <id pattern, or ! in front for its absence>
wait_alarm() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$1" ]; do
		read_now
		sleep 3
		_a=$(alarms)
		case "$2" in
		!*) [ "$_a" != UNREADABLE ] && { echo "$_a" | grep -q -- "${2#!}" || return 0; } ;;
		*) echo "$_a" | grep -q -- "$2" && return 0 ;;
		esac
		sleep 3
	done
	return 1
}
booted_root() { pb "awk '\$2 == \"/\" { print \$1 }' /proc/mounts"; }
# the kernel name of a disk, from its serial
kname() { pb "for d in /sys/block/sd*; do grep -aq $1 \$d/device/vpd_pg80 2>/dev/null && echo \${d##*/}; done"; }
setting() { pb "flint set /system/disk $1 && flint commit message=$(echo $1 | cut -d= -f1)" 2>&1 | tail -4 | cut -c1-200; }

disks_attach() {
	qm stop "$VMID" >/dev/null 2>&1
	wait_stopped 30
	for u in $(qm config "$VMID" | cut -d: -f1 | grep '^unused'); do qm set "$VMID" --delete "$u" >/dev/null 2>&1; done
	for n in 1 2; do
		qm config "$VMID" | grep -q "^scsi$n:" || qm set "$VMID" --scsi$n "$DISK_STORE:${DISK_GB:-$(partner_gb)}" >/dev/null
	done
	# DISK_GB=64 makes the three disks that size, for T-DISK-3's error level (DISK-FULL-1): a 16 GB pool stops
	# taking writes at about 93%. A disk is only grown (the install wipes it anyway) and stays that size.
	if [ -n "${DISK_GB:-}" ]; then
		for n in 0 1 2; do
			_cur=$(qm config "$VMID" | sed -n "s/^scsi$n: .*size=\([0-9]*\)G.*/\1/p")
			[ "${_cur:-0}" -ge "$DISK_GB" ] || pveapi call PUT "/nodes/$PVE_NODE/qemu/$VMID/resize" disk=scsi$n size=${DISK_GB}G >/dev/null || fail "could not grow scsi$n to ${DISK_GB}G"
		done
	fi
	V0=$(qm config "$VMID" | sed -n "s/^scsi0: \($DISK_STORE:[^,]*\).*/\1/p")
	V1=$(qm config "$VMID" | sed -n "s/^scsi1: \($DISK_STORE:[^,]*\).*/\1/p")
	V2=$(qm config "$VMID" | sed -n "s/^scsi2: \($DISK_STORE:[^,]*\).*/\1/p")
	qm set "$VMID" --scsi0 "$V0,serial=$DA" --scsi1 "$V1,serial=$DB" --scsi2 "$V2,serial=$DC" >/dev/null
}

cleanup() {
	pb "zfs destroy -r zroot/fwtest 2>/dev/null; umount /run/e1 /run/e2 2>/dev/null; true" >/dev/null 2>&1
}
# DISK-GONE-CLEANUP-1: the VM put back as other tests expect it (one disk in scsi0, no serial, nothing else) on every
# way out, a failed check that ends the run included, or the next run's test 01 finds a box with no scsi0.
VM_RESTORED=
restore_vm() {
	[ -n "$VM_RESTORED" ] && return 0
	[ -n "${V0:-}" ] || return 0
	qm stop "$VMID" >/dev/null 2>&1
	wait_stopped 60
	for n in 0 1 2 3; do qm set "$VMID" --delete scsi$n >/dev/null 2>&1; done
	qm set "$VMID" --scsi0 "$V0" >/dev/null
	for u in $(qm config "$VMID" | cut -d: -f1 | grep '^unused'); do qm set "$VMID" --delete "$u" >/dev/null 2>&1; done
	VM_RESTORED=1
}
trap 'cleanup; restore_vm; vm_unlock' EXIT
trap 'exit 1' INT TERM HUP

note "a mirror from the installer: A and B, with C attached and blank"
disks_attach
export DISKS="serial:$DA serial:$DB"
PASS_HASH=$(test_password_hash)
export PASS_HASH
LABEL=disk-state install_and_boot "module-lock=no" || results
unset DISKS
check "the pool is healthy" ONLINE "$(pb 'zpool get -H -o value health zroot')"
check_has "it is a mirror" mirror-0 "$(pb 'zpool status zroot')"
# DISK-GONE-SERIAL-LAB-1: the answer file had module-lock=no, written into the first config. The kernel says so
# (modules_disabled is read from the kernel), and the core's own setting says so.
check "module-lock=no in the answer: the kernel's modules are not sealed" 0 "$(pb 'cat /proc/sys/kernel/modules_disabled')"
check_has "and the first config holds it" "module-lock" "$(pb 'flint get /system/settings 2>&1')"
echo "module-lock as the core shows it: $(pb 'flint get /system/settings 2>&1' | grep -a 'module-lock' | tr -d ' ,')"
KA=$(kname $DA)
KB=$(kname $DB)
KC=$(kname $DC)
echo "kernel names: A=$KA B=$KB C=$KC"
check_has "the three disks are told apart by serial" "$DA" "$(pb "cat /sys/block/$KA/device/vpd_pg80" | tr -d '\0')"
sleep 30

note "T-DISK-1 control: a healthy mirror and a scrub of it raise nothing"
fl /system/disk scrub action=start
pb 'zpool wait -t scrub zroot'
sleep 10
read_now
check "no disk alarm after a clean scrub" "" "$(alarms | tr ' ' '\n' | grep '^disk-' | tr '\n' ' ')"
check "zpool's own count of the scrub's errors" "0" "$(pb 'zpool status zroot' | sed -n 's/.*with \([0-9]*\) errors.*/\1/p')"

note "T-DISK-1: offline B, the pool reads DEGRADED with the device named; online resilvers and clears"
fl /system/disk offline disk=serial:$DB
check "the kernel says DEGRADED" DEGRADED "$(pb 'zpool get -H -o value health zroot')"
if wait_alarm 120 'disk-pool:zroot'; then pass "disk-pool:zroot is raised"; else fail "no disk-pool:zroot in 120 s"; fi
d=$(health | grep -B12 -A3 'disk-pool:zroot')
echo "$d" | cut -c1-200
check_has "its detail names the device" "$KB" "$d"
fl /system/disk online disk=serial:$DB
pb 'zpool wait -t resilver zroot'
check "ONLINE again by the kernel's account" ONLINE "$(pb 'zpool get -H -o value health zroot')"
if wait_alarm 120 '!disk-pool:zroot'; then pass "the pool alarm clears"; else fail "disk-pool:zroot stayed"; fi

note "T-DISK-1: B's half overwritten outside ZFS, then a scrub: disk-scrub-repaired"
pb "zfs create -o mountpoint=/run/fwtest -o compression=off zroot/fwtest && dd if=/dev/urandom of=/run/fwtest/data bs=1M count=200 conv=fsync status=none && zpool sync zroot"
pb "dd if=/dev/urandom of=/dev/${KB}2 bs=1M seek=24 count=$((${DISK_GB:-$(partner_gb)} > 16 ? 1500 : 380)) conv=fsync status=none"
fl /system/disk scrub action=start
pb 'zpool wait -t scrub zroot'
echo "$(pb 'zpool status zroot' | grep -E 'scan:|repaired' | head -3)"
check_has "zpool itself says the scrub repaired data" "repaired" "$(pb 'zpool status zroot')"
if wait_alarm 120 'disk-scrub-repaired:zroot'; then pass "disk-scrub-repaired:zroot is raised"; else fail "no disk-scrub-repaired in 120 s"; fi
health | grep -A8 'disk-scrub-repaired' | head -12 | cut -c1-200
check "the data is intact (self-healed from A)" "209715200" "$(pb 'wc -c </run/fwtest/data')"
fl /system/disk clear
fl /system/disk scrub action=start
pb 'zpool wait -t scrub zroot'
if wait_alarm 120 '!disk-scrub-repaired'; then pass "after clear and a clean scrub the alarm ends"; else fail "disk-scrub-repaired stayed after a clean scrub"; fi
pb 'zfs destroy -r zroot/fwtest'

note "T-DISK-1: detach down to the last disk, then the last is refused"
fl /system/disk detach disk=serial:$DB | tail -3
check_hasnt "the pool is no longer a mirror" mirror "$(pb 'zpool status zroot')"
out=$(fl /system/disk detach disk=serial:$DA)
echo "$out" | head -3 | cut -c1-200
check_has "control: detach of the last disk is refused" "would remove the pool's last copy" "$out"
check_has "and A is still in the pool" "$KA" "$(pb 'zpool status zroot')"
check "removing B took its boot entry" 1 "$(pb 'efibootmgr' | grep -ac 'Flintwall')"

note "T-DISK-1/2: attach B again; the entry, the boot partition and the resilver"
fl /system/disk attach new=serial:$DB existing=serial:$DA force=yes | tail -3
pb 'zpool wait -t resilver zroot'
check_has "a mirror again" mirror-0 "$(pb 'zpool status zroot')"
check "two boot entries" 2 "$(pb 'efibootmgr' | grep -ac 'Flintwall')"

# DISK-GONE-SERIAL-LAB-1 (A-2790): a member that was taken out of the VM is named by its serial, which the
# kernel no longer has. The core finds it among the drives it read and lost. The pool is A and B, C is blank.
note "T-DISK-1: B taken out of the running VM; online A refused by serial; the dead B replaced by C by serial"
qm set "$VMID" --delete scsi1 >/dev/null || fail "could not unplug scsi1"
n=0
until pb 'zpool status zroot' | grep -Eq "(REMOVED|UNAVAIL|FAULTED)" || [ $n -ge 30 ]; do sleep 2; n=$((n + 1)); done
pb 'zpool status zroot' | grep -E "state:|${KB}|REMOVED|UNAVAIL|FAULTED" | head -8
check_has "control: the pool reads DEGRADED with B gone, by the kernel" DEGRADED "$(pb 'zpool get -H -o value health zroot')"
read_now
sleep 3
out=$(fl /system/disk detach disk=serial:$DA)
echo "$out" | head -3 | cut -c1-240
# The core resolves the serial of an online drive as it always did and passes it on; the refusal is the pool's own:
# detaching the one online member of a degraded mirror leaves no valid copy.
check_has "control: A, the one online member, is refused (the pool's own: no valid replicas)" "no valid replicas" "$out"
check_has "and A is still in the pool" "${KA}2" "$(pb 'zpool status zroot')"
read_now
out=$(fl /system/disk replace old=serial:$DB new=serial:$DC force=yes)
echo "$out" | head -4 | cut -c1-240
pb 'zpool wait -t resilver zroot'
st=$(pb 'zpool status zroot')
check_has "C took the dead member's place, by serial" "${KC}2" "$st"
check_hasnt "the dead member is no longer listed" "${KB}2" "$st"
check "the pool is healthy" ONLINE "$(pb 'zpool get -H -o value health zroot')"
check "no member in any state but ONLINE" 0 "$(pb 'zpool status zroot' | grep -Ec '(REMOVED|UNAVAIL|FAULTED|DEGRADED)' | tr -d ' ')"

note "T-DISK-1: B back, made a third copy, taken out again and detached by serial"
qm set "$VMID" --scsi1 "$V1,serial=$DB" >/dev/null || fail "could not plug B back"
n=0
until [ -n "$(kname $DB)" ] || [ $n -ge 30 ]; do sleep 2; n=$((n + 1)); done
# a serial that is only on the core's list of lost drives is read again before it is judged (DISK-GONE-STALE-1), so
# the reading after a plug is not needed for the call below; it is kept so the core's own view has the new names
read_now
KA=$(kname $DA)
KB=$(kname $DB)
KC=$(kname $DC)
echo "kernel names now: A=$KA B=$KB C=$KC"
fl /system/disk attach new=serial:$DB existing=serial:$DA force=yes | tail -3
pb 'zpool wait -t resilver zroot'
check "a three-way mirror" 3 "$(pb 'zpool status zroot' | grep -Ec "${KA}2|${KB}2|${KC}2")"
qm set "$VMID" --delete scsi1 >/dev/null || fail "could not unplug scsi1 again"
n=0
until pb 'zpool status zroot' | grep -Eq "(REMOVED|UNAVAIL|FAULTED)" || [ $n -ge 30 ]; do sleep 2; n=$((n + 1)); done
check_has "control: the pool reads DEGRADED with the third copy gone" DEGRADED "$(pb 'zpool get -H -o value health zroot')"
read_now
sleep 3
out=$(fl /system/disk detach disk=serial:$DB)
echo "$out" | head -3 | cut -c1-240
st=$(pb 'zpool status zroot')
check_hasnt "the dead third copy is detached by serial" "${KB}2" "$st"
check_has "A and C are still in" "${KA}2" "$st"
check_has "C too" "${KC}2" "$st"
check "ONLINE, two copies" ONLINE "$(pb 'zpool get -H -o value health zroot')"

# A blank disk takes the dead member's kernel name. B is plugged back first, so it holds the lowest
# name, and C is then pulled from the running box and a new blank disk D plugged in: D gets C's name, which the pool
# still lists for the dead C. The core must name the dead member by its whole number, and the new disk must be
# told from it; before the fix this was refused (E-DISK-6: a different drive is on the name).
note "T-DISK-1: a blank disk takes the dead member C's kernel name; C is replaced by D by serial"
DD=FWLABSTATEDDD
qm set "$VMID" --scsi1 "$V1,serial=$DB" >/dev/null || fail "could not plug B back"
n=0
until [ -n "$(kname $DB)" ] || [ $n -ge 30 ]; do sleep 2; n=$((n + 1)); done
KC=$(kname $DC)
echo "before the pull: B=$(kname $DB) C=$KC"
qm set "$VMID" --delete scsi2 >/dev/null || fail "could not unplug scsi2"
n=0
until pb 'zpool status zroot' | grep -Eq "(REMOVED|UNAVAIL|FAULTED)" || [ $n -ge 30 ]; do sleep 2; n=$((n + 1)); done
check_has "control: the pool reads DEGRADED with C gone" DEGRADED "$(pb 'zpool get -H -o value health zroot')"
qm set "$VMID" --scsi3 "$DISK_STORE:${DISK_GB:-$(partner_gb)},serial=$DD" >/dev/null || fail "could not plug the new disk D"
n=0
until [ -n "$(kname $DD)" ] || [ $n -ge 30 ]; do sleep 2; n=$((n + 1)); done
KD=$(kname $DD)
echo "D is $KD, and the dead C was $KC; the pool lists: $(pb 'zpool list -vHP zroot' | grep -a /dev/ | cut -f2 | tr -s '[:space:]' ' ')"
check "the blank disk took the dead member's kernel name" "$KC" "$KD"
read_now
sleep 3
out=$(fl /system/disk replace old=serial:$DC new=serial:$DD force=yes)
echo "$out" | head -4 | cut -c1-240
check_hasnt "the replace by the dead member's serial, with D on its name, is not refused" "E-DISK-6" "$out"
pb 'zpool wait -t resilver zroot'
st=$(pb 'zpool status zroot')
check_has "D took the dead member's place" "${KD}2" "$st"
check "the pool is healthy" ONLINE "$(pb 'zpool get -H -o value health zroot')"
check "no member in any state but ONLINE" 0 "$(pb 'zpool status zroot' | grep -Ec '(REMOVED|UNAVAIL|FAULTED|DEGRADED)' | tr -d ' ')"
check "D's boot partition is its own, with the boot menu on it (the replace did not clean it)" 1 "$(pb "mkdir -p /run/e2 && mount -o ro /dev/${KD}1 /run/e2 && ls /run/e2/EFI/BOOT/BOOTX64.EFI | wc -l; umount /run/e2" | tr -d ' ')"
# put the pool back to A and C for what follows: C plugged again takes D's place
qm set "$VMID" --scsi2 "$V2,serial=$DC" >/dev/null || fail "could not plug C back"
n=0
until [ -n "$(kname $DC)" ] || [ $n -ge 30 ]; do sleep 2; n=$((n + 1)); done
read_now
fl /system/disk replace old=serial:$DD new=serial:$DC force=yes | tail -3
pb 'zpool wait -t resilver zroot'
qm set "$VMID" --delete scsi3 >/dev/null || fail "could not unplug D"
for u in $(qm config "$VMID" | cut -d: -f1 | grep '^unused'); do qm set "$VMID" --delete "$u" >/dev/null 2>&1; done
check "A and C again: two members, by the pool's own listing" 2 "$(pb 'zpool list -vHP zroot' | grep -c '^[[:space:]]*/dev/sd')"
echo "the pool lists: $(pb 'zpool list -vHP zroot' | grep -a /dev/ | cut -f2 | tr -s '[:space:]' ' ')"

note "T-DISK-1: B back for the rest, C put out by an online replace and B in (A and B, C blank, as before)"
qm set "$VMID" --scsi1 "$V1,serial=$DB" >/dev/null || fail "could not plug B back"
n=0
until [ -n "$(kname $DB)" ] || [ $n -ge 30 ]; do sleep 2; n=$((n + 1)); done
# a serial that is only on the core's list of lost drives is read again before it is judged (DISK-GONE-STALE-1), so
# the reading after a plug is not needed for the call below; it is kept so the core's own view has the new names
read_now
KA=$(kname $DA)
KB=$(kname $DB)
KC=$(kname $DC)
guidc_old=$(pb "sgdisk -i 1 /dev/$KC" | sed -n 's/^Partition unique GUID: *//p' | tr 'A-F' 'a-f')
fl /system/disk replace old=serial:$DC new=serial:$DB force=yes | tail -3
# A-3486: the replace itself does not retire the old disk, which may be the only complete copy until the
# resilver ends: right after it returns, C still has its boot entry and its boot menu.
check "the replaced disk keeps its boot entry when the replace returns" 1 "$(pb 'efibootmgr -v' | tr 'A-F' 'a-f' | grep -c "$guidc_old")"
check "and its boot menu file" 1 "$(pb "mkdir -p /run/e3 && mount -o ro /dev/${KC}1 /run/e3 && ls /run/e3/EFI/ZBM/ZFSBOOTMENU.EFI | wc -l; umount /run/e3" | tr -d ' ')"
pb 'zpool wait -t resilver zroot; zpool wait -t replace zroot; true'
st=$(pb 'zpool status zroot')
check_has "B is in the pool again" "${KB}2" "$st"
check_hasnt "C is out" "${KC}2" "$st"
# The core retires it when it next reads the boot partitions, which check-esp does at once.
fl /system/disk check-esp | tail -3
check "after the resilver and a reading, the replaced disk has no boot entry" 0 "$(pb 'efibootmgr -v' | tr 'A-F' 'a-f' | grep -c "$guidc_old")"
check "and no boot menu file" 0 "$(pb "mkdir -p /run/e3 && mount -o ro /dev/${KC}1 /run/e3 && ls /run/e3/EFI/ZBM/ZFSBOOTMENU.EFI 2>/dev/null | wc -l; umount /run/e3" | tr -d ' ')"
check "and nothing is left marked" "-" "$(pb 'zfs get -H -o value org.flintwall:retire-boot zroot/ROOT')"
# DISK-GONE-ENTRY-1: the entry of a member that left a running box is removed with its replace or detach, by the
# partition GUID no disk on the machine has. Two dead members were replaced or detached above, and the pool has two disks.
check "two boot entries after the dead disks were replaced and detached" 2 "$(pb 'efibootmgr' | grep -ac 'Flintwall')"
guids=$(pb 'efibootmgr -v' | tr 'A-F' 'a-f' | grep -a Flintwall | grep -ao 'gpt,[0-9a-f-]*' | cut -d, -f2)
have=$(pb 'for d in /sys/block/sd*; do sgdisk -i 1 /dev/$(basename $d) 2>/dev/null; done' | tr 'A-F' 'a-f')
orphans=0
for g in $guids; do echo "$have" | grep -qa "$g" || orphans=$((orphans + 1)); done
check "every entry of ours starts from a boot partition that is on a disk now" 0 "$orphans"

note "T-DISK-2: replace B with C"
fl /system/disk replace old=serial:$DB new=serial:$DC force=yes | tail -3
pb 'zpool wait -t resilver zroot'
st=$(pb 'zpool status zroot')
check_has "C is in the pool" "${KC}2" "$st"
check_hasnt "B is not" "${KB}2" "$st"
check "the pool is healthy" ONLINE "$(pb 'zpool get -H -o value health zroot')"
guidc=$(pb "sgdisk -i 1 /dev/$KC" | sed -n 's/^Partition unique GUID: *//p' | tr 'A-F' 'a-f')
check_has "efibootmgr has an entry on C's boot partition by its GUID" "$guidc" "$(pb 'efibootmgr -v' | tr 'A-F' 'a-f')"
guidb=$(pb "sgdisk -i 1 /dev/$KB 2>/dev/null" | sed -n 's/^Partition unique GUID: *//p' | tr 'A-F' 'a-f')
echo "entries still naming B's boot partition after the replace: $(pb 'efibootmgr -v' | tr 'A-F' 'a-f' | grep -c "$guidb")"
pb "mkdir -p /run/e1 /run/e2 && mount -o ro /dev/${KA}1 /run/e1 && mount -o ro /dev/${KC}1 /run/e2"
check "C's boot partition holds what A's holds" "" "$(pb 'diff -r /run/e1 /run/e2 2>&1')"
pb 'umount /run/e1 /run/e2'

note "T-DISK-2: disk-esp and sync-esp. Control: in step, with entries, no alarm and a sync makes no entry"
fl status /system/disk | grep -i -A6 'esp' | head -10
read_now
sleep 5
check "no disk-esp alarm" "" "$(alarms | tr ' ' '\n' | grep '^disk-esp' | tr '\n' ' ')"
log=$(fl /system/disk sync-esp)
echo "$log" | head -5 | cut -c1-200
check_hasnt "a sync of boot partitions already in step makes no boot entry" "made again" "$log"
note "C's boot partition altered outside the box's tools"
pb "mount /dev/${KC}1 /run/e2 && echo junk >>/run/e2/EFI/BOOT/BOOTX64.EFI && echo extra >/run/e2/extra-file && sync && umount /run/e2"
if wait_alarm 120 'disk-esp:'; then pass "disk-esp is raised for the altered partition"; else fail "no disk-esp alarm in 120 s"; fi
health | grep -A8 'disk-esp' | head -12 | cut -c1-240
fl /system/disk sync-esp | tail -3
pb "mount -o ro /dev/${KA}1 /run/e1 && mount -o ro /dev/${KC}1 /run/e2"
check "after sync-esp the two are the same, the extra file gone" "" "$(pb 'diff -r /run/e1 /run/e2 2>&1')"
pb 'umount /run/e1 /run/e2'
if wait_alarm 120 '!disk-esp:'; then pass "disk-esp clears"; else fail "disk-esp stayed after sync-esp"; fi

note "T-DISK-2: C's boot entry deleted from the firmware, then sync-esp makes it again"
num=$(pb 'efibootmgr -v' | tr 'A-F' 'a-f' | grep "$guidc" | sed -n 's/^boot\([0-9a-f]*\).*/\1/p' | head -1)
echo "C's entry is Boot$num"
pb "efibootmgr -q -B -b $num"
check "the entry is gone from the firmware" 0 "$(pb 'efibootmgr -v' | tr 'A-F' 'a-f' | grep -c "$guidc")"
if wait_alarm 120 'disk-esp:'; then pass "disk-esp is raised for the missing entry"; else fail "no disk-esp alarm for a missing entry in 120 s"; fi
health | grep -A8 'disk-esp' | head -12 | cut -c1-240
fl /system/disk sync-esp | tail -3
check "the entry is back, on C's boot partition" 1 "$(pb 'efibootmgr -v' | tr 'A-F' 'a-f' | grep -c "$guidc")"
bo=$(pb 'efibootmgr' | sed -n 's/^BootOrder: *//p')
echo "BootOrder: $bo"
newnum=$(pb 'efibootmgr -v' | tr 'A-F' 'a-f' | grep "$guidc" | sed -n 's/^boot\([0-9a-f]*\).*/\1/p' | head -1 | tr 'a-f' 'A-F')
check_has "and it is in BootOrder" "$newnum" "$bo"
if wait_alarm 120 '!disk-esp:'; then pass "disk-esp clears"; else fail "disk-esp stayed"; fi

note "T-DISK-3: space alarms against the capacity zpool reports (before C-alone, with A and C)"
sz=$(pb 'zpool list -Hp -o size zroot')
echo "pool size $sz bytes"
pb "zfs create -o mountpoint=/run/fwtest -o compression=off zroot/fwtest"
fill_to() { # percent of the pool allocated, by zpool's own numbers
	_want=$(($(pb 'zpool list -Hp -o size zroot') * $1 / 100))
	_have=$(pb 'zpool list -Hp -o allocated zroot')
	_mb=$(((_want - _have) / 1048576))
	[ "$_mb" -gt 0 ] && pb "dd if=/dev/zero of=/run/fwtest/fill-$1 bs=1M count=$_mb conv=fsync status=none; zpool sync zroot"
}
pct() { pb 'echo $(( $(zpool list -Hp -o allocated zroot) * 100 / $(zpool list -Hp -o size zroot) ))'; }
setting space-warn=60
read_now
sleep 5
check "control: below space-warn, no disk-space alarm" "" "$(alarms | tr ' ' '\n' | grep '^disk-space' | tr '\n' ' ')"
fill_to 70
echo "pool at $(pct)%"
if wait_alarm 200 'disk-space:'; then pass "disk-space is raised past space-warn at $(pct)%"; else fail "no disk-space alarm at $(pct)%"; fi
sev=$(health | grep -A6 'disk-space' | grep -o '"severity": *"[a-z]*"' | head -1)
echo "at 70% with space-warn 60: $sev"
check_has "a warning at that level" warning "$sev"
fill_to 92
echo "pool at $(pct)%"
sleep 5
if wait_alarm 200 'disk-space:'; then
	sev=$(health | grep -A6 'disk-space' | grep -o '"severity": *"[a-z]*"' | head -1)
	check_has "control: still a warning at 92%, the error is for 95% and over" warning "$sev"
else fail "no disk-space alarm at 92%"; fi
if [ "$sz" -ge $((48 * 1073741824)) ]; then
	# DISK-FULL-1: at the error level the core gives the image's 512 MiB reserve back, so deleting data works
	# and logins keep working, and takes it again below the warning level.
	check "control: before the fill the reserve is the image's 512 MiB" 536870912 "$(pb 'zfs get -Hp -o value refreservation zroot/reserved')"
	check "control: no reserve alarm yet" "" "$(alarms | tr ' ' '\n' | grep '^disk-reserve' | tr '\n' ' ')"
	# One percent at a time, up to the level the core acts at (95% allocated, or under 2% left for writers,
	# which comes first on a pool where the reserve and ZFS's slop space take the rest), and no further: past it the
	# pool takes no more writes, and the core has a minute to release the reserve before it looks.
	_t=$(pct)
	while [ "$_t" -lt 99 ]; do
		_t=$((_t + 1))
		fill_to "$_t"
		sleep 3
		[ "$(pb 'zfs get -Hp -o value refreservation zroot/reserved')" = 536870912 ] || break
		[ $(($(pb 'zpool list -Hp -o allocated zroot') * 100 / sz)) -ge 95 ] && break
		[ $(($(pb 'zfs list -Hp -o avail zroot') * 100)) -lt $((sz * 2)) ] && break
	done
	echo "the fill ended at $(pct)% (the pool took no more, or the reserve went)"
	if wait_alarm 240 'disk-reserve-released:'; then pass "disk-reserve-released is raised"; else fail "no disk-reserve-released alarm at $(pct)%"; fi
	check "the reserve is released, read from zfs" 0 "$(pb 'zfs get -Hp -o value refreservation zroot/reserved')"
	sev=$(health | grep -A6 'disk-reserve-released' | grep -o '"severity": *"[a-z]*"' | head -1)
	check_has "and critical" critical "$sev"
	check_has "the alarm says what was released and why" "reserve" "$(health | grep -A8 'disk-reserve-released' | tr -d '\n')"
	# The box is still usable: a new login runs a command, and data can be deleted.
	check_has "a new login still works with the pool full (the first user's CLI answers)" "fw-test" "$(admin '/system/identity get name' 2>&1 | head -5)"
	pb 'rm -f /run/fwtest/fill-*; zpool sync zroot'
	n=0
	until [ "$(pb 'zfs get -Hp -o value refreservation zroot/reserved')" = 536870912 ] || [ $n -ge 60 ]; do
		sleep 5
		n=$((n + 1))
	done
	check "after the data is deleted the reserve is the image's again" 536870912 "$(pb 'zfs get -Hp -o value refreservation zroot/reserved')"
	if wait_alarm 200 '!disk-reserve-released:'; then pass "the reserve alarm ends"; else fail "disk-reserve-released stayed"; fi
else
	gap "T-DISK-3's error level (95% and over) is not reached on a pool of $((sz / 1073741824)) GB: ZFS's slop space and the image's 512 MiB reserve stop writes at about 93% of a 16 GB one. Run with DISK_GB=64 (DISK-FULL-1)"
fi
pb 'rm -f /run/fwtest/fill-*; zpool sync zroot'
sleep 10
if wait_alarm 200 '!disk-space:' && [ "$(alarms)" != UNREADABLE ]; then pass "the alarm clears when the space is back"; else fail "disk-space stayed after the data was removed"; fi
setting space-warn=80
pb 'zfs destroy -r zroot/fwtest'

note "T-DISK-3: the log dataset near its quota"
setting log-quota=64M
logds=$(pb "zfs list -H -o name | grep -E '/log\$' | head -1")
echo "log dataset $logds, quota $(pb "zfs get -H -o value quota $logds")"
check "the quota is in force on the dataset" 64M "$(pb "zfs get -H -o value quota $logds")"
pb "dd if=/dev/urandom of=\$(zfs get -H -o value mountpoint $logds)/fwtest-fill bs=1M count=60 conv=fsync status=none"
if wait_alarm 300 'disk-quota:'; then pass "disk-quota is raised near the log's quota"; else fail "no disk-quota alarm"; fi
pb "rm -f \$(zfs get -H -o value mountpoint $logds)/fwtest-fill"
setting log-quota=auto
if wait_alarm 300 '!disk-quota:'; then pass "and clears"; else fail "disk-quota stayed"; fi

note "T-DISK-2: the VM boots from C alone"
pb poweroff
wait_stopped 60
qm set "$VMID" --delete scsi0 >/dev/null
qm set "$VMID" --delete scsi1 >/dev/null
cold_boot "C alone"
if wait_ssh 420; then pass "up from C alone"; else
	fail "no SSH from C alone"
	serial_since | tail -20 | cut -c1-120
	results
fi
check "on the right root" "$BE" "$(booted_root)"
check "the pool reads DEGRADED (A is gone)" DEGRADED "$(pb 'zpool get -H -o value health zroot')"
serial_since | grep -a 'BdsDxe: starting' | cut -c14-100
cur=$(pb efibootmgr | grep BootCurrent | cut -d" " -f2)
check_has "the firmware booted from an entry of ours (BootCurrent $cur)" "Flintwall" "$(pb efibootmgr | grep -ai "^Boot$cur")"

cleanup
# The VM put back as other tests expect it: one disk in scsi0, no serial, nothing else. The disks the test
# added are detached and the first one is the boot disk again (the pool on it is reinstalled by the next
# test that wants a box).
note "the VM put back: one disk in scsi0"
restore_vm
check_has "the first disk is in scsi0 again, without a serial" "scsi0: $V0,size" "$(qm config "$VMID")"
results

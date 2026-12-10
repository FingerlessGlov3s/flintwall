#!/bin/sh
# Naming disks (A-100). Two disks of one size, the case where a kernel name is a guess. Refusals first:
# each leaves both disks as they were, shown by a marker and a hash of each, read from the Proxmox side
# of the disk. Then installs by serial, which change exactly the disk they name, which is the control.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start

A=FWLABDISKAAA01
B=FWLABDISKBBB02
MARK_A=flintwall-marker-disk-a
MARK_B=flintwall-marker-disk-b

qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
for u in $(qm config "$VMID" | cut -d: -f1 | grep '^unused'); do qm set "$VMID" --delete "$u" >/dev/null 2>&1; done
qm config "$VMID" | grep -q '^scsi1:' || qm set "$VMID" --scsi1 "$DISK_STORE:$(partner_gb)" >/dev/null
VOL1=$(qm config "$VMID" | sed -n "s/^scsi0: \($DISK_STORE:[^,]*\).*/\1/p")
VOL2=$(qm config "$VMID" | sed -n "s/^scsi1: \($DISK_STORE:[^,]*\).*/\1/p")
PATH1=$(pvesm path "$VOL1")
PATH2=$(pvesm path "$VOL2")
# What the installer should print for each disk, read from the disk itself (both are one size: checked just below).
SIZE_GIB=$(( $(blockdev --getsize64 "$PATH1" 2>/dev/null || (lvchange -ay "$PATH1"; blockdev --getsize64 "$PATH1")) / 1073741824 ))
check "the disks are one size, so size can't tell them apart" "$(blockdev --getsize64 "$PATH1" 2>/dev/null || (lvchange -ay "$PATH1"; blockdev --getsize64 "$PATH1"))" "$(lvchange -ay "$PATH2" 2>/dev/null; blockdev --getsize64 "$PATH2")"

# put <scsi0's volume> <its serial> <scsi1's volume> <its serial>, with none for no serial.
put() {
	qm stop "$VMID" >/dev/null 2>&1
	wait_stopped 20
	o=""
	[ "$2" = none ] || o=",serial=$2"
	qm set "$VMID" --scsi0 "$1$o" >/dev/null
	o=""
	[ "$4" = none ] || o=",serial=$4"
	qm set "$VMID" --scsi1 "$3$o" >/dev/null
	lvchange -ay "$PATH1" "$PATH2" 2>/dev/null
}
marks() {
	for p in "$PATH1" "$PATH2"; do blkdiscard -f "$p" 2>/dev/null || dd if=/dev/zero of="$p" bs=1M count=64 conv=fsync status=none; done
	printf '%s' "$MARK_A" | dd of="$PATH1" bs=512 seek=2048 conv=fsync status=none 2>/dev/null
	printf '%s' "$MARK_B" | dd of="$PATH2" bs=512 seek=2048 conv=fsync status=none 2>/dev/null
	sync
}
mark_of() { dd if="$1" bs=512 skip=2048 count=1 status=none 2>/dev/null | head -c ${#MARK_A}; }
# The whole disk, as this is what "unchanged" means. They're thin, so most of it reads as zeros, quickly.
digest() { sha256sum <"$1" | cut -d' ' -f1; }
has_gpt() { dd if="$1" bs=512 skip=1 count=1 status=none 2>/dev/null | head -c 8; }

# answer <disks=, or beside-pool= with ACTION=beside, and beside-esp= from ESP_NAME>
answer() {
	if [ "${ACTION:-install}" = beside ]; then
		printf 'answer-version=1\naction=beside\non-success=poweroff\nbeside-pool=%s\nbeside-esp=%s\n' "$1" "$ESP_NAME"
	else
		printf 'answer-version=1\naction=%s\nwipe=yes\non-success=poweroff\ndisks=%s\n' "${ACTION:-install}" "$1"
	fi
	cat <<EOF
hostname=fw-disks
serial=ttyS0,115200n8
mgmt-port=mac:$(mac_of net0)
mgmt-ipv4=$BOX/24
hold-seconds=1
admin-ssh-key=$(pubkey)
admin-password-hash=$(test_password_hash)
EOF
}

# refused <what> <text it must say> <disks=...>: it stops, says why, lists both disks, and changes neither.
refused() {
	lvchange -ay "$PATH1" "$PATH2" 2>/dev/null
	d1=$(digest "$PATH1")
	d2=$(digest "$PATH2")
	answer "$3" >"$WORK/answer.conf"
	answer_media <"$WORK/answer.conf"
	reset_nvram
	boot_installer "refusal: $1"
	if serial_wait 'flintwall-install: FAILED' 120 >/dev/null; then pass "$1: the installer stopped"; else
		fail "$1: the installer didn't stop in 120 s"
	fi
	sleep 1
	said=$(serial_since | grep -a 'FAILED\|disks here\|/dev/sd')
	check_has "$1: says why" "$2" "$said"
	echo "$said" | cut -c14-130
	shift 3
	for want in "$@"; do check_has "and lists '$want'" "$want" "$said"; done
	check_has "and sizes" "$SIZE_GIB GiB" "$said"
	check_hasnt "and nothing was partitioned" "partitioning" "$(serial_since)"
	qm stop "$VMID" >/dev/null
	wait_stopped 20
	lvchange -ay "$PATH1" "$PATH2" 2>/dev/null
	check "first disk unchanged, whole" "$d1" "$(digest "$PATH1")"
	check "second disk unchanged, whole" "$d2" "$(digest "$PATH2")"
	check "first disk's marker" "$MARK_A" "$(mark_of "$PATH1")"
	check "second disk's marker" "$MARK_B" "$(mark_of "$PATH2")"
}

note "both disks with their own serials, and a kernel name"
put "$VOL1" "$A" "$VOL2" "$B"
marks
refused "a kernel name with two same-size disks" "kernel name" "/dev/sda" "$A" "$B" "/dev/sda" "/dev/sdb"
refused "the other kernel name" "kernel name" "/dev/sdb" "$A" "$B"
refused "a mirror by kernel names" "kernel name" "/dev/sda /dev/sdb" "$A" "$B"
refused "a wrong serial" "no disk has the serial" "serial:NOSUCHSERIAL" "$A" "$B"
refused "a mirror with one wrong serial" "no disk has the serial" "serial:$A serial:NOSUCHSERIAL" "$A" "$B"
refused "one serial and one kernel name" "kernel name" "serial:$A /dev/sdb" "$A" "$B"

note "two disks reporting one serial: neither is chosen"
put "$VOL1" DUPSERIAL "$VOL2" DUPSERIAL
refused "a serial two disks report" "2 disks report" "serial:DUPSERIAL" DUPSERIAL
refused "and a kernel name there" "kernel name" "/dev/sda" DUPSERIAL

note "two disks reporting none: there's nothing to name them by, so an answer file can't"
put "$VOL1" none "$VOL2" none
refused "a kernel name" "kernel name" "/dev/sda" "(no serial)"
refused "any serial" "no disk has the serial" "serial:$A" "(no serial)"

note "one reports a serial, the other none: the one with a serial can be named, the other can't"
put "$VOL1" "$A" "$VOL2" none
refused "the one with none, by its kernel name" "kernel name" "/dev/sdb" "$A" "(no serial)"

note "a dry run by serial sees the same disk, and changes nothing"
put "$VOL1" "$A" "$VOL2" "$B"
d1=$(digest "$PATH1")
d2=$(digest "$PATH2")
ACTION=dry-run answer "serial:$B" >"$WORK/answer.conf"
answer_media <"$WORK/answer.conf"
reset_nvram
boot_installer "dry run by serial"
if serial_wait 'dry run: rebooting|dry run: preflight FAILED' 120 >/dev/null; then :; else fail "the dry run said nothing"; fi
check_has "it picked the named disk, by its serial" "serial $B" "$(serial_since | grep -a "install target")"
check_has "and passed" "preflight passed" "$(serial_since)"
qm stop "$VMID" >/dev/null
wait_stopped 20
lvchange -ay "$PATH1" "$PATH2" 2>/dev/null
check "first disk unchanged" "$d1" "$(digest "$PATH1")"
check "second disk unchanged" "$d2" "$(digest "$PATH2")"

# Installs by what the answer names, and leaves the box up. Nothing here blanks a disk first.
install_named() {
	answer "$1" >"$WORK/answer.conf"
	answer_media <"$WORK/answer.conf"
	reset_nvram
	boot_installer "install by serial: $1"
	if ! serial_wait 'flintwall-install: DONE|flintwall-install: FAILED' 400 >/dev/null; then
		fail "the installer said nothing final"
		results
	fi
	if serial_since | grep -aq 'flintwall-install: FAILED'; then
		fail "the install failed: $(serial_since | grep -a 'FAILED' | head -1 | cut -c14-200)"
		results
	fi
	pass "installed by $1"
	wait_stopped 60 || qm stop "$VMID" >/dev/null
	wait_stopped 20
}
# Which serials the pool's members are on, as the box itself reads them from the kernel.
pool_serials() {
	box 'for d in $(zpool list -vHP zroot | awk "\$1 ~ /^\\/dev\\// { print \$1 }" | sed -E "s/[0-9]+\$//"); do tail -c +5 /sys/block/${d##*/}/device/vpd_pg80 | tr -d " \0"; echo; done' | sort | tr '\n' ' ' | sed 's/ $//'
}
boot_it() {
	to_real_boot_order
	cold_boot "$1"
	wait_ssh 120 && pass "$1: it boots" || {
		fail "$1: no SSH"
		results
	}
}

note "by serial: the second disk, named. It's wiped, and the first keeps its marker, whole"
put "$VOL1" "$A" "$VOL2" "$B"
marks
d1=$(digest "$PATH1")
install_named "serial:$B"
check_has "the log names the target by its serial" "serial $B" "$(serial_since | grep -a 'install target')"
lvchange -ay "$PATH1" "$PATH2" 2>/dev/null
check "the named disk has a partition table" "EFI PART" "$(has_gpt "$PATH2")"
if [ "$(mark_of "$PATH2")" = "$MARK_B" ]; then fail "the named disk's marker is still there"; else pass "the named disk's marker is gone"; fi
check "the other disk's marker is there" "$MARK_A" "$(mark_of "$PATH1")"
check "and the other disk is unchanged, whole" "$d1" "$(digest "$PATH1")"
boot_it "by serial"
check "the pool is on the disk with that serial, read back from the kernel" "$B" "$(pool_serials)"
listing=$(box fw-platform disks)
echo "$listing" | cut -c1-100
check_has "fw-platform disks shows the serial of each" "$A" "$listing"
check_has "and the other's" "$B" "$listing"
box poweroff
wait_stopped 60

note "by serial, with the disks' places swapped: the same serial, another kernel name, the same disk"
# Volume 1 keeps serial A, and is now scsi1, so it comes up as sdb.
put "$VOL2" "$B" "$VOL1" "$A"
marks
d2=$(digest "$PATH2")
install_named "serial:$A"
# Which kernel name it has this boot isn't fixed: one controller still probes in whatever order it does,
# which this run has seen go both ways. That's the point. What counts is the volume that was written.
note "this boot, the serial was on $(serial_since | grep -ao 'install target: /dev/sd[a-z]' | head -1 | cut -d' ' -f3)"
lvchange -ay "$PATH1" "$PATH2" 2>/dev/null
check "the volume with that serial has a partition table" "EFI PART" "$(has_gpt "$PATH1")"
check "the other volume's marker is there" "$MARK_B" "$(mark_of "$PATH2")"
check "and it's unchanged, whole" "$d2" "$(digest "$PATH2")"
boot_it "swapped places"
check "the pool is on the disk with that serial" "$A" "$(pool_serials)"
box poweroff
wait_stopped 60

note "a mirror by serial"
put "$VOL1" "$A" "$VOL2" "$B"
marks
install_named "serial:$B serial:$A"
lvchange -ay "$PATH1" "$PATH2" 2>/dev/null
check "both have a partition table, the first" "EFI PART" "$(has_gpt "$PATH1")"
check "both have a partition table, the second" "EFI PART" "$(has_gpt "$PATH2")"
boot_it "a mirror"
check_has "a mirror" mirror-0 "$(box 'zpool status zroot')"
check "on those two serials" "$A $B" "$(pool_serials)"
check "healthy" ONLINE "$(box 'zpool get -H -o value health zroot')"
check "two boot entries" 2 "$(box efibootmgr | grep -ac 'Flintwall disk')"
box poweroff
wait_stopped 60

note "A-100: beside another system, partitions are named by serial too, and a kernel name is refused with two fixed disks"
put "$VOL1" "$A" "$VOL2" "$B"
marks
ACTION=beside ESP_NAME=/dev/sda1 refused "beside, by kernel names" "kernel name" "/dev/sda2" "$A" "$B"
ACTION=beside ESP_NAME="serial:$A:1" refused "beside, a wrong serial" "no disk has the serial" "serial:NOSUCHSERIAL:2" "$A" "$B"
ACTION=beside ESP_NAME="serial:$A:1" refused "beside, a partition that isn't there" "has no partition 9" "serial:$A:9" "$A" "$B"
put "$VOL1" DUPSERIAL "$VOL2" DUPSERIAL
ACTION=beside ESP_NAME="serial:DUPSERIAL:1" refused "beside, a serial two disks report" "2 disks report" "serial:DUPSERIAL:2" DUPSERIAL

note "A-100: disk-attach by serial, with a third disk so a kernel name is a guess"
C=FWLABDISKCCC03
put "$VOL1" "$A" "$VOL2" "$B"
marks
install_named "serial:$B"
qm set "$VMID" --scsi2 "$DISK_STORE:$(partner_gb),serial=$C" >/dev/null
boot_it "single disk, with two more beside it"
# The kernel names this boot, read on the box, so the refusals below name real disks
name_of() { box "for d in /sys/block/sd*; do [ \"\$(tail -c +5 \$d/device/vpd_pg80 | tr -d ' \\0')\" = $1 ] && echo /dev/\${d##*/}; done"; }
in_pool=$(name_of "$B")
free_c=$(name_of "$C")
free_a=$(name_of "$A")
note "this boot: B is $in_pool, A is $free_a, C is $free_c"
[ -n "$in_pool" ] && [ -n "$free_c" ] && [ -n "$free_a" ] && pass "control: each disk's name is read from its serial" || fail "control: couldn't read the disks' names"
attach_refused() {
	out=$(box "fw-platform disk-attach $2 $3" 2>&1) && fail "$1: attach took it" || check_has "$1: refused" "$4" "$out"
	check_has "$1: and lists the disks by serial" "$C" "$out"
}
attach_refused "a new disk by kernel name, with two free" "$in_pool" "$free_c" "kernel name"
attach_refused "a wrong serial" "serial:$B" "serial:NOSUCHSERIAL" "no disk has the serial"
attach_refused "a source not in the pool, by serial" "serial:$A" "serial:$C" "isn't in the pool"
attach_refused "the pool's own disk, by serial" "serial:$B" "serial:$B" "already in the pool"
check "and the pool is as it was" "$B" "$(pool_serials)"
box "fw-platform disk-attach $in_pool serial:$C" | grep -vE '^\s*$' | cut -c1-110 | tail -3
box 'zpool wait -t resilver zroot'
check "attached by serial, the pool's own disk by its name as it's the only one: on the serials named" "$B $C" "$(pool_serials)"
check "healthy, as a mirror" ONLINE "$(box 'zpool get -H -o value health zroot')"
# A-2373: C leaves the pool again. Its pool partition keeps what ZFS wrote there, which the installer
# can't name, so it must be cleared before it can be installed over. Controls: the wipe is refused
# without force and for a partition that is still in the pool, and the pool is untouched by both.
out=$(box "fw-platform partition-wipe serial:$C:2" 2>&1) && fail "the wipe ran without force" || pass "control: the wipe is refused without force"
out=$(box "fw-platform partition-wipe serial:$C:2 force" 2>&1) && fail "the wipe took a partition that is in the pool" || check_has "control: the wipe is refused for a partition in the pool" "pool" "$out"
check "and the pool is as it was" "$B $C" "$(pool_serials)"
box "fw-platform disk-detach serial:$C" 2>&1 | tail -2
check "C has left the pool" "$B" "$(pool_serials)"
check "and the pool is healthy" ONLINE "$(box 'zpool get -H -o value health zroot')"
box poweroff
wait_stopped 60
lvchange -ay "$PATH1" 2>/dev/null
check "the disk not named keeps its marker" "$MARK_A" "$(mark_of "$PATH1")"

note "A-100: and beside by serial, as the control for the refusals above: the ESP on one disk, the pool on another"
# The pool goes on C's second partition, which still holds what ZFS wrote there (A-2373): the installer
# can't name it, so it refuses and says how to clear it. Then the wipe clears it from the running system,
# and the same answer is taken. The ESP goes on B's first partition.
beside() { # beside <pool partition> <esp partition>
	ACTION=beside ESP_NAME="$2" answer "$1" >"$WORK/answer.conf"
	answer_media <"$WORK/answer.conf"
	reset_nvram
	boot_installer "beside: $1"
	if serial_wait 'flintwall-install: DONE|flintwall-install: FAILED' 300 >/dev/null; then :; else fail "beside: the installer said nothing final"; fi
}
beside "serial:$C:2" "serial:$B:1"
said=$(serial_since | grep -a 'FAILED')
check_has "beside, a partition that holds what it can't name: refused" "holds something this installer can't name" "$said"
check_has "and says how to clear it" "partition-wipe" "$said"
check_hasnt "and nothing was partitioned" "partitioning" "$(serial_since)"
qm stop "$VMID" >/dev/null
wait_stopped 20
boot_it "the pool disk, to clear the leftover partition"
check_has "control: C's second partition is not the pool's now" "$B" "$(pool_serials)"
box "fw-platform partition-wipe serial:$C:2 force" 2>&1 | tail -3
box poweroff
wait_stopped 60
beside "serial:$C:2" "serial:$B:1"
check_has "beside: the pool's partition resolved from its serial" "beside: serial:$C:2 is /dev/sd" "$(serial_since)"
check_has "and the ESP's" "beside: serial:$B:1 is /dev/sd" "$(serial_since)"
check_has "and it finished, once the leftover was cleared" "flintwall-install: DONE" "$(serial_since)"
wait_stopped 60 || qm stop "$VMID" >/dev/null
wait_stopped 20
qm set "$VMID" --delete scsi2 >/dev/null
for u in $(qm config "$VMID" | cut -d: -f1 | grep '^unused'); do qm set "$VMID" --delete "$u" >/dev/null 2>&1; done
check "the third disk is gone again" "" "$(qm config "$VMID" | grep -E '^(scsi2|unused)')"

note "one disk with a kernel name still works, as there's nothing else it could mean, with or without a serial"
qm set "$VMID" --delete scsi1 >/dev/null
put1() {
	o=""
	[ "$1" = none ] || o=",serial=$1"
	qm set "$VMID" --scsi0 "$VOL1$o" >/dev/null
	lvchange -ay "$PATH1" 2>/dev/null
}
put1 none
blkdiscard -f "$PATH1" 2>/dev/null
ANSWER=
install_named "/dev/sda"
boot_it "one disk, no serial, by its name"
check_has "and fw-platform disks says it has none" "(no serial)" "$(box fw-platform disks)"
box poweroff
wait_stopped 60

note "put the VM back as it was: one disk, no serial"
lvs --noheadings -o lv_name 2>/dev/null | grep -q . # just to show lvm answers
qm set "$VMID" --scsi0 "$VOL1" >/dev/null
for u in $(qm config "$VMID" | cut -d: -f1 | grep '^unused'); do qm set "$VMID" --delete "$u" >/dev/null 2>&1; done
qm config "$VMID" | grep -E '^(scsi|unused)'
results

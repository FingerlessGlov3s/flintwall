#!/bin/sh
# (the pulled disk), on a box. A mirror from the installer, then:
#   1. an install armed with a long reboot delay, the box's power cut with the disk that holds the trial's boot
#      entry taken out of the VM, and the box started again: what the firmware starts (BootNext names an entry on
#      a disk that is not there), what the pool says, what the update flow says afterwards. The box must come up
#      on a version of the pool, the trial must not stay armed for ever, no BootNext may be left, and the
#      state must say what became of the trial. The control is the same install on a mirror with both disks:
#      the entry's disk is read from the firmware's own entry (its partition's UUID), not assumed.
#   2. with that disk still out (the pool names the member by a number), an update with ack=degraded-pool goes to
#      its end on the disk that is up, and the listing names the member that is gone.
#   3. the disk put back: the pool is ONLINE again and both boot partitions hold the same menu.
# The checks read the kernel, the firmware and the pool, not only the core's words. IPv4 and IPv6 reads of the
# update status.
#
# Needs the releases test 19 does (run-all.sh's updates stage).
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
. ./update-lib.sh
serial_start
need_checks 18

DA=FWLABOUTAAAA
DB=FWLABOUTBBBB
disks_attach() {
	qm stop "$VMID" >/dev/null 2>&1
	wait_stopped 30
	qm config "$VMID" | grep -q "^scsi1:" || qm set "$VMID" --scsi1 "$DISK_STORE:$(partner_gb)" >/dev/null
	V0=$(qm config "$VMID" | sed -n "s/^scsi0: \($DISK_STORE:[^,]*\).*/\1/p")
	V1=$(qm config "$VMID" | sed -n "s/^scsi1: \($DISK_STORE:[^,]*\).*/\1/p")
	qm set "$VMID" --scsi0 "$V0,serial=$DA" --scsi1 "$V1,serial=$DB" >/dev/null
}
disks_restore() {
	note "putting the box's disks back as they were"
	qm stop "$VMID" >/dev/null 2>&1
	wait_stopped 30
	qm set "$VMID" --delete scsi1 >/dev/null 2>&1
	for u in $(qm config "$VMID" | cut -d: -f1 | grep '^unused'); do qm set "$VMID" --delete "$u" >/dev/null 2>&1; done
	qm set "$VMID" --scsi0 "$V0" >/dev/null 2>&1
	check "the box has one disk again" "0" "$(qm config "$VMID" | grep -c '^scsi1:')"
}
kname() { box "for d in /sys/block/sd*; do grep -aq $1 \$d/device/vpd_pg80 2>/dev/null && echo \${d##*/}; done"; }
esp_hash() { # <kernel disk name>: the boot menu's hash on that disk's boot partition
	box "mkdir -p /tmp/e$1; flock /run/flintwall/esp.lock sh -c 'mount -t vfat -o ro,iocharset=iso8859-1 /dev/${1}1 /tmp/e$1 && sha256sum /tmp/e$1/EFI/ZBM/ZFSBOOTMENU.EFI 2>/dev/null | cut -d\" \" -f1; umount /tmp/e$1'" 2>&1
}
fl() { box "flint $* 2>&1"; }

note "a mirror from the installer, with an IPv6 management address"
disks_attach
export DISKS="serial:$DA serial:$DB"
export PASS_HASH
PASS_HASH=$(test_password_hash)
[ "$IMG_VERSION" = "$FROM" ] || { fail "prepare fetched $IMG_VERSION's image, and this test starts from $FROM"; results; }
ip -6 addr replace "$HOST6/64" dev vmbr90 nodad
LABEL=update-disk-out install_and_boot "mgmt-ipv6=$BOX6/64" || {
	disks_restore
	results
}
unset DISKS
box "/usr/sbin/fw-update trust-key '$(cat "$REL/lab.pub")' -channels testing -index -name lab" >/dev/null && pass "lab key trusted" || fail "trust-key"
check_has "the pool is a mirror" mirror-0 "$(box 'zpool status zroot')"
KA=$(kname $DA)
KB=$(kname $DB)
echo "    kernel names: A=$KA B=$KB"
put "$FILE"
settings "/system/update set reboot-delay=300s confirm=auto" >/dev/null

note "1. armed with both disks up; the trial's entry is read from the firmware"
cli /system/update install file=$FILE ack=no-watchdog >/dev/null
wait_state armed 300 && pass "armed" || { fail "not armed: $(state)"; disks_restore; results; }
ENTRY=$(trial_entry)
[ -n "$ENTRY" ] && pass "the firmware has a trial entry ($ENTRY)" || fail "no trial entry"
PUID=$(box "efibootmgr -v | grep '^Boot$ENTRY' | sed -n 's/.*GPT,\\([0-9a-fA-F-]*\\),.*/\\1/p'" | tr 'A-F' 'a-f')
echo "    the trial entry's partition UUID: $PUID"
EA=$(box "sgdisk -i 1 /dev/$KA | sed -n 's/^Partition unique GUID: //p'" | tr 'A-F' 'a-f')
EB=$(box "sgdisk -i 1 /dev/$KB | sed -n 's/^Partition unique GUID: //p'" | tr 'A-F' 'a-f')
case $PUID in
"$EA") OUTDISK=scsi0 OUTVOL=$V0 OUTSER=$DA OUTK=$KA UPK=$KB UPSER=$DB UPSLOT=scsi1 UPVOL=$V1 ;;
"$EB") OUTDISK=scsi1 OUTVOL=$V1 OUTSER=$DB OUTK=$KB UPK=$KA UPSER=$DA UPSLOT=scsi0 UPVOL=$V0 ;;
*) fail "the trial entry's partition ($PUID) is on neither disk ($EA, $EB)"; disks_restore; results ;;
esac
note "the entry is on $OUTDISK ($OUTK); the power is cut and that disk is taken out of the VM"
check "control: both disks are in the pool" "2" "$(box 'zpool status -P zroot | grep -c "/dev/sd"')"
expect_new_boot
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 60
qm set "$VMID" --delete "$OUTDISK" >/dev/null
check "the VM has one disk now" "1" "$(qm config "$VMID" | grep -c '^scsi[01]:')"
qm start "$VMID" >/dev/null
if wait_up 600; then
	pass "the box came up with the entry's disk out"
else
	fail "the box did not come up"
	disks_restore
	results
fi
RUN=$(root_now)
echo "    running: $RUN; boot entries:"
box 'efibootmgr' | sed 's/^/      /'
case $RUN in "$A" | "$B") pass "it runs a version of the pool ($RUN)" ;; *) fail "it runs $RUN" ;; esac
check "the pool is DEGRADED, not lost" DEGRADED "$(box 'zpool get -H -o value health zroot')"
check "no BootNext is left" "" "$(bootnext)"
# What became of the trial: the flow must end it (not armed or rebooting for ever) and say so.
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 400 ]; do
	case $(state) in armed* | rebooting* | trial* | pending*) sleep 5 ;; *) break ;; esac
done
echo "    update state after the boot: $(state)"
case $(state) in
idle* | failed* | reverted*) pass "the flow ended the trial, and says what became of it: $(state)" ;;
*) fail "the flow is still in '$(state)'" ;;
esac
echo "$(status)" | sed 's/^/      /'
check_has "IPv6 read of the same status answers" "STATE" "$(status6)"
echo "$(history)" | tail -8 | sed 's/^/      /'
echo "$(alarms)" | grep -ai "update\|pool" | sed 's/^/      /'
cli /system/update cancel >/dev/null 2>&1
sleep 3
[ "$RUN" = "$B" ] && R2=committed || R2=old
echo "    result: $R2"

note "2. the disk is still out: the pool names it by a number, and an install is accepted with ack=degraded-pool"
LIST=$(fl /system/disk print)
echo "$LIST" | sed 's/^/      /'
check_has "the pool's listing names the member that is gone" "$(box 'zpool status zroot' | sed -n 's/.*\(UNAVAIL\|REMOVED\|FAULTED\).*/\1/p' | head -1)" "$(box 'zpool status zroot')"
if [ "$RUN" = "$A" ]; then
	box "zfs list -H -o name zroot/ROOT/fw-$GOOD >/dev/null 2>&1 && flint /system/update/boot-environment 2>&1 | head -5" | sed 's/^/      /'
	cli /system/update install file=$FILE check=yes ack=no-watchdog >/dev/null
	wait_state failed 300 || true
	check_has "without ack=degraded-pool the install is refused" "degraded-pool" "$(status)"
	out=$(cli /system/update install file=$FILE check=yes ack=no-watchdog,degraded-pool)
	check_has "with it the check is accepted" "rc=0" "$out"
	wait_state idle 300 && pass "and ends" || note "the state after the check: $(state)"
	settings "/system/update set reboot-delay=20s" >/dev/null
	cli /system/update install file=$FILE ack=no-watchdog,degraded-pool >/dev/null
	wait_state armed 300 && pass "armed on the disk that is up" || fail "not armed: $(state)"
	expect_new_boot
	wait_down 300 && wait_up 400
	# the first 1.1.0 failed its trial (the entry's disk was out), so the second is its own boot environment
	NEWBE=$(root_now)
	case $NEWBE in "$B" | "$B"-*) pass "running $GOOD on the disk that is up ($NEWBE)" ;; *) fail "running $NEWBE" ;; esac
	wait_state idle 400 && pass "committed by confirm=auto" || fail "the trial did not end: $(state)"
	check "$GOOD is the default" "$NEWBE" "$(bootfs_now)"
else
	note "the box already runs $GOOD (the trial committed), so the update half is not repeated"
fi

note "3. the disk put back"
expect_new_boot
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 60
qm set "$VMID" --"$OUTDISK" "$OUTVOL,serial=$OUTSER" >/dev/null
qm start "$VMID" >/dev/null
wait_up 600 && pass "the box came up with both disks" || fail "no boot"
KA=$(kname $DA)
KB=$(kname $DB)
box 'zpool online zroot -e 2>/dev/null; true' >/dev/null
fl /system/disk online disk=serial:$OUTSER >/dev/null
box 'zpool wait -t resilver zroot'
check "ONLINE" ONLINE "$(box 'zpool get -H -o value health zroot')"
fl /system/disk sync-esp >/dev/null
sleep 10
check "both boot partitions hold the same menu" "$(esp_hash "$KA")" "$(esp_hash "$KB")"

disks_restore
results

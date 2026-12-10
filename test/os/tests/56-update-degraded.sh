#!/bin/sh
# An update on a mirror with one disk out. The installer makes a two-disk mirror; one disk is taken
# OFFLINE (the pool names it by its path), then the install is checked, and run with ack=degraded-pool: the
# offline disk's boot partition is left out of preflight and of the trial's menu write, the update commits on
# the disk that is up, and with the disk brought back its boot partition is made the same as the other's by
# the core's own sync. Then the same with the disk gone from the box (the pool names it by a number).
#   - the preflight rows say which ESP was left out, and the install is refused without the acknowledgement
#   - the disk that is up has the update (running and default), the offline disk's ESP is not written
#   - after online and sync-esp both ESPs hold the same menu and the pool is ONLINE
# The checks read the kernel and the pool (zpool, the ESPs' bytes), not only the core's words.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
. ./update-lib.sh
serial_start
# The body is long, and a call to results in the middle once ended it early as passed.
need_checks 20

DA=FWLABUPDAAAA
DB=FWLABUPDBBBB
disks_attach() {
	qm stop "$VMID" >/dev/null 2>&1
	wait_stopped 30
	qm config "$VMID" | grep -q "^scsi1:" || qm set "$VMID" --scsi1 "$DISK_STORE:$(partner_gb)" >/dev/null
	V0=$(qm config "$VMID" | sed -n "s/^scsi0: \($DISK_STORE:[^,]*\).*/\1/p")
	V1=$(qm config "$VMID" | sed -n "s/^scsi1: \($DISK_STORE:[^,]*\).*/\1/p")
	qm set "$VMID" --scsi0 "$V0,serial=$DA" --scsi1 "$V1,serial=$DB" >/dev/null
}
kname() { box "for d in /sys/block/sd*; do grep -aq $1 \$d/device/vpd_pg80 2>/dev/null && echo \${d##*/}; done"; }
esp_hash() { # <kernel disk name>: the boot menu's hash on that disk's boot partition
	box "mkdir -p /tmp/e$1; flock /run/flintwall/esp.lock sh -c 'mount -t vfat -o ro,iocharset=iso8859-1 /dev/${1}1 /tmp/e$1 && sha256sum /tmp/e$1/EFI/ZBM/ZFSBOOTMENU.EFI /tmp/e$1/EFI/ZBM/TRIAL.EFI 2>/dev/null | cut -d\" \" -f1 | tr \"\n\" \" \"; umount /tmp/e$1'" 2>&1
}
disks_restore() {
	# The next tests install on one disk: the second disk and the serial names go again.
	note "putting the box's disks back as they were"
	qm stop "$VMID" >/dev/null 2>&1
	wait_stopped 30
	qm set "$VMID" --delete scsi1 >/dev/null 2>&1
	for u in $(qm config "$VMID" | cut -d: -f1 | grep '^unused'); do qm set "$VMID" --delete "$u" >/dev/null 2>&1; done
	qm set "$VMID" --scsi0 "$V0" >/dev/null 2>&1
	check "the box has one disk again" "0" "$(qm config "$VMID" | grep -c '^scsi1:')"
}
esp_trial_lines() { # <kernel disk name>: how many of that ESP's menu files carry a trial's command line
	box "mkdir -p /tmp/e$1; flock /run/flintwall/esp.lock sh -c 'mount -t vfat -o ro,iocharset=iso8859-1 /dev/${1}1 /tmp/e$1 && cat /tmp/e$1/EFI/ZBM/TRIAL.EFI 2>/dev/null | grep -ac zbm.prefer; umount /tmp/e$1'" 2>&1
}
fl() { box "flint $* 2>&1"; }

note "a mirror from the installer, with an IPv6 management address"
disks_attach
export DISKS="serial:$DA serial:$DB"
export PASS_HASH
PASS_HASH=$(test_password_hash)
[ "$IMG_VERSION" = "$FROM" ] || { fail "prepare fetched $IMG_VERSION's image, and this test starts from $FROM"; results; }
ip -6 addr replace "$HOST6/64" dev vmbr90 nodad
LABEL=update-degraded install_and_boot "mgmt-ipv6=$BOX6/64" || {
	# a failed install records its own failure; the box's disks go back first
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
settings "/system/update set reboot-delay=45s confirm=auto" >/dev/null
check "control: both boot partitions hold the same menu" "$(esp_hash "$KA")" "$(esp_hash "$KB")"

note "B offline: the pool says DEGRADED, and an install without the acknowledgement is refused"
fl /system/disk offline disk=serial:$DB >/dev/null
check "the kernel says DEGRADED" DEGRADED "$(box 'zpool get -H -o value health zroot')"
sleep 5
cli /system/update install file=$FILE check=yes ack=no-watchdog >/dev/null
wait_state failed 300 && pass "without ack=degraded-pool the install fails" || fail "without the acknowledgement: $(state)"
check_has "and the refusal names the acknowledgement" "degraded-pool" "$(status)"
out=$(cli /system/update install file=$FILE check=yes ack=no-watchdog,degraded-pool)
check_has "with it the check is accepted" "rc=0" "$out"
wait_state idle 300 && pass "and ends" || fail "not idle: $(state)"
check_has "preflight leaves B's boot partition out" "$KB" "$(status)"
before=$(esp_hash "$KB" | cut -d' ' -f1)

note "the update itself, on the disk that is up"
cli /system/update install file=$FILE ack=no-watchdog,degraded-pool >/dev/null
wait_state armed 300 && pass "armed" || fail "not armed: $(state)"
expect_new_boot
wait_down 300 && wait_up 400
check "running $GOOD on the disk that is up" "$B" "$(root_now)"
wait_state idle 400 && pass "committed by confirm=auto" || fail "the trial did not end: $(state)"
check "$GOOD is the default" "$B" "$(bootfs_now)"
check "the pool is still DEGRADED (B was not brought back by it)" DEGRADED "$(box 'zpool get -H -o value health zroot')"
# The boot menu's own settings sync (the console's) also writes TRIAL.EFI, as a copy of the normal menu, to
# every ESP, so that file's hash is not evidence: the menu itself and the trial's command line are.
check "B's boot menu was not changed" "$before" "$(esp_hash "$KB" | cut -d' ' -f1)"
check "B's boot partition holds no trial menu" "0" "$(esp_trial_lines "$KB")"

note "B back: its boot partition is made the same as A's"
fl /system/disk online disk=serial:$DB >/dev/null
box 'zpool wait -t resilver zroot'
check "ONLINE" ONLINE "$(box 'zpool get -H -o value health zroot')"
fl /system/disk sync-esp >/dev/null
sleep 10
check "both boot partitions hold the same menu again" "$(esp_hash "$KA")" "$(esp_hash "$KB")"

disks_restore

results

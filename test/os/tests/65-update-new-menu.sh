#!/bin/sh
# A release that carries a new boot menu, on a mirror, through a failed trial, `retry` and a commit.
# The release is $GOOD's with its menu replaced by one of another hash (the lab's own file, releases/zbm: the
# same menu with a few bytes of padding after the program). The hash of ZFSBOOTMENU.EFI is read from each disk's
# boot partition at each step:
#   1. before: both hold the installed menu (H1), the same on both
#   2. the trial (confirm=manual, left alone until its time is out): the menu is not replaced while the version
#      is on trial, and the failed trial leaves H1 on both
#   3. retry, then keep: both hold the release's menu (H2, the hash the release's manifest names), the same on both
# The checks read the boot partitions, not the core's words. IPv6: the update's state is read over IPv6 too.
#
# Needs the releases test 19 does and releases/zbm (made on the builder by hand: README of the round).
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
. ./update-lib.sh
serial_start
need_checks 14

NEWREL=$REL/zbm
H2=${H2:-983b67bce83729a77357b00a34ee0f9157a1e9dbe9ef5863b0b997998f08a641}
[ -s "$NEWREL/$FILE" ] || { fail "no $NEWREL/$FILE"; results; }
DA=FWLABMENAAAA
DB=FWLABMENBBBB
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
esp_tail() { # <kernel disk name>: the last bytes of the menu, where the lab's release carries its marker
	box "mkdir -p /tmp/t$1; flock /run/flintwall/esp.lock sh -c 'mount -t vfat -o ro,iocharset=iso8859-1 /dev/${1}1 /tmp/t$1 && tail -c 22 /tmp/t$1/EFI/ZBM/ZFSBOOTMENU.EFI 2>/dev/null; umount /tmp/t$1'" 2>&1
}
kname() { box "for d in /sys/block/sd*; do grep -aq $1 \$d/device/vpd_pg80 2>/dev/null && echo \${d##*/}; done"; }
esp_hash() { # <kernel disk name>
	box "mkdir -p /tmp/e$1; flock /run/flintwall/esp.lock sh -c 'mount -t vfat -o ro,iocharset=iso8859-1 /dev/${1}1 /tmp/e$1 && sha256sum /tmp/e$1/EFI/ZBM/ZFSBOOTMENU.EFI 2>/dev/null | cut -d\" \" -f1; umount /tmp/e$1'" 2>&1
}

note "a mirror from the installer, with an IPv6 management address"
disks_attach
export DISKS="serial:$DA serial:$DB"
export PASS_HASH
PASS_HASH=$(test_password_hash)
[ "$IMG_VERSION" = "$FROM" ] || { fail "prepare fetched $IMG_VERSION's image"; results; }
ip -6 addr replace "$HOST6/64" dev vmbr90 nodad
LABEL=new-menu install_and_boot "mgmt-ipv6=$BOX6/64" || {
	disks_restore
	results
}
unset DISKS
box "/usr/sbin/fw-update trust-key '$(cat "$REL/lab.pub")' -channels testing -index -name lab" >/dev/null && pass "lab key trusted" || fail "trust-key"
KA=$(kname $DA)
KB=$(kname $DB)
box "cat >$STAGE/$FILE" <"$NEWREL/$FILE"
settings "/system/update set reboot-delay=20s confirm=manual manual-confirm-timeout=1m" >/dev/null
H1A=$(esp_hash "$KA")
H1B=$(esp_hash "$KB")
echo "    installed menu: A $H1A, B $H1B; the release's: $H2"
check "control: both boot partitions hold the same menu before" "$H1A" "$H1B"
check_hasnt "control: the installed menu has no marker" "flintwall-lab-new-menu" "$(esp_tail "$KA")"
[ "$H1A" != "$H2" ] && pass "control: the release's menu is another one than the installed" || fail "the release's menu is the installed one: nothing to see"

note "the trial, left alone until its time runs out"
cli /system/update install file=$FILE ack=no-watchdog >/dev/null
wait_state armed 300 && pass "armed" || { fail "not armed: $(state)"; disks_restore; results; }
expect_new_boot
wait_down 300 && wait_up 400
expect_new_boot
check "on trial: running $GOOD" "$B" "$(root_now)"
check "on trial: the menu on A is not replaced yet" "$H1A" "$(esp_hash "$KA")"
check "on trial: and not on B" "$H1B" "$(esp_hash "$KB")"
# nobody keeps it: the trial times out, and the box goes back to the version before
# the box goes back by itself within the minute; a wait for it to go down may be after the fact, so only the boot id is read
wait_up 600
_t=$(date +%s)
until case $(state) in failed* | reverted*) true ;; *) false ;; esac || [ $(($(date +%s) - _t)) -gt 120 ]; do sleep 3; done
echo "    state after the time: $(state)"
case $(state) in failed* | reverted*) pass "the trial ended by its time: $(state)" ;; *) fail "state after the time: $(state)" ;; esac
check "back on the version before it" "$A" "$(root_now)"
check "the failed trial left the installed menu on A" "$H1A" "$(esp_hash "$KA")"
check "and on B" "$H1B" "$(esp_hash "$KB")"
check_has "the same state over IPv6" "STATE" "$(status6)"

note "retry, then keep"
out=$(cli /system/update retry ack=no-watchdog)
check_has "retry is accepted" "rc=0" "$out"
wait_state armed 300 && pass "armed again" || fail "retry did not arm: $(state)"
expect_new_boot
wait_down 300 && wait_up 400
check "on the second trial: running $GOOD" "$B" "$(root_now)"
out=$(cli /system/update keep)
check_has "keep is accepted" "rc=0" "$out"
wait_state idle 300 && pass "committed" || fail "not committed: $(state)"
sleep 10
check "$GOOD is the default" "$B" "$(bootfs_now)"
HA=$(esp_hash "$KA")
HB=$(esp_hash "$KB")
echo "    after the commit: A $HA, B $HB (before: $H1A)"
[ "$HA" != "$H1A" ] && pass "the menu on A is not the installed one any more" || fail "the menu on A is still the installed one"
check "and the same menu is on B" "$HA" "$HB"
check "A carries the release's menu (its marker is the last bytes)" "flintwall-lab-new-menu" "$(esp_tail "$KA")"
check "and B" "flintwall-lab-new-menu" "$(esp_tail "$KB")"
check_has "the same state over IPv6" "idle" "$(status6)"

disks_restore
results

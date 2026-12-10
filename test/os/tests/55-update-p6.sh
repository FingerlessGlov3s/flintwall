#!/bin/sh
# The update fixes, on the box:
#   A boot menu set to wait for a key for ever: preflight says so (a warning that does not block), and
#             the trial's own menu counts down (zbm.timeout=5) instead of waiting; the cancel puts it back
#   A cancel of an armed install leaves TRIAL.EFI as a copy of the normal menu (no zbm.prefer)
#   An ESP left mounted read-write by a killed fw-update fails preflight's read-only mount (the fault);
#             fw-update's cancel takes it down and the next preflight passes
#   A BootNext that can't be written (efibootmgr -n made to fail) leaves no self-test phase behind: a
#             second start is not refused as busy. (Nothing here reboots, so whether a timer is armed at the next boot
#             is not read; the unit test TestSelfTestWhoseBootNextFailsLeavesNoPhase says it.)
#   A pending version made the default by hand: status says unconfirmed (over IPv4 and IPv6), an
#             alarm shows, an install is refused as busy; revert puts the default back and reboots, keep
#             commits it with a warning that no health check ran
#   UPD-STATUS-COST-1  the time of `fw-update status` and of a one-row commit with 2, 4 and 11 boot environments
# Needs the releases test 19 does (run-all.sh's updates stage).
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
. ./update-lib.sh
serial_start
# A floor for the checks this test reaches, about half of those it can run; 40, 53, 55 and 56 are set from a lab run on 2026-11-28 (42, 39, 63 and 21 checks).
need_checks 55
fresh_install || results
put "$FILE"
BE=/system/update/boot-environment

expect_root() { # <dataset> <seconds>
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$2" ]; do
		[ "$(root_now 2>/dev/null)" = "$1" ] && return 0
		sleep 3
	done
	return 1
}

esp_line() { # <file name on the ESP>: its embedded command line, read under the lock every ESP mount takes
	box "mkdir -p /tmp/e; flock /run/flintwall/esp.lock sh -c 'mount -t vfat -o ro,iocharset=iso8859-1 /dev/sda1 /tmp/e; fw-platform efi-cmdline get /tmp/e/EFI/ZBM/$1; umount /tmp/e'" 2>&1
}
commit1() { printf '%s\n/commit message="test 55"\n' "$1" | session; }
alarm_kinds() { alarms | grep -o 'update-[a-z-]*' | sort -u | tr '\n' ' '; }

note "a boot menu that waits for a key for ever"
check_has "control: the normal menu has a countdown" "zbm.timeout=5" "$(esp_line ZFSBOOTMENU.EFI)"
out=$(commit1 '/system/console set boot-menu-timeout=-1')
check_has "boot-menu-timeout=-1 is applied" "applied" "$out"
check_has "the normal menu now waits for a key" "zbm.timeout=-1" "$(esp_line ZFSBOOTMENU.EFI)"
settings "/system/update set reboot-delay=300s confirm=auto" >/dev/null
out=$(cli /system/update install file=$FILE check=yes ack=no-watchdog)
check_has "the check install is accepted" "rc=0" "$out"
wait_state idle 300 || true
check_has "preflight says the menu waits" "boot-menu-wait" "$(status)"
check_hasnt "control: it is not a blocking row (the install was accepted)" "refused" "$out"
out=$(cli /system/update install file=$FILE ack=no-watchdog)
check_has "the install is accepted although the menu waits" "rc=0" "$out"
wait_state armed 300 && pass "armed" || fail "not armed: $(state)"
line=$(esp_line TRIAL.EFI)
check_has "the trial's menu names the trial" "zbm.prefer=$B!" "$line"
check_has "the trial's menu counts down" "zbm.timeout=5" "$line"
check_hasnt "the trial's menu does not wait" "zbm.timeout=-1" "$line"
check_has "control: the normal menu still waits" "zbm.timeout=-1" "$(esp_line ZFSBOOTMENU.EFI)"

note "the cancel puts TRIAL.EFI back to the normal menu"
cli /system/update cancel >/dev/null
wait_state idle 60 && pass "idle" || fail "not idle: $(state)"
line=$(esp_line TRIAL.EFI)
check_hasnt "TRIAL.EFI no longer names a trial" "zbm.prefer" "$line"
check "TRIAL.EFI is the normal menu's line" "$(esp_line ZFSBOOTMENU.EFI)" "$line"
check "BootNext is clear" "" "$(bootnext)"
commit1 '/system/console set boot-menu-timeout=5' >/dev/null
check_has "the normal menu counts down again" "zbm.timeout=5" "$(esp_line ZFSBOOTMENU.EFI)"

note "an ESP left mounted read-write by a killed fw-update"
box 'mkdir -p /run/flintwall/update/esp-sda1; flock /run/flintwall/esp.lock mount -t vfat -o rw,noexec,nosuid,nodev /dev/sda1 /run/flintwall/update/esp-sda1' >/dev/null 2>&1
check_has "control: the ESP is mounted there" "/run/flintwall/update/esp-sda1" "$(box 'cat /proc/mounts')"
out=$(cli /system/update install file=$FILE check=yes ack=no-watchdog)
echo "$out" | head -4 | sed 's/^/    install with a stale ESP mount: /'
wait_state idle 120 || true
stale=$(status | grep -c 'E-UPDATE-ESP')
echo "    (the fault: preflight's ESP row fails with a stale mount: $stale line(s))"
# The positive control: without it the check below passes on a box where the fault never happened.
[ "$stale" -ge 1 ] && pass "control: a stale ESP mount makes preflight's ESP row fail" || fail "control: a stale ESP mount did not make preflight's ESP row fail, so the cancel below proves nothing"
fwu cancel >/dev/null 2>&1
check_hasnt "fw-update's cancel took the stale mount down" "esp-sda1" "$(box 'cat /proc/mounts')"
out=$(cli /system/update install file=$FILE check=yes ack=no-watchdog)
check_has "the install check is accepted after it" "rc=0" "$out"
wait_state idle 300 || true
check_hasnt "preflight's ESP row passes" "E-UPDATE-ESP" "$(status)"

note "BootNext that can't be written leaves no self-test phase"
# Every place the box writes to is noexec, so /var/tmp is made executable for the length of this part.
shimdir=/var/tmp
box 'mount -o remount,exec /var/tmp'
efibin=$(box 'command -v efibootmgr')
echo "    shims in $shimdir, over $efibin"
box "cp $efibin $shimdir/efibootmgr.real"
box "printf '%s\n' '#!/bin/sh' 'for a in \"\$@\"; do [ \"\$a\" = -n ] && { echo \"efibootmgr: could not set BootNext\" >&2; exit 1; }; done' 'exec $shimdir/efibootmgr.real \"\$@\"' >$shimdir/efibootmgr.shim; chmod 755 $shimdir/efibootmgr.shim; mount --bind $shimdir/efibootmgr.shim $efibin"
check_has "control: the shim is what runs" "could not set BootNext" "$(box 'efibootmgr -n 0000 2>&1')"
out=$(box "/usr/sbin/fw-update self-test -yes 2>&1; echo rc=\$?")
check_hasnt "the first start did not reboot the box" "the box will reboot now rc=0" "$(echo $out)"
check_has "it says why" "BootNext" "$out"
check_hasnt "the self-test's phase is not left behind" '"phase": "bootnext"' "$(box 'cat /var/lib/flintwall/update/selftest.json 2>/dev/null')"
out=$(box "/usr/sbin/fw-update self-test -yes 2>&1; echo rc=\$?")
check_hasnt "a second start is not refused as busy" "E-UPDATE-BUSY" "$out"
check_has "a second start reaches BootNext again" "BootNext" "$out"
box "umount $efibin; rm -f $shimdir/efibootmgr.shim $shimdir/efibootmgr.real; mount -o remount,noexec /var/tmp"
check "control: the real efibootmgr is back" "ok" "$(box 'efibootmgr >/dev/null 2>&1 && echo ok')"

note "fw-update killed while the new image's daemon checks run"
# The install's checks mount the new image under /run/flintwall/update. Kill fw-update (each pid after its
# command line is checked) while they are mounted: what it had mounted stays until a cancel or the next boot
# takes it down.
cli /system/update install file=$FILE ack=no-watchdog >/dev/null
_t=$(date +%s); seen=0
while [ $(($(date +%s) - _t)) -lt 180 ]; do
	if [ "$(box 'grep -cE " /run/flintwall/update/(migrate|be)" /proc/mounts')" -gt 0 ]; then seen=1; break; fi
	sleep 1
done
if [ "$seen" = 1 ]; then
	# fw-update itself is killed, as the core's cancel kills its process group: what it had mounted stays.
	for pid in $(box 'pidof fw-update'); do
		case $(box "tr '\0' ' ' </proc/$pid/cmdline") in *fw-update*install*) box "kill -9 $pid" ;; esac
	done
	sleep 5
	echo "    mounts left by the killed fw-update (the fault): $(box 'grep -c "/run/flintwall/update/" /proc/mounts')"
	sleep 2
	out=$(fwu cancel 2>&1; echo rc=$?)
	check_has "fw-update's cancel after the kill" "rc=0" "$out"
	check "no mounts of the install are left" "0" "$(box 'grep -c "/run/flintwall/update/" /proc/mounts')"
	check "no half-made boot environment is left" "" "$(bes | grep -v "$A" | grep -v "$B" | grep -v '^zroot/ROOT$')"
	out=$(cli /system/update install file=$FILE check=yes ack=no-watchdog)
	check_has "a new install is accepted without a reboot" "rc=0" "$out"
	wait_state idle 300 && pass "and finishes: idle" || fail "not idle: $(state)"
else
	gap "the install's daemon-check mounts were not seen within 180 s, so fw-update was not killed in them"
	fwu cancel >/dev/null 2>&1
fi

note "a pending version made the default by hand: revert"
fwu install "$STAGE/$FILE" -no-reboot -ack no-watchdog >/dev/null 2>&1
box efibootmgr -q -N
box "zpool set bootfs=zroot/ROOT/fw-$GOOD zroot"
reboot_box "pending, chosen as the default"
expect_root "$B" 120 && pass "booted the pending version by the default" || fail "not on $GOOD: $(root_now)"
wait_settled
sleep 70
check_has "status says unconfirmed" "unconfirmed" "$(state)"
check_has "the same over IPv6" "unconfirmed" "$(status6)"
check_has "an alarm shows" "update-unconfirmed" "$(alarm_kinds)"
check "control: not committed" pending "$(box "zfs get -H -o value org.flintwall:trial $B")"
out=$(cli /system/update install file=$FILE ack=no-watchdog)
check_hasnt "an install is refused while it is unconfirmed" "rc=0" "$out"
expect_new_boot
out=$(cli /system/update revert)
check_has "revert is accepted" "rc=0" "$out"
wait_down 300 && wait_up 400
check "revert put the default back and rebooted to $FROM" "$A" "$(root_now)"
check "the default is $FROM" "$A" "$(bootfs_now)"
check_has "$GOOD is still installed" "$B" "$(bes)"
check "it is marked failed" failed "$(box "zfs get -H -o value org.flintwall:trial $B")"
check_hasnt "the alarm is gone" "update-unconfirmed" "$(alarm_kinds)"
check_has "the history says it was reverted" "reverted" "$(history)"
check_hasnt "TRIAL.EFI names no trial" "zbm.prefer" "$(esp_line TRIAL.EFI)"

note "the same, finished by keep"
out=$(fwu retry "fw-$GOOD" -no-reboot -ack no-watchdog 2>&1)
echo "$out" | tail -5 | sed 's/^/    retry: /'
check_has "the retry is armed (no reboot)" "armed" "$(box '/usr/sbin/fw-update status 2>&1' | grep -a '"state"')"
box efibootmgr -q -N
box "zpool set bootfs=zroot/ROOT/fw-$GOOD zroot"
reboot_box "retried, chosen as the default"
expect_root "$B" 120 && pass "booted the retried version by the default" || fail "not on $GOOD: $(root_now)"
wait_settled
sleep 70
check_has "status says unconfirmed" "unconfirmed" "$(state)"
out=$(cli /system/update keep)
check_has "keep is accepted" "rc=0" "$out"
check "committed" committed "$(box "zfs get -H -o value org.flintwall:trial $B")"
check "the default is $GOOD" "$B" "$(bootfs_now)"
wait_state idle 120 && pass "idle after keep" || fail "after keep: $(state)"
check_hasnt "the alarm is gone" "update-unconfirmed" "$(alarm_kinds)"
check_has "a warning says no health check ran" "no health check ran" "$(alarms)"
out=$(cli /system/update install file=$FILE check=yes ack=no-watchdog)
check_hasnt "control: an install is no longer refused as busy" "E-UPDATE-BUSY" "$out"

note "UPD-STATUS-COST-1: what a status read and a commit cost with 2, 4 and 11 boot environments"
timeit() { # <n> <command on the box>: the median of n runs, in milliseconds
	box "for i in \$(seq 1 $1); do s=\$(cut -d' ' -f1 /proc/uptime); $2 >/dev/null 2>&1; e=\$(cut -d' ' -f1 /proc/uptime); awk -v s=\$s -v e=\$e 'BEGIN { printf \"%d\n\", (e - s) * 1000 }'; done | sort -n | sed -n \"\$(( ($1 + 1) / 2 ))p\""
}
measure() { # <label>
	_s=$(timeit 7 '/usr/sbin/fw-update status')
	_c=$(timeit 7 'printf "/system/identity set name=cost-$RANDOM\n/commit message=cost\n" | flint')
	echo "    COST $1: fw-update status ${_s} ms; one-row commit ${_c} ms; boot environments $(box 'zfs list -H -o name -t filesystem -d 1 zroot/ROOT | grep -c "^zroot/ROOT/"')"
}
measure "2 boot environments"
box "for i in 1 2; do zfs snapshot zroot/ROOT/fw-$GOOD@cost\$i; zfs clone zroot/ROOT/fw-$GOOD@cost\$i zroot/ROOT/fw-9.0.\$i; done"
measure "4 boot environments"
box "for i in 3 4 5 6 7 8 9; do zfs snapshot zroot/ROOT/fw-$GOOD@cost\$i; zfs clone zroot/ROOT/fw-$GOOD@cost\$i zroot/ROOT/fw-9.0.\$i; done"
measure "11 boot environments"
box "for i in 1 2 3 4 5 6 7 8 9; do zfs destroy zroot/ROOT/fw-9.0.\$i; zfs destroy zroot/ROOT/fw-$GOOD@cost\$i; done"
check "control: the extra clones are gone" "2" "$(box 'zfs list -H -o name -t filesystem -d 1 zroot/ROOT | grep -c "^zroot/ROOT/"')"

results

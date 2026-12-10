#!/bin/sh
# T-UPD-16: the board self-test (step 7) in a VM with an i6300esb watchdog, and again with the device
# removed. The test arms the trial entry as BootNext and reboots, then tries each timer unfed with a
# 30 s timeout. A timer is proved by the reset-cause flag the driver reports at the next boot.
# What this lab can show, found on the first run: the VM's i6300esb really resets the board inside the
# window, but the Linux i6300esb driver reports no cause, so the product cannot call it proved, and says
# so (UPD-SELFTEST-1): with A-1745 a restart inside the window on an unclean boot is recorded as
# reset-unflagged, shown, and not proved; the machine's iTCO timer reports a cause but QEMU leaves its reboot off
# and `args` for the VM can be set by root@pam alone, so the proved path is not reachable here (a GAP,
# unit-tested). With the i6300esb device removed nothing restarts the box in the window: that is the
# control. Also: the action is refused without confirm=yes.
#
# The unit tests are the decision table (internal/update/box selftestrun_test.go); an unfed timer that
# really resets the board can be shown only here, and on real hardware.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
. ./update-lib.sh
serial_start
# A floor for the checks this test reaches, about half of those it can run: calibrate it from the next full run.
need_checks 13
fresh_install || results

has_wd() { qm config "$VMID" | grep -q '^watchdog:'; }
selftest_record() { box 'flint status /system/update 2>&1' | grep -a -A4 'board-self-test'; }
run_selftest() { # <label>: starts it and waits for the box to stop rebooting
	out=$(cli /system/update self-test confirm=yes)
	check_has "$1: accepted" "rc=0" "$out"
	# It reboots, several times at worst: each unfed timer that does not reset costs about 50 s of boot.
	_t=$(date +%s)
	sleep 20
	while [ $(($(date +%s) - _t)) -lt 1500 ]; do
		wait_ssh 600 >/dev/null 2>&1
		case $(selftest_record) in "" | *"in progress"* | *running* | *pending*) sleep 15 ;; *) break ;; esac
	done
	wait_ssh 300 && wait_settled 120
}

note "controls: refused without confirm=yes, and nothing rebooted"
id=$(boot_id_now)
out=$(cli /system/update self-test)
check_hasnt "no confirm, no self-test" "rc=0" "$out"
sleep 5
check "and the box did not reboot" "$id" "$(boot_id_now)"

note "with the VM's i6300esb watchdog"
has_wd && pass "the VM has a watchdog device: $(qm config "$VMID" | grep '^watchdog:')" || fail "the VM has no watchdog device: the first half proves nothing"
check_has "the boot has the VM's timer bound" "i6300ESB" "$(box 'cat /sys/class/watchdog/*/identity')"
restarts() { box 'grep -c "the box restarted, and .* did not say it was the reason" /var/log/flintwall-boot.log 2>/dev/null; true' | tr -d '\r'; }
r0=$(restarts)
run_selftest "with a timer"
rec=$(selftest_record)
check_has "BootNext was honoured" "honoured" "$rec"
check_has "the i6300esb timer was armed and left unfed" "i6300esb" "$rec"
bootlog=$(box 'cat /var/log/flintwall-boot.log 2>/dev/null')
check_has "the box restarted while it was armed, and the product took it for the timer's doing: reset-unflagged (A-1745)" "i6300esb is recorded as reset-unflagged" "$bootlog"
check_hasnt "control: the machine's iTCO timer, whose reboot QEMU leaves off, did not restart it" "the box restarted, and iTCO_wdt did not say" "$bootlog"
check_has "the record says reset-unflagged" "reset-unflagged" "$rec"
check "and no timer is proved: nothing is recorded on the boot command line" "" "$(box 'grep -o "flintwall.watchdog=[^ ]*" /proc/cmdline; true')"
gap "a timer proved by a reset-cause flag is not reached here: i6300esb reports no cause (reset-unflagged is what it can show), and the VM's iTCO has its reboot off and the VM's args can be set by root@pam alone; the proved path is unit-tested only"
check "the box is up on $FROM" "$A" "$(root_now)"
check "BootNext is clear" "" "$(bootnext)"
check "no trial entry is left in BootOrder" "" "$(box efibootmgr | sed -n 's/^BootOrder: //p' | grep -o "$(trial_entry)")"
check "a watchdog is fed again by the normal boot" "ok" "$(box 'pidof watchdog' >/dev/null && echo ok)"
after=$(boot_id_now)
check "control: a second box state read agrees (no further reboot)" "$after" "$(boot_id_now)"

note "a second self-test, then accept the timer: the status shows it accepted at once (A-2724)"
run_selftest "a second time"
check_has "the second self-test saw the restart as before" "reset-unflagged" "$(selftest_record)"
out=$(cli /system/update self-test accept=i6300esb)
check_has "the acceptance is taken" "rc=0" "$out"
# Read at once, with no reboot and no wait: the status must not still hold the record from before.
after_accept=$(selftest_record)
check_has "the status read straight after the accept says the timer is accepted" 'accepted\":\"i6300esb' "$after_accept"
check_has "and names the timer as proved" 'proved\":\"i6300esb' "$after_accept"
check_hasnt "and no longer shows it as an unflagged reset to be confirmed" 'unflagged\":\"i6300esb' "$after_accept"

note "with the device removed: nothing restarts the box in the window"
box poweroff
wait_stopped 60 || qm stop "$VMID" >/dev/null
saved=$(qm config "$VMID" | sed -n 's/^watchdog: //p')
qm set "$VMID" --delete watchdog >/dev/null
has_wd && fail "the device is still there" || pass "the watchdog device is removed"
cold_boot "without a watchdog"
wait_ssh 200 || fail "no SSH without the device"
wait_settled 120
check_hasnt "control: no i6300ESB timer is bound" "i6300" "$(box 'cat /sys/class/watchdog/*/identity')"
r2=$(restarts)
run_selftest "without a timer"
check "no timer restarted the box in any window: the count of such restarts is unchanged" "$r2" "$(restarts)"
check_has "the record has BootNext honoured" "honoured" "$(selftest_record)"
check_hasnt "and no i6300esb in it" 'driver\":\"i6300esb' "$(selftest_record)"
check "the box is still up on $FROM" "$A" "$(root_now)"
check "BootNext is clear" "" "$(bootnext)"

note "put the device back"
box poweroff
wait_stopped 60 || qm stop "$VMID" >/dev/null
[ -n "$saved" ] && qm set "$VMID" --watchdog "$saved" >/dev/null || qm set "$VMID" --watchdog model=i6300esb,action=reset >/dev/null
cold_boot "device back"
wait_ssh 200 && pass "up" || fail "no SSH"
results

#!/bin/sh
# Question 3: does a watchdog armed in ZFSBootMenu survive kexec, and bring the box back on the old
# version with no human action? Each case hangs the new version on purpose.
#
# The first case is the control. It's the same hang without watchdog.stop_on_reboot=0, and it must
# stay hung, or the passes below prove nothing.
# Run on the Proxmox host, after 00-baseline.sh.
cd "$(dirname "$0")/.." || exit 1
. host/lib.sh
. tests/lib-trial.sh
serial_start
HEARTBEAT=60
# How long a hung box is watched, past the timer, before calling it stuck
WATCH=$((HEARTBEAT + 60))

expect_stuck() {
	sleep "$1"
	starts=$(firmware_starts)
	if [ "$starts" -eq 1 ]; then
		pass "still hung after $1 s, firmware started once: nothing reset it"
	else
		fail "firmware started $starts times, expected the box to stay hung"
	fi
}

echo "=== control 1: hang in sysinit, stop_on_reboot left at its default"
fresh_box "control: default stop_on_reboot"
set_new_cmdline "fw.fault=hang-sysinit"
box "TRIAL_KEEP= fw-update trial 1.1.0 copy" >/dev/null
serial_mark "reboot into trial, default stop_on_reboot"
T0=$(date +%s)
box reboot
serial_wait 'fault: hanging in sysinit' 90 >/dev/null || fail "never reached the hang"
serial_since | grep -E 'flintwall-zbm|fault:' | cut -c14-160
expect_stuck "$WATCH"
keep_evidence 03-control-default
echo "recovering by power cycle, as an operator would have to:"
serial_mark "qm reset"
qm reset "$VMID"
expect_be "$OLD" 90

echo
echo "=== 1: same hang, with stop_on_reboot=0. The only change from the control"
fresh_box "hang sysinit, stop_on_reboot=0"
set_new_cmdline "fw.fault=hang-sysinit"
start_trial copy
serial_wait 'fault: hanging in sysinit' 90 >/dev/null || fail "never reached the hang"
hang_at=$(date +%s)
serial_since | grep -E 'flintwall-zbm|fault:' | cut -c14-160
expect_revert $((WATCH + 60))
echo "seconds between reaching the hang and the box being back: $(($(date +%s) - hang_at))"
serial_since | grep -nE 'BdsDxe: starting|watchdog|fault:|Booting zroot' | cut -c1-140
keep_evidence 03-hang-sysinit

echo
echo "=== 2: hang in the initramfs: a cpio appended to it replaces /init with an endless sleep"
fresh_box "hang initramfs"
hang_new_initramfs
start_trial copy
serial_wait 'hanging in the initramfs' 90 >/dev/null && pass "reached the hang" || fail "never reached the hang"
expect_revert $((WATCH + 60))
keep_evidence 03-hang-initramfs

echo
echo "=== 3: the health check gets stuck. The driver has loaded and nothing feeds it"
fresh_box "stuck health check"
set_new_cmdline "fw.fault=hang-in-check"
start_trial copy
sleep 3
expect_be "$NEW" 60
serial_wait 'health check stuck' 30 >/dev/null || fail "check never got stuck"
stuck_at=$(date +%s)
wait_down $((WATCH + 30)) || fail "no reset"
echo "reset $(($(date +%s) - stuck_at)) s after the check got stuck"
expect_revert $((WATCH + 60))
keep_evidence 03-hang-in-check

echo
echo "=== 4: kernel panic with panic=10"
fresh_box "panic"
set_new_cmdline "fw.fault=panic-sysinit"
start_trial copy
expect_revert 120
keep_evidence 03-panic

echo
echo "=== 5: kernel panic with no panic= on the command line, so the kernel sits there. Watchdog only"
fresh_box "panic, no panic="
box "zfs set 'org.zfsbootmenu:commandline=console=tty0 console=ttyS0,115200 fw.fault=panic-sysinit' $NEW"
start_trial copy
expect_revert $((WATCH + 60))
keep_evidence 03-panic-no-reboot

echo
echo "=== 6: after a commit, stop feeding. Resets, and stays on the new version, since that's now the default"
fresh_box "stop feeding after commit"
start_trial copy
sleep 3
expect_be "$NEW" 60
sleep 10
[ "$(status_get bootfs)" = "$NEW" ] && pass "committed" || fail "not committed"
serial_mark "stop feeding"
T0=$(date +%s)
box 'kill -STOP $(cat /run/fw-watchdog.pid); echo stopped feeder'
serial_wait 'BdsDxe: starting' $((WATCH + 30)) >/tmp/took && echo "reset after $(cat /tmp/took) s" || fail "no reset"
expect_be "$NEW" 60
keep_evidence 03-stop-feeding

echo
echo "=== 7: what loading the driver does to a running timer: trial boot, driver loaded in sysinit, device never opened, then a hang. See also 03b"
fresh_box "driver only"
set_new_cmdline "fw.fault=driver-only"
start_trial copy
sleep 3
serial_wait 'driver loaded on trial' 90 >/dev/null || fail "driver not loaded"
expect_stuck "$WATCH"
keep_evidence 03-driver-only
qm reset "$VMID"

results

#!/bin/sh
# Question 2: one-shot trial boots. Does firmware pass arguments? Do bundled EFIs honour them? After a
# trial, does a plain reboot go back? Also question 4: does a health check passing commit it?
# Run on the Proxmox host, after 00-baseline.sh.
cd "$(dirname "$0")/.." || exit 1
. host/lib.sh
. tests/lib-trial.sh
serial_start

echo "=== A. control: no trial armed. A plain reboot stays on the old version"
fresh_box "control"
serial_mark "plain reboot, no trial"
box reboot
sleep 3
expect_be "$OLD" 90

echo
echo "=== B. entry with the full command line as arguments, same EFI as normal boots"
fresh_box "args entry"
# A stuck health check holds the box on trial, unfed, so we can look before anything commits
set_new_cmdline "fw.fault=hang-in-check"
start_trial args
sleep 3
expect_be "$NEW" 60
status
[ -z "$(status_get bootnext)" ] && pass "firmware cleared BootNext" || fail "BootNext still set"
[ "$(status_get bootfs)" = "$OLD" ] && pass "bootfs still the old version during trial" || fail "bootfs moved"
serial_since | grep -m1 -E "Booting $NEW in|Booting zroot" | cut -c14-
echo "plain reboot while on trial, before any commit:"
serial_mark "plain reboot from trial"
box reboot
sleep 3
expect_be "$OLD" 90
keep_evidence 02-args

echo
echo "=== C. entry with only zbm.prefer= as its arguments"
fresh_box "args-only entry"
set_new_cmdline "fw.fault=hang-in-check"
start_trial args-only
sleep 3
expect_be "$NEW" 60
echo "serial lines after handover to ZFSBootMenu (a working console would show the countdown):"
serial_since | grep -cE 'Booting zroot|flintwall-zbm'
serial_since | grep -E 'flintwall-zbm|Booting' | cut -c14-120 | head -5
echo "On this entry the arguments replaced the embedded command line, so these were lost:"
echo "  console=ttyS0 (no menu on serial), the timeout, stop_on_reboot=0, the heartbeat, and zbm.hookroot if used"
serial_since | grep -c 'Booting zroot' | sed 's/^/countdown lines on serial, expected 0: /'
keep_evidence 02-args-only

echo
echo "=== D. TRIAL.EFI: a copy of ZFSBootMenu with zbm.prefer in its own .cmdline, no arguments at all"
fresh_box "copy entry"
set_new_cmdline "fw.fault=hang-in-check"
start_trial copy
sleep 3
expect_be "$NEW" 60
serial_since | grep -E 'BdsDxe: starting|flintwall-zbm|Booting zroot' | cut -c14-130
box 'efibootmgr -v | grep -A1 "Flintwall trial" | cut -c1-110'
serial_mark "plain reboot from trial"
box reboot
sleep 3
expect_be "$OLD" 90
keep_evidence 02-copy

echo
echo "=== E. commit: no fault, the health check passes and makes the new version permanent"
fresh_box "commit"
start_trial copy
sleep 3
expect_be "$NEW" 60
for _ in 1 2 3 4 5 6 7 8 9 10; do
	[ "$(status_get bootfs)" = "$NEW" ] && break
	sleep 1
done
status
[ "$(status_get bootfs)" = "$NEW" ] && pass "committed: bootfs is the new version" || fail "not committed"
[ "$(status_get trial_state)" = committed ] && pass "trial state committed" || fail "state not committed"
box 'cat /var/log/flintwall-boot.log | tail -12; cat /sys/class/watchdog/watchdog0/state; ps | grep "[/]sbin/watchdog"'
serial_since | grep -E 'flintwall' | cut -c14-130
echo "plain reboot after commit stays on the new version:"
serial_mark "plain reboot after commit"
box reboot
sleep 3
expect_be "$NEW" 90
status
keep_evidence 02-commit

results

#!/bin/sh
# An operator stops at the menu, over serial. On a normal boot nothing should disturb them. On a trial
# the watchdog is running, so the box should reset, then come up normally.
# Run on the Proxmox host, after 00-baseline.sh.
cd "$(dirname "$0")/.." || exit 1
. host/lib.sh
. tests/lib-trial.sh
serial_start

echo "=== normal boot: Escape at the countdown, then wait 150 s at the menu"
fresh_box "menu, normal boot"
serial_mark "reboot to the menu"
box reboot
serial_wait "Booting $OLD in" 60 >/dev/null || fail "no countdown on serial"
serial_send '\033'
sleep 150
[ "$(firmware_starts)" -eq 1 ] && pass "no reset after 150 s at the menu" || fail "box reset under the operator"
if box true 2>/dev/null; then fail "the OS booted, so the menu never held"; else pass "still at the menu: nothing booted"; fi
keep_evidence 10b-menu-normal
echo "Enter on the highlighted entry boots it:"
serial_send '\r'
expect_be "$OLD" 60

echo
echo "=== trial: Escape at the countdown, then wait"
fresh_box "menu, trial"
start_trial copy
serial_wait "Booting $NEW in" 60 >/dev/null || fail "no countdown on serial"
serial_send '\033'
stopped=$(date +%s)
serial_wait 'BdsDxe: starting Boot0007' 120 >/dev/null && pass "reset $(($(date +%s) - stopped)) s after stopping at the menu" || fail "no reset"
wait_root "$OLD" 60
sleep 3
serial_since | grep -q "ALARM: trial of $NEW" && pass "alarm raised on the old version" || fail "no alarm"
keep_evidence 10b-menu-trial
results

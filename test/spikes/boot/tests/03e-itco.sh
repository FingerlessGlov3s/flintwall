#!/bin/sh
# The same questions on the driver the reference box actually uses: iTCO_wdt. A q35 VM has an emulated
# ICH9 TCO timer, so this removes the i6300esb and tests through lpc_ich and iTCO_wdt. It's a model of
# the chipset, not the chipset: firmware and resets differ on real hardware.
# Run on the Proxmox host, after 00-baseline.sh. Puts the i6300esb back at the end.
cd "$(dirname "$0")/.." || exit 1
. host/lib.sh
. tests/lib-trial.sh
serial_start
HEARTBEAT=60
# TCO version 2 resets on the second expiry, so a 60 s heartbeat means up to 120 s
LONG=$((HEARTBEAT * 2 + 80))

# With the blacklist the VM tests use removed from every ZFSBootMenu on the ESP
tco_box() {
	fresh_box "$1"
	cl=$(box '. /etc/flintwall/zbm.conf; echo "$ZBM_CMDLINE"' | sed 's/ module_blacklist=iTCO_wdt//')
	box "mkdir -p /tmp/e; mount -t vfat /dev/sda1 /tmp/e; for f in ZBM/ZFSBOOTMENU.EFI BOOT/BOOTX64.EFI; do fwimage efi-cmdline /tmp/e/EFI/\$f /tmp/e/EFI/\$f.new '$cl'; mv /tmp/e/EFI/\$f.new /tmp/e/EFI/\$f; done; sync; umount /tmp/e"
}
neuter_new() {
	with_new_root "sed -i '1a exit 0' /tmp/be/usr/sbin/fw-trial-check; sed -i '/^start() {/a return 0' /tmp/be/etc/init.d/fw-watchdog"
}
tco_counter() { box 'od -A n -t x2 -j $((0x660)) -N 2 /dev/port' 2>/dev/null; }
expect_stuck() {
	sleep "$1"
	starts=$(firmware_starts)
	if [ "$starts" -eq 1 ]; then pass "still hung after $1 s, nothing reset it"; else fail "firmware started $starts times, expected the box to stay hung"; fi
}

AFTER_ROLLBACK='qm set "$VMID" --delete watchdog >/dev/null'
trap 'qm stop "$VMID" >/dev/null 2>&1; qm set "$VMID" --watchdog model=i6300esb,action=reset >/dev/null 2>&1' EXIT

echo "=== 1: normal boot, then 200 s idle, with the feeder running"
tco_box "tco normal"
box reboot
sleep 3
expect_be "$OLD" 90
serial_mark "idle"
box 'cat /sys/class/watchdog/watchdog0/identity /sys/class/watchdog/watchdog0/state; dmesg | grep -iE "iTCO|lpc_ich" | cut -c1-90; ps | grep "[/]sbin/watchdog"'
[ "$(box cat /sys/class/watchdog/watchdog0/identity)" = iTCO_wdt ] && pass "driving the TCO timer" || fail "wrong watchdog: the i6300esb is still there"
sleep 200
[ "$(firmware_starts)" -eq 0 ] && pass "no reset in 200 s" || fail "reset while being fed"

echo
echo "=== 2: normal boot of an OS that never loads the driver: does ZFSBootMenu's normal path leave the timer stopped?"
tco_box "tco normal, no driver"
neuter_new
box "zpool set bootfs=$NEW zroot"
box reboot
sleep 3
expect_be "$NEW" 90
serial_mark "idle"
echo "counter now: $(tco_counter)"
sleep 10
echo "counter 10 s later: $(tco_counter)"
sleep 190
[ "$(firmware_starts)" -eq 0 ] && pass "no reset in 200 s" || fail "reset, with nothing armed"

echo
echo "=== 3: control: trial with stop_on_reboot left at its default, hang in sysinit. Must stay hung"
tco_box "tco control"
set_new_cmdline "fw.fault=hang-sysinit"
box "ZBM_CMDLINE_OVERRIDE='$cl' TRIAL_KEEP= fw-update trial 1.1.0 copy" >/dev/null
serial_mark "reboot into trial"
box reboot
serial_wait 'fault: hanging in sysinit' 90 >/dev/null || fail "never reached the hang"
serial_since | grep flintwall-zbm | cut -c14-120
expect_stuck "$LONG"
keep_evidence 03e-control
qm reset "$VMID" >/dev/null
expect_be "$OLD" 90

echo
echo "=== 4: trial, hang in sysinit, stop_on_reboot=0"
tco_box "tco hang"
set_new_cmdline "fw.fault=hang-sysinit"
box "ZBM_CMDLINE_OVERRIDE='$cl' fw-update trial 1.1.0 copy" >/dev/null
serial_mark "reboot into trial"
T0=$(date +%s)
box reboot
serial_wait 'fault: hanging in sysinit' 90 >/dev/null || fail "never reached the hang"
hang_at=$(date +%s)
serial_since | grep flintwall-zbm | cut -c14-120
expect_revert $((LONG + 60))
echo "back $(($(date +%s) - hang_at)) s after reaching the hang"
serial_since | grep -E 'BdsDxe: starting|flintwall-zbm|fault:' | cut -c1-110
keep_evidence 03e-hang

echo
echo "=== 5: loading iTCO_wdt with the timer already running, device never opened, then a hang"
tco_box "tco driver only"
set_new_cmdline "fw.fault=driver-only"
box "ZBM_CMDLINE_OVERRIDE='$cl' fw-update trial 1.1.0 copy" >/dev/null
serial_mark "reboot into trial"
box reboot
serial_wait 'driver loaded on trial' 90 >/dev/null || fail "driver not loaded"
expect_stuck "$LONG"
echo "(if still hung: the kernel feeds a running timer by itself until someone opens the device)"
keep_evidence 03e-driver-only
qm reset "$VMID" >/dev/null

echo
echo "=== 6: as 5, with watchdog.handle_boot_enabled=0 on the OS's command line"
tco_box "tco driver only, handle_boot_enabled=0"
set_new_cmdline "fw.fault=driver-only watchdog.handle_boot_enabled=0"
box "ZBM_CMDLINE_OVERRIDE='$cl' fw-update trial 1.1.0 copy" >/dev/null
serial_mark "reboot into trial"
T0=$(date +%s)
box reboot
serial_wait 'driver loaded on trial' 90 >/dev/null || fail "driver not loaded"
expect_revert $((LONG + 60))
keep_evidence 03e-handle-boot

echo
echo "=== 7: healthy trial: commits, and the feeder keeps it alive"
tco_box "tco healthy"
box "ZBM_CMDLINE_OVERRIDE='$cl' fw-update trial 1.1.0 copy" >/dev/null
serial_mark "reboot into trial"
T0=$(date +%s)
box reboot
sleep 3
expect_be "$NEW" 60
sleep 10
status
[ "$(status_get bootfs)" = "$NEW" ] && pass "committed" || fail "not committed"
sleep 200
[ "$(firmware_starts)" -eq 1 ] && pass "no reset in 200 s after commit" || fail "reset after commit"
keep_evidence 03e-healthy
results

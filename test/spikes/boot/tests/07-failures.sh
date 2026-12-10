#!/bin/sh
# Question 7: the failure list. For each, what happens, and whether it recovers with no human action.
# Run on the Proxmox host, after 00-baseline.sh. Panics and hangs in the booted OS are in 03-watchdog.sh.
cd "$(dirname "$0")/.." || exit 1
. host/lib.sh
. tests/lib-trial.sh
serial_start
LONG=240

esp_mount() { box 'mkdir -p /tmp/esp && mount -t vfat /dev/sda1 /tmp/esp'; }
esp_umount() { box 'sync; umount /tmp/esp'; }
echo "=== bad root 1: /sbin/init missing from the boot environment"
fresh_box "no init"
with_new_root 'rm -f /tmp/be/sbin/init'
start_trial copy
expect_revert 120
keep_evidence 07-no-init

echo
echo "=== bad root 2: empty boot environment, no kernel in it. ZFSBootMenu can't boot it"
fresh_box "no kernel"
with_new_root 'rm -rf /tmp/be/boot/*'
start_trial copy
expect_revert "$LONG"
serial_since | grep -iE 'no kernel|boot menu|flintwall-zbm|not|unable' | cut -c14-130 | head -8
keep_evidence 07-no-kernel

echo
echo "=== bad root 3: corrupted initramfs, truncated"
fresh_box "bad initramfs"
with_new_root 'head -c 1000000 /tmp/be/boot/initramfs-lts >/tmp/be/boot/i; mv /tmp/be/boot/i /tmp/be/boot/initramfs-lts'
start_trial copy
expect_revert "$LONG"
keep_evidence 07-bad-initramfs

echo
echo "=== bad root 4: corrupted kernel, truncated"
fresh_box "bad kernel"
with_new_root 'head -c 1000000 /tmp/be/boot/vmlinuz-lts >/tmp/be/boot/v; mv /tmp/be/boot/v /tmp/be/boot/vmlinuz-lts'
start_trial copy
expect_revert "$LONG"
serial_since | grep -iE 'unable|fail|memory|kexec' | cut -c14-130 | head -8
keep_evidence 07-bad-kernel

echo
echo "=== missing dataset 1: the trial's boot environment no longer exists when ZFSBootMenu looks"
fresh_box "BE gone"
box "fw-update trial 1.1.0 copy; zfs destroy -r $NEW; zfs list -H -o name -d1 zroot/ROOT"
serial_mark "reboot into trial of a dataset that isn't there"
T0=$(date +%s)
box reboot
sleep 5
wait_root "$OLD" "$LONG"
echo "back $(($(date +%s) - T0)) s after reboot, firmware started $(firmware_starts) times"
serial_since | grep -iE 'not a ZFS|boot menu|flintwall-zbm' | cut -c14-130 | head -8
keep_evidence 07-be-gone

echo
echo "=== missing dataset 2: no config dataset for the new version"
fresh_box "config gone"
box "zfs destroy zroot/data/config-fw-1.1.0"
start_trial copy
expect_revert "$LONG"
box 'tail -14 /var/log/flintwall-boot.log'
keep_evidence 07-config-gone

echo
echo "=== missing dataset 3: a shared dataset gone. Every version needs it, so it also hurts the old one"
fresh_box "shared dataset gone"
box "zfs umount -f zroot/data/metrics; zfs destroy zroot/data/metrics"
start_trial copy
expect_revert "$LONG"
status
keep_evidence 07-shared-gone

echo
echo "=== config failing the health check: schema that this version can't read"
fresh_box "bad config"
box "mkdir -p /tmp/c; mount -t zfs -o zfsutil zroot/data/config-fw-1.1.0 /tmp/c; echo schema=999 >/tmp/c/flintwall.conf; umount /tmp/c"
start_trial copy
expect_revert "$LONG"
box 'tail -12 /var/log/flintwall-boot.log; cat /config/flintwall.conf'
keep_evidence 07-bad-config

echo
echo "=== firmware: TRIAL.EFI truncated, so firmware can't load it"
fresh_box "bad trial EFI"
box "fw-update trial 1.1.0 copy"
esp_mount
box 'head -c 1000 /tmp/esp/EFI/ZBM/TRIAL.EFI >/tmp/esp/EFI/ZBM/t; mv /tmp/esp/EFI/ZBM/t /tmp/esp/EFI/ZBM/TRIAL.EFI'
esp_umount
serial_mark "reboot into a broken trial EFI"
T0=$(date +%s)
box reboot
sleep 5
wait_root "$OLD" "$LONG"
echo "back $(($(date +%s) - T0)) s after reboot, firmware started $(firmware_starts) times"
serial_since | grep -E 'BdsDxe|Error|error' | cut -c14-140 | head
keep_evidence 07-bad-trial-efi

echo
echo "=== hang before the watchdog is armed: ZFSBootMenu's own kernel stuck before its hook, no timer running"
fresh_box "hang before arming"
cl=$(box '. /etc/flintwall/zbm.conf; echo "$ZBM_CMDLINE"')
box "ZBM_CMDLINE_OVERRIDE='$cl rdinit=/bin/sh' fw-update trial 1.1.0 copy"
serial_mark "reboot into a stuck ZFSBootMenu"
T0=$(date +%s)
box reboot
sleep 150
if box true 2>/dev/null; then fail "box came back, expected it to stay stuck"; else pass "stuck after 150 s, no timer was armed"; fi
echo "firmware started $(firmware_starts) times"
keep_evidence 07-hang-before-arm
echo "power cycle, as an operator would:"
serial_mark "qm reset"
qm reset "$VMID"
expect_be "$OLD" 90
echo "after a power cycle, the failed trial is noticed:"
sleep 3
box "zfs get -H -o value org.flintwall:trial $NEW"

echo
echo "=== ZFSBootMenu's own kernel panics before its hook. Our build has panic=10. Upstream's release has none"
fresh_box "ZFSBootMenu kernel panic"
box "ZBM_CMDLINE_OVERRIDE='$cl rdinit=/nonexistent init=/nonexistent' fw-update trial 1.1.0 copy"
serial_mark "reboot into a panicking ZFSBootMenu"
T0=$(date +%s)
box reboot
sleep 90
if box true 2>/dev/null; then echo "came back on: $(status_get root)"; else echo "still down after 90 s"; fi
serial_since | grep -E 'Kernel panic|Rebooting in|flintwall-zbm' | cut -c14-120 | head -5
keep_evidence 07-zbm-panic
qm reset "$VMID"

echo
echo "=== closing the gap? The old OS arms the watchdog itself and reboots without stopping it, into a stuck ZFSBootMenu"
fresh_box "arm before reboot"
box "zfs set 'org.zfsbootmenu:commandline=$BE_CMDLINE watchdog.stop_on_reboot=0' $OLD"
box reboot
sleep 3
expect_be "$OLD" 90
box "cat /sys/module/watchdog/parameters/stop_on_reboot; ZBM_CMDLINE_OVERRIDE='$cl rdinit=/bin/sh' fw-update trial 1.1.0 copy"
serial_mark "reboot with the timer running"
# kill -9: no magic close, so the timer keeps running. reboot -f: straight to the kernel.
box 'kill -9 $(cat /run/fw-watchdog.pid); cat /sys/class/watchdog/watchdog0/state; (sleep 1; reboot -f) >/dev/null 2>&1 &'
sleep 150
echo "firmware started $(firmware_starts) times in 150 s. One means the reset stopped the timer."
if [ "$(firmware_starts)" -gt 1 ]; then echo "the timer survived the reset"; else echo "the timer did not survive the reset, on this virtual device"; fi
keep_evidence 07-arm-before-reboot
qm reset "$VMID"

results

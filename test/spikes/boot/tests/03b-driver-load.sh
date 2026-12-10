#!/bin/sh
# What does loading the watchdog driver do to a timer armed earlier? The box stays up and reachable,
# so this watches the device's registers rather than guessing.
# Run on the Proxmox host, after 00-baseline.sh.
cd "$(dirname "$0")/.." || exit 1
. host/lib.sh
. tests/lib-trial.sh
serial_start

# The trial version does nothing about the watchdog at all, except load the driver when told to
neuter_new() {
	with_new_root "sed -i '1a exit 0' /tmp/be/usr/sbin/fw-trial-check; sed -i '/^start() {/a return 0' /tmp/be/etc/init.d/fw-watchdog"
}

watch_until_reset() { # watch_until_reset <seconds>
	start=$(date +%s)
	while [ $(($(date +%s) - start)) -lt "$1" ]; do
		out=$(box 'p=$(grep -l 0x25ab /sys/bus/pci/devices/*/device | head -1); p=${p%/device}; printf "lock_reg=%s driver=%s state=%s\n" "$(od -A n -t x1 -j 104 -N 1 "$p/config")" "$(basename "$(readlink "$p/driver" 2>/dev/null)")" "$(cat /sys/class/watchdog/watchdog0/state 2>/dev/null)"' 2>/dev/null) || {
			echo "lost the box $(($(date +%s) - T0)) s after arming point"
			return 0
		}
		echo "$(($(date +%s) - T0)) s: $out"
		sleep 10
	done
	echo "no reset in $1 s"
}

echo "=== 1: armed in ZFSBootMenu, driver never loaded in the OS"
fresh_box "no driver"
neuter_new
start_trial copy
sleep 3
expect_be "$NEW" 60
watch_until_reset 120
serial_since | grep -E 'BdsDxe: starting|flintwall-zbm' | cut -c1-110
keep_evidence 03b-no-driver

echo
echo "=== 2: armed in ZFSBootMenu, driver loaded with no device open, seconds after kexec"
fresh_box "driver loaded"
neuter_new
start_trial copy
sleep 3
expect_be "$NEW" 60
box 'modprobe --ignore-install i6300esb heartbeat=60; dmesg | grep -i i6300 | cut -c1-90; od -A n -t x1 -j 104 -N 1 $(dirname $(grep -l 0x25ab /sys/bus/pci/devices/*/device | head -1))/config'
watch_until_reset 200
serial_since | grep -E 'BdsDxe: starting|flintwall-zbm' | cut -c1-110
keep_evidence 03b-driver-loaded
echo
echo "=== 3: as 2, then opened and closed once by hand, 30 s later, to measure the timer from that moment"
fresh_box "driver then poke"
neuter_new
start_trial copy
sleep 3
expect_be "$NEW" 60
box 'modprobe --ignore-install i6300esb heartbeat=60'
sleep 30
T0=$(date +%s)
box 'printf "\0" >/dev/watchdog; cat /sys/class/watchdog/watchdog0/state'
watch_until_reset 90
keep_evidence 03b-driver-poke
qm reset "$VMID" >/dev/null 2>&1
results

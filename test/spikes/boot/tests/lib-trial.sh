# Helpers for trial boot tests. Sourced after host/lib.sh.
OLD=zroot/ROOT/fw-1.0.0
NEW=zroot/ROOT/fw-1.1.0
BE_CMDLINE="console=tty0 console=ttyS0,115200 panic=10 zfs.zfs_arc_max=490733568 init_on_free=1"
mkdir -p "$WORK/evidence"

# wait_root <dataset> <seconds>: the box may be up on the wrong version for a while before it resets,
# so unlike expect_be this keeps looking.
wait_root() {
	_start=$(date +%s)
	while [ $(($(date +%s) - _start)) -lt "$2" ]; do
		if [ "$(status_get root 2>/dev/null)" = "$1" ]; then
			pass "running $1"
			return 0
		fi
		sleep 2
	done
	fail "not running $1 after $2 s, on: $(status_get root 2>/dev/null)"
	return 1
}

# Back to: 1.0.0 running and default, 1.1.0 installed and untried
fresh_box() {
	qm stop "$VMID" >/dev/null 2>&1
	while qm status "$VMID" | grep -q running; do sleep 0.5; done
	qm rollback "$VMID" base2 >/dev/null 2>&1
	sleep 1
	# Rollback restores the VM's config too, so anything a test changes there goes here
	if [ -n "${AFTER_ROLLBACK:-}" ]; then eval "$AFTER_ROLLBACK"; fi
	serial_mark "$1"
	qm start "$VMID" >/dev/null
	if ! expect_be "$OLD" 120 >/dev/null; then
		fail "box did not come up from base2"
		results
	fi
}

# Kernel arguments for the trial version only. fw.fault= picks the failure.
set_new_cmdline() { box "zfs set 'org.zfsbootmenu:commandline=$BE_CMDLINE $*' $NEW"; }

# Writes to the trial's root, then puts readonly back
with_new_root() {
	box "zfs set readonly=off $NEW; mkdir -p /tmp/be; mount -t zfs -o zfsutil $NEW /tmp/be; $1; umount /tmp/be; zfs set readonly=on $NEW"
}

# Makes the trial's initramfs hang instead of running Alpine's init. The kernel unpacks concatenated
# archives, with later files replacing earlier ones, if each starts on a 4-byte boundary.
hang_new_initramfs() {
	with_new_root 'f=/tmp/be/boot/initramfs-lts; mkdir -p /tmp/h
		cat >/tmp/h/init <<"INIT"
#!/bin/busybox sh
echo "flintwall: fault: hanging in the initramfs" >/dev/console
while :; do /bin/busybox sleep 3600; done
INIT
		chmod +x /tmp/h/init
		size=$(stat -c %s $f)
		head -c $(( (4 - size % 4) % 4 )) /dev/zero >>$f
		(cd /tmp/h && echo init | cpio -o -H newc 2>/dev/null) >>$f'
}

# How many times firmware has started something since the mark. More than one means it reset.
firmware_starts() { serial_since | grep -c 'BdsDxe: starting'; }

# Reboots into the trial and starts the clock
start_trial() {
	mode=${1:-copy}
	box "fw-update trial 1.1.0 $mode" || fail "could not arm the trial"
	box "efibootmgr | grep -E 'BootNext|BootOrder'"
	serial_mark "reboot into trial"
	T0=$(date +%s)
	box "reboot"
	sleep 5 # So nothing sees the old system still shutting down
}

# expect_revert <seconds>: the whole point. No human action: this only watches.
expect_revert() {
	if wait_root "$OLD" "$1"; then
		took=$(($(date +%s) - T0))
		echo "back on the old version $took s after reboot, firmware started $(firmware_starts) times"
		[ "$(status_get bootfs)" = "$OLD" ] && pass "bootfs is still the old version" || fail "bootfs moved"
		state=$(box "sleep 2; zfs get -H -o value org.flintwall:trial $NEW")
		[ "$state" = failed ] && pass "trial marked failed" || fail "trial state is '$state'"
		sleep 2
		serial_since | grep -q "ALARM: trial of $NEW" && pass "alarm raised" || fail "no alarm"
	fi
}

# Keeps the serial log for this case, trimmed to what a person would read
keep_evidence() {
	serial_since | grep -aE -v '^[0-9:.]+ \[ +[0-9]+\.[0-9]+\] ' \
		| cut -c1-180 >"$WORK/evidence/$1.log"
	serial_since | grep -aE '^[0-9:.]+ \[ +[0-9]+\.[0-9]+\] .*(Kernel panic|Rebooting in|Command line|i6300|iTCO|watchdog|ockdown|not syncing)' \
		| cut -c1-180 >>"$WORK/evidence/$1.log"
}

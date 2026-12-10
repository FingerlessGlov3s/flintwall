#!/bin/bash
# ZFSBootMenu hook, run before its pool import. Two things every stage needs early.
#
# The watchdog: load the driver this box needs, and take the timer over, so an operator can sit at this
# menu for an hour, and a slow import is safe. A driver may not see that the firmware left a timer
# running, and then the kernel won't feed it, whatever handle_boot_enabled says: the kernel in this
# image, older than the OS's, doesn't on the reference box. So this feeds it, from a small background
# loop. An opened timer stops at a normal boot's kexec, and the OS opens it again.
#
# On a trial, one with zbm.prefer= on the command line, it's armed and left: it runs through kexec only
# if this kernel has watchdog.stop_on_reboot=0, which only a trial's EFI has. Its length comes from
# <driver>.heartbeat= or .timeout= on the same command line.
#
# The pool: import ours by its GUID, so that another pool called zroot on a second disk can't get in
# the way. ZFSBootMenu's own import step then has nothing to do for this one.

say() {
	echo "flintwall-zbm: $*"
	echo "flintwall-zbm: $*" >/dev/kmsg
}

cmdline_value() {
	local arg
	for arg in $(cat /proc/cmdline); do
		case "$arg" in
		"$1="*) echo "${arg#*=}" ;;
		esac
	done
}

# The same bytes as fw-platform and the OS. See A-78.
board_id() {
	local f
	for f in board_vendor board_name board_serial product_uuid; do
		cat "/sys/class/dmi/id/$f" 2>/dev/null
		echo '|'
	done | sha256sum | cut -c1-16
}

timers() { ls /sys/class/watchdog 2>/dev/null; }

probe() {
	local m
	# Whatever matches this hardware's IDs. Twice, as lpc_ich or i2c_i801 makes iTCO_wdt's device.
	for _ in 1 2; do
		find /sys/devices -name modalias -type f -exec cat {} + 2>/dev/null | sort -u | xargs modprobe -qab 2>/dev/null
		sleep 0.2
	done
	for m in it87_wdt w83627hf_wdt f71808e_wdt; do
		modprobe -q "$m" 2>/dev/null
	done
	if [ -e /sys/firmware/dmi/entries/38-0 ]; then
		modprobe -q ipmi_si 2>/dev/null
		modprobe -q ipmi_watchdog 2>/dev/null
	fi
}

record=$(cmdline_value flintwall.watchdog)
driver=
if [ -n "$record" ]; then
	if [ "${record#*@}" = "$(board_id)" ]; then
		driver=${record%@*}
		modprobe -q "$driver" 2>/dev/null
		sleep 0.2
		if [ -z "$(timers)" ]; then
			say "the recorded watchdog, $driver, found no chip, so this boot probes for one"
			driver=
		fi
	else
		say "the recorded watchdog, $record, is for another board, so it's ignored"
	fi
fi
[ -n "$driver" ] || probe

for _ in 1 2 3 4 5; do
	[ -n "$(timers)" ] && break
	sleep 0.2
done
if [ -z "$(timers)" ]; then
	say "no watchdog found"
fi

for w in $(timers); do
	id=$(cat "/sys/class/watchdog/$w/identity" 2>/dev/null)
	if grep -q 'zbm\.prefer=' /proc/cmdline; then
		# Writing opens, feeds and closes. Without the magic character the close doesn't stop the timer.
		printf '\0' >"/dev/$w"
		say "watchdog armed: $id, timeout $(cat "/sys/class/watchdog/$w/timeout") s, stop_on_reboot $(cat /sys/module/watchdog/parameters/stop_on_reboot)"
	else
		# The descriptor stays open, so nothing logs that the timer wasn't stopped at each feed.
		setsid bash -c "exec 9>/dev/$w 2>/dev/null || exit 0; while :; do printf '\\0' >&9; sleep 10; done" </dev/null >/dev/null 2>&1 &
		sleep 0.1
		say "watchdog: $id, $(cat "/sys/class/watchdog/$w/state"), timeout $(cat "/sys/class/watchdog/$w/timeout") s, fed until kexec"
	fi
done

guid=$(cmdline_value flintwall.pool)
if [ -n "$guid" ]; then
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		zpool list -H -o guid 2>/dev/null | grep -qx "$guid" && break
		out=$(zpool import -N -o cachefile=none -o readonly=on "$guid" 2>&1) && break
		sleep 1
	done
	zpool list -H -o guid 2>/dev/null | grep -qx "$guid" || say "couldn't import pool $guid: $out"
fi

#!/bin/bash
# ZFSBootMenu hook: arms the hardware watchdog on a trial boot, and only on a trial boot. On a normal
# boot an operator may sit at this menu for an hour, and a running watchdog would reset the box under
# them. A trial boot is one with zbm.prefer= on the kernel command line.
#
# The timer keeps running through kexec only if this kernel has watchdog.stop_on_reboot=0, which only
# a trial's EFI has. Its length comes from <driver>.heartbeat= on the same command line.

grep -q 'zbm\.prefer=' /proc/cmdline || exit 0

for m in lpc_ich i2c_i801 i6300esb iTCO_wdt; do
	modprobe "$m" 2>/dev/null
done

for _ in 1 2 3 4 5 6 7 8 9 10; do
	[ -e /dev/watchdog ] && break
	sleep 0.5
done

if [ ! -e /dev/watchdog ]; then
	echo "flintwall-zbm: no watchdog device, trial runs unprotected" >/dev/kmsg
	exit 0
fi

# Writing opens, feeds and closes. Without the magic character the close doesn't stop the timer.
printf '\0' >/dev/watchdog
msg="flintwall-zbm: watchdog armed: $(cat /sys/class/watchdog/watchdog0/identity), timeout $(cat /sys/class/watchdog/watchdog0/timeout) s, stop_on_reboot $(cat /sys/module/watchdog/parameters/stop_on_reboot)"
echo "$msg"
echo "$msg" >/dev/kmsg

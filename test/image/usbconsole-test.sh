#!/bin/sh
# Tests for A-3053 as amended by A-3068: the image carries the USB serial core and the common adapter
# drivers as core modules, loaded before the seal on every boot, whatever the kernel's command line says.
#   sh test/image/usbconsole-test.sh
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
fails=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }

# The allowlist: each driver is core, and in load order (usbserial first)
awk '$1 !~ /^#/ && $2 == "core" { print $1 }' "$here/image/modules.allow" >/tmp/usbc-core.$$
for m in usbserial ftdi_sio pl2303 cp210x ch341; do
	grep -qx "$m" /tmp/usbc-core.$$ && ok "$m is core" || bad "$m is core"
done
# A-3290: ttyACM is a console port again, so its driver is core
grep -qx cdc_acm /tmp/usbc-core.$$ && ok "cdc_acm is core: a ttyACM console works" || bad "cdc_acm is core: a ttyACM console works"
# The login waits for a ttyACM port as for a ttyUSB one, and securetty lists it; a name outside both is not waited for (control)
# Run the script's own wait, not read its text. The case that waits for a port is cut out of start()
# and run with sleep counted: a port that is not there is waited for ten times when it is a ttyUSB or a ttyACM one,
# and not at all when it is a ttyS one or a name outside both (controls).
sed -n '/^[[:space:]]*case "\$dev" in/,/^[[:space:]]*esac/p' "$here/image/overlay/etc/init.d/fw-consoles" >/tmp/usbc-case.$$
slept() { # slept <device>: how many times the case sleeps for a device that is not there
	dev=$1 slept_n=0
	sleep() { slept_n=$((slept_n + 1)); }
	eval "$(cat /tmp/usbc-case.$$)"
	echo "$slept_n"
}
[ -s /tmp/usbc-case.$$ ] && ok "the wait for a USB port is found in fw-consoles" || bad "the wait for a USB port is found in fw-consoles"
[ "$(slept ttyACM7)" = 10 ] && ok "fw-consoles waits for a ttyACM port that is not there" || bad "fw-consoles waits for a ttyACM port that is not there"
[ "$(slept ttyUSB7)" = 10 ] && ok "fw-consoles waits for a ttyUSB port that is not there (control)" || bad "fw-consoles waits for a ttyUSB port that is not there (control)"
[ "$(slept ttyS7)" = 0 ] && ok "fw-consoles does not wait for a ttyS port (control)" || bad "fw-consoles does not wait for a ttyS port (control)"
[ "$(slept ttyACM)" = 0 ] && ok "fw-consoles does not wait for a name with no number (control)" || bad "fw-consoles does not wait for a name with no number (control)"
rm -f /tmp/usbc-case.$$
grep -qx ttyACM0 "$here/image/overlay/etc/securetty" && ok "securetty lists ttyACM0" || bad "securetty lists ttyACM0"
grep -qx ttyUSB0 "$here/image/overlay/etc/securetty" && ok "securetty still lists ttyUSB0 (control)" || bad "securetty still lists ttyUSB0 (control)"
grep -qx ttyACM9 "$here/image/overlay/etc/securetty" && bad "securetty lists only ttyACM0 to 3 (control)" || ok "securetty lists only ttyACM0 to 3 (control)"
[ "$(grep -n -x usbserial /tmp/usbc-core.$$ | cut -d: -f1)" -lt "$(grep -n -x ftdi_sio /tmp/usbc-core.$$ | cut -d: -f1)" ] && ok "usbserial is listed before its drivers" || bad "usbserial is listed before its drivers"
rm -f /tmp/usbc-core.$$
# Controls: a module outside the list is not core, and the old mark and the command line's test are gone
awk '$1 !~ /^#/ && $1 == "isofs" && $2 == "core" { f = 1 } END { exit f }' "$here/image/modules.allow" && ok "isofs is not core (control)" || bad "isofs is not core (control)"
grep -v '^#' "$here/image/modules.allow" | grep -q usbconsole && bad "no module carries the usbconsole mark" || ok "no module carries the usbconsole mark"
grep -q usbconsole "$here/image/build/build-rootfs.sh" "$here/image/overlay/etc/init.d/fw-modules" && bad "nothing in the build or boot reads a usbconsole list" || ok "nothing in the build or boot reads a usbconsole list"
grep -q usb_console_named "$here/image/overlay/etc/init.d/fw-modules" && bad "fw-modules does not look at the command line for these" || ok "fw-modules does not look at the command line for these"
# The core list is what fw-modules loads on every boot
grep -q '/etc/flintwall/modules.core' "$here/image/overlay/etc/init.d/fw-modules" && ok "fw-modules loads the core list" || bad "fw-modules loads the core list"

echo "$fails failed"
[ "$fails" = 0 ]

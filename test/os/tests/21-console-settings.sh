#!/bin/sh
# The console and boot menu settings (A-2430). /system/console's serial port settings, display, primary,
# boot menu and its wait are written by the core, through fw-platform, to the OS's command line (a ZFS
# property) and to the boot menu's own file on the boot partition, and read back from there. Each is
# checked three ways: what the files hold, what the status says is waiting for a reboot, and what the
# next boot really did (the kernel's command line, the port, the login, the menu on the serial line).
# Controls sit beside each: a commit that changes something else writes nothing, and the settings put
# back give the original lines byte for byte. IPv6 plays no part in a console.
#
# Only for the lab's VM: it reinstalls that VM and reboots it several times. T-CONSOLE-2.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
[ -z "${REAL_BOX:-}" ] || {
	echo "this test is for the lab's VM, not a real box"
	exit 2
}
serial_start

PW=$(test_password)
PASS_HASH=$(test_password_hash)
export PASS_HASH
NAME=fw-test
LABEL=console-settings install_and_boot || results

PROP='zfs get -H -o value org.zfsbootmenu:commandline zroot/ROOT'
# The boot menu's two files, read under the lock every mount of a boot partition takes, as test 05 does.
menus() {
	box 'mkdir -p /tmp/e; flock /run/flintwall/esp.lock sh -c "mount -t vfat -o ro,iocharset=iso8859-1 /dev/sda1 /tmp/e; for f in EFI/BOOT/BOOTX64.EFI EFI/ZBM/ZFSBOOTMENU.EFI; do fw-platform efi-cmdline get /tmp/e/\$f; done; umount /tmp/e"'
}
menu_hashes() {
	box 'mkdir -p /tmp/e; flock /run/flintwall/esp.lock sh -c "mount -t vfat -o ro,iocharset=iso8859-1 /dev/sda1 /tmp/e; sha256sum /tmp/e/EFI/BOOT/BOOTX64.EFI /tmp/e/EFI/ZBM/ZFSBOOTMENU.EFI; umount /tmp/e"'
}
# commit "<message>" <command>...: each command is a line of the CLI.
commit() {
	_msg=$1
	shift
	_in=""
	for _c in "$@"; do _in="$_in '$_c'"; done
	box "printf '%s\n' $_in '/commit message=\"$_msg\"${ACK:+ acknowledge=$ACK}' | flint 2>&1"
}
st() { box 'flint status /system/console 2>&1'; }
# status_has <label> <field> <value>: the status line for a field, with that value on it.
status_has() { echo "$(st)" | grep -aE "$2[^a-zA-Z0-9-]+.*$3" >/dev/null && pass "$1" || fail "$1: no '$2' with '$3' in: $(st | grep -a "$2")"; }

# status_list_has <label> <field> <value>: a list field of the status (its elements are on the lines after the name), with that value in an element.
status_list_has() {
	_l=$(st | sed -n "/\"$2\": *\[/,/\]/p")
	echo "$_l" | grep -aE "$3" >/dev/null && pass "$1" || fail "$1: no '$3' in the list '$2': $_l"
}

ORIG_PROP=$(box "$PROP")
ORIG_MENUS=$(menus)
ORIG_HASH=$(menu_hashes)
echo "$ORIG_PROP"
echo "$ORIG_MENUS"
note "as installed: the status reads back what the files hold, and nothing is waiting"
check_has "the property has the installed consoles" "console=tty0 console=ttyS0,115200n8" "$ORIG_PROP"
check_has "the boot menu has them, and its wait" "console=tty0 console=ttyS0,115200n8 zbm.timeout=5" "$ORIG_MENUS"
status_has "the status's consoles are the property's" next-boot-consoles "console=tty0 console=ttyS0,115200n8"
status_has "no reboot is waiting" reboot-pending "no"
check "control: the kernel started with the same consoles" "console=tty0 console=ttyS0,115200n8" "$(box "grep -o 'console=[^ ]*' /proc/cmdline | tr '\n' ' ' | sed 's/ \$//'")"

note "a commit that changes something else writes neither the property nor a boot partition"
commit "test: sysrq only" '/system/console set sysrq=all' >/dev/null
sleep 2
check "the property is as it was" "$ORIG_PROP" "$(box "$PROP")"
check "and the boot menu's files, byte for byte" "$ORIG_HASH" "$(menu_hashes)"
commit "test: sysrq back" '/system/console set sysrq=safe' >/dev/null

note "the serial settings, the wait and the stop bits are written, and wait for the reboot"
out=$(commit "test: console line" '/system/console set serial-speed=38400 serial-parity=even serial-data-bits=7 serial-stop-bits=2 boot-menu-timeout=7')
echo "$out" | tail -3
prop=$(box "$PROP")
check_has "the property has the new serial console, in the kernel's spelling" "console=tty0 console=ttyS0,38400e7" "$prop"
check_has "and the stop bits, which the kernel's console doesn't take" "flintwall.stopbits=2" "$prop"
check_has "and the rest of the line is as it was: the log level, the ARC cap, the pool" "loglevel=4" "$prop"
check "the line's other words are exactly the installed ones" "$(echo "$ORIG_PROP" | tr ' ' '\n' | grep -v '^console=' | sort | tr '\n' ' ')" "$(echo "$prop" | tr ' ' '\n' | grep -v '^console=\|^flintwall.stopbits=' | sort | tr '\n' ' ')"
menus_now=$(menus)
echo "$menus_now"
check "the boot menu's two files have the new serial console and wait" 2 "$(echo "$menus_now" | grep -c 'console=tty0 console=ttyS0,38400e7 .*zbm.timeout=7')"
check_hasnt "control: neither file says the old wait" "zbm.timeout=5" "$menus_now"
check_hasnt "the boot menu's line has no stop bits: the kernel ignores the word, and the menu has no use for it" "stopbits" "$menus_now"
check "nothing running changed: the port is still at the old speed" 115200 "$(box 'stty -F /dev/ttyS0 speed')"
status_has "the status says what is waiting" next-boot-consoles "console=ttyS0,38400e7"
status_has "and the stop bits" next-boot-stop-bits "2"
status_has "and that a reboot is waiting" reboot-pending "yes"
check "control: the kernel's own command line is unchanged until then" "$(echo "$ORIG_PROP" | grep -o 'console=[^ ]*' | tr '\n' ' ')" "$(box "grep -o 'console=[^ ]*' /proc/cmdline | tr '\n' ' '")"

note "the reboot: the kernel, the port, the login and the boot menu take it"
reboot_box "console line"
serial_wait 'Booting zroot/ROOT|ZFSBootMenu|seconds' 40 >/dev/null || true
wait_ssh 120 || fail "no SSH after the console change"
wait_settled
check_has "the kernel started with the new consoles" "console=tty0 console=ttyS0,38400e7" "$(box cat /proc/cmdline)"
check_has "and the stop bits on its line" "flintwall.stopbits=2" "$(box cat /proc/cmdline)"
check "the port is at the new speed" 38400 "$(box 'stty -F /dev/ttyS0 speed')"
check_has "the login on serial is at the new speed, with the line settings" "38400 ttyS0 e7" "$(box "ps -o args | grep '[g]etty-loop '")"
stty_a=$(box 'stty -F /dev/ttyS0 -a')
check_has "even parity" "parenb -parodd" "$stty_a"
check_has "7 data bits" "cs7" "$stty_a"
check_has "2 stop bits" "cstopb" "$stty_a"
check "control: the display's login has none of these" 1 "$(box "ps -o args | grep -cE '[g]etty-loop 38400 tty1( -)?$'")"
status_has "the reboot is no longer waiting" reboot-pending "no"
if serial_since | grep -aEq 'Booting zroot/ROOT/fw-[^ ]* in 0?7 s'; then pass "the boot menu on serial counted from 7"; else fail "the boot menu on serial didn't count from 7: $(serial_since | grep -a 'Booting zroot' | head -2)"; fi

note "the boot menu off: the default boots at once, with no menu on serial"
check_has "control: with no acknowledgement the commit stops at the warning" "W-CONSOLE-2" "$(commit "test: menu off, unacknowledged" '/system/console set boot-menu=no')"
check_hasnt "and nothing was written: no zbm.skip" "zbm.skip" "$(menus)"
ACK=W-CONSOLE-2 commit "test: menu off" '/system/console set boot-menu=no' >/dev/null
# ZFSBootMenu 3.1.0 takes a given zbm.timeout before zbm.skip (it counted down from 7 with both on the line),
# so a skipped menu's line must say zbm.timeout=0; the wait it will have again is kept in a word of ours.
check "both files have zbm.skip and zbm.timeout=0, and keep the wait aside" 2 "$(menus | grep -c 'zbm.timeout=0 .*flintwall.menuwait=7 .*zbm.skip')"
check_hasnt "control: neither file still says the wait in zbm.timeout" "zbm.timeout=7" "$(menus)"
status_list_has "the status says the menu is not shown, with the wait it keeps" next-boot-menu "not shown"
status_list_has "control: the status's list has an element per boot menu file" next-boot-menu "ZFSBOOTMENU.EFI: not shown"
reboot_box "menu off"
wait_ssh 120 || fail "no SSH with the boot menu off"
wait_settled
check_has "control: the serial capture is of this boot (the firmware loaded the boot menu)" "ZFSBOOTMENU.EFI" "$(serial_since)"
check_hasnt "no countdown on serial: the menu wasn't shown" "Booting zroot/ROOT" "$(serial_since)"
check_has "control: the box booted, on the new consoles" "console=ttyS0,38400e7" "$(box cat /proc/cmdline)"

note "hardware flow control, and the display as the primary, are written and read back (not rebooted into)"
commit "test: flow and primary" '/system/console set boot-menu=yes serial-flow-control=hardware primary=display' >/dev/null
check_has "the property has the r, and the display last" "console=ttyS0,38400e7r console=tty0" "$(box "$PROP")"
check "and both boot menu files" 2 "$(menus | grep -c 'console=ttyS0,38400e7r console=tty0 .*zbm.timeout=7')"
check_hasnt "and zbm.skip is gone, the menu being back" "zbm.skip" "$(menus)"

note "everything back as installed: the lines are the original ones, byte for byte"
commit "test: back" '/system/console set serial-speed=115200 serial-parity=none serial-data-bits=8 serial-stop-bits=1 serial-flow-control=none boot-menu-timeout=5 primary=serial' >/dev/null
check "the property" "$ORIG_PROP" "$(box "$PROP")"
check "the boot menu's lines" "$ORIG_MENUS" "$(menus)"
reboot_box "console back"
wait_ssh 120 || fail "no SSH after putting the consoles back"
wait_settled
check "the port is at the original speed" 115200 "$(box 'stty -F /dev/ttyS0 speed')"
check "two logins again" 2 "$(box "ps -o args | grep -c '[g]etty-loop '")"
status_has "nothing is waiting" reboot-pending "no"

note "a wait of -1: the menu waits for a key for ever (A-3052)"
check_has "a wait below -1 is refused, naming the range" "600" "$(commit "test: wait -2" '/system/console set boot-menu-timeout=-2')"
check_hasnt "and nothing was written for it" "zbm.timeout=-2" "$(menus)"
commit "test: wait -1" '/system/console set boot-menu-timeout=-1' >/dev/null
check "both boot menu files say zbm.timeout=-1" 2 "$(menus | grep -c 'zbm.timeout=-1')"
status_list_has "the status says the menu waits for a key for ever" next-boot-menu "waits for a key for ever"
reboot_box "wait of -1"
sleep 5
# With a wait of 7 or 5 the box would be up by now, and the menu would have counted down.
serial_wait 'ZFSBOOTMENU.EFI' 40 >/dev/null || fail "the boot menu did not start"
sleep 60
if box 'true' >/dev/null 2>&1 && [ "$(boot_id)" != "$REBOOT_FROM" ]; then fail "the box booted by itself in 65 s with a wait of -1"; else pass "no boot in 65 s: the menu is waiting for a key"; fi
check_hasnt "and no countdown on serial" "Booting zroot/ROOT" "$(serial_since)"
serial_mark "a key at the menu"
serial_send '\r'
wait_ssh 120 && pass "a key boots it" || fail "no SSH after a key at the menu"
wait_settled
check_has "control: the box booted from the menu with the settings it had" "console=tty0 console=ttyS0,115200n8" "$(box cat /proc/cmdline)"
check_has "and the config still says -1" '"boot-menu-timeout": -1' "$(box 'flint get /system/console 2>&1')"
commit "test: wait back" '/system/console set boot-menu-timeout=5' >/dev/null
check "control: with the wait put back the property is the installed one, byte for byte" "$ORIG_PROP" "$(box "$PROP")"
check "and the boot menu's lines" "$ORIG_MENUS" "$(menus)"

note "refusals: a speed the login can't use and a display name as a port are refused at the field, and change nothing"
before=$(box "$PROP")
check_has "tty1 is not a serial port" "serial device" "$(commit "test: bad port" '/system/console set serial-port=tty1')"
check_hasnt "control: ttyS0 is not refused" "serial device" "$(commit "test: good port" '/system/console set serial-port=ttyS0')"
check "the property is the same after both" "$before" "$(box "$PROP")"

note "an install with other consoles keeps them when the core takes over (the first config)"
base_answer >"$WORK/answer.conf"
sed -i 's/^serial=.*/serial=ttyS0,38400n8/' "$WORK/answer.conf"
echo "boot-menu-timeout=9" >>"$WORK/answer.conf"
install_box "$WORK/answer.conf" "console-settings: other consoles" || results
to_real_boot_order
cold_boot "first boot, other consoles"
first_boot_root 150 || fail "no SSH after the install with other consoles"
wait_settled
check_has "the kernel has the installed speed" "console=ttyS0,38400n8" "$(box cat /proc/cmdline)"
st1=$(box 'flint get /system/console 2>&1')
check_has "the first config carried the speed" "38400" "$st1"
check_has "and the wait" "9" "$st1"
status_has "so nothing is waiting" reboot-pending "no"
H0=$(menu_hashes)
P0=$(box "$PROP")
commit "test: unrelated" '/system/console set sysrq=all' >/dev/null
sleep 2
check "a commit of something else leaves the property and the boot partitions as the install made them" "$P0
$H0" "$(box "$PROP")
$(menu_hashes)"

results

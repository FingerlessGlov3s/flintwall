#!/bin/sh
# On a machine with no serial port at all (A-3870, R8-PLATFORM-LAB-1): the box VM's serial port is taken
# away, and the box is installed from an answer that names ttyS0 as its serial console and the serial console as
# primary, as every answer of these tests does. The installer cannot ask the machine for a port that is not there, so
# what it writes is the answer's; what the box does with it is read after the first boot, from the kernel's own
# truth: /sys/class/tty has no ttyS0 with a UART (type 0, or no node), the boot menu's line (the property the
# menu reads) has no console=ttyS0 and has console=tty0, and the box booted, answers SSH on IPv4 and IPv6, and does
# not call the missing port a console it has. Control: the OS's own line keeps the name (a port that appears is
# used), and the same answer on a VM with its serial port restored puts ttyS0 on the menu's line. The serial port is
# put back at the end. There is no serial log here, as there is no serial port: the install is waited for by its
# power-off, and the first boot by SSH.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
need_checks 14
BOX6=${BOX6:-2001:db8:90::11}
HOST6=${HOST6:-2001:db8:90::1}
ip -6 addr replace "$HOST6/64" dev vmbr90 nodad
PASS_HASH=$(test_password_hash)
export PASS_HASH

install_wait() { # <label>: the unattended install without the serial log, ending with the box powered off
	base_answer "mgmt-ipv6=$BOX6/64" >"$WORK/answer.conf"
	answer_media <"$WORK/answer.conf"
	blank_box
	boot_installer "$1"
	if wait_stopped 420; then
		pass "$1: the installer finished and powered the box off"
	else
		fail "$1: the box was still running 420 s after the installer started"
		# Said, so it is known whether the install had finished and the box did not power off, or never finished:
		# the box is stopped, the disc taken out, and started from its disk.
		qm stop "$VMID" >/dev/null 2>&1
		wait_stopped 20
		to_real_boot_order
		cold_boot "$1: after the wait"
		if wait_admin 150; then note "$1: the first user answers over SSH from its disk, so the install had finished and the box did not power off"; else note "$1: the box does not answer from its disk, so the install had not finished"; fi
		return 1
	fi
	to_real_boot_order
	cold_boot "$1: first boot"
	first_boot_root 240 && pass "$1: the first boot answers SSH as the first user and then as root" || { fail "$1: no SSH after the first boot"; return 1; }
	wait_settled
}
os_line() { box 'zfs get -H -o value org.zfsbootmenu:commandline zroot/ROOT 2>&1'; }
# the boot menu's own line, from each of its two files on the boot partition (it is embedded in them)
menu_line() {
	for _i in 1 2 3 4 5; do
		box 'mkdir -p /run/esp; mountpoint -q /run/esp || mount -t vfat -o ro /dev/sda1 /run/esp' >/dev/null 2>&1 && break
		sleep 3
	done
	box 'grep -a -o "loglevel=4 panic=10 console=[^ ]*\( console=[^ ]*\)\? zbm.timeout=[-0-9]*" /run/esp/EFI/ZBM/ZFSBOOTMENU.EFI /run/esp/EFI/BOOT/BOOTX64.EFI 2>&1; umount /run/esp 2>&1'
}
alarm_count() { box "flint get /system/health 2>&1 | grep -a -c '\"id\": \"$1\"'"; }

note "control first: the same answer on the VM with its serial port (this VM's own state, installed the same way)"
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
check "the VM has its serial port" 1 "$(qm config "$VMID" | grep -c '^serial0')"
install_wait "serial port present" || results
check "control: the box has a UART on ttyS0" 1 "$([ "$(box 'cat /sys/class/tty/ttyS0/type')" != 0 ] && echo 1)"
echo "    the menu's lines: $(menu_line | tr "\n" " ")"
check_has "control: with the port there, the menu's line carries it" "console=tty0 console=ttyS0,115200n8" "$(menu_line)"

note "the VM's serial port taken away"
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
qm set "$VMID" --delete serial0 >/dev/null 2>&1
check "the VM has no serial port now" 0 "$(qm config "$VMID" | grep -c '^serial0')"
install_wait "no serial port" || {
	qm stop "$VMID" >/dev/null 2>&1
	wait_stopped 30
	qm set "$VMID" --serial0 socket >/dev/null 2>&1
	results
}
echo "    ttyS0 type: $(box 'cat /sys/class/tty/ttyS0/type 2>&1'); kernel line: $(box 'cat /proc/cmdline' | cut -c1-200)"
check "the kernel has no UART on ttyS0 (no node, or type 0)" 0 "$(box 'if [ -e /sys/class/tty/ttyS0/type ]; then cat /sys/class/tty/ttyS0/type; else echo 0; fi')"
echo "    the OS's line: $(os_line | cut -c1-120)"
echo "    the menu's lines: $(menu_line | tr "\n" " ")"
check_has "the boot menu's line is there, in each of its two files (control: the read finds a line)" "ZBM/ZFSBOOTMENU.EFI:loglevel=4" "$(menu_line)"
check_has "and in the second file" "BOOT/BOOTX64.EFI:loglevel=4" "$(menu_line)"
check_hasnt "neither boot menu line has console=ttyS0 (what the box does not have is not written there)" "ttyS0" "$(menu_line)"
check_has "and the menu is on the display" "console=tty0" "$(menu_line)"
check_has "the OS's own line keeps the answer's console, for a port that appears" "console=ttyS0,115200n8" "$(os_line)"
check "the box booted, so the menu started, and the OS has the console of the answer on its line (control: the name is kept for a port that appears)" 1 "$(box "grep -c 'console=ttyS0' /proc/cmdline")"
check_has "the menu is the display in the console's own status too" "console=tty0" "$(box 'flint status /system/console 2>&1' | sed -n '/next-boot-menu/,/\]/p')"
check_has "IPv4: the first user's CLI answers" "NAME" "$(admin '/system/identity print' 2>&1)"
check_has "IPv6: and it answers there" "NAME" "$(ADMIN_ADDR=$BOX6 admin '/system/identity print' 2>&1)"
_t=$(date +%s)
while [ "$(alarm_count console-missing:ttyS0)" != 1 ] && [ $(($(date +%s) - _t)) -lt 90 ]; do sleep 5; done
echo "    the missing-console alarm for ttyS0: $(alarm_count console-missing:ttyS0)"


note "the serial port put back"
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
qm set "$VMID" --serial0 socket >/dev/null 2>&1
check "the VM has its serial port again" 1 "$(qm config "$VMID" | grep -c '^serial0')"
results

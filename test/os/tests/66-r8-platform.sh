#!/bin/sh
# The platform fixes (A-4050 to A-4059) on an installed image with the defaults (module-lock=yes,
# preload-modules=in-use), read from the kernel, on IPv4 and IPv6 where a family is involved:
#   A loopback row (dummy), a route naming congctl=bbr (tcp_bbr) and an HA instance's use-vmac (macvlan)
#             (a container's network, veth, is in the unit tests only) are drivers the sealed kernel must have loaded at boot: the commit
#             warns (W-SETTINGS-1), the list for the next boot names them, and after one reboot they are loaded
#             and the same config commits and works. Controls: a config with none of them loads none, and the
#             warning says nothing once the driver is loaded
#   Serial-port=ttyS9 (a port the box does not have): warned at commit, on the OS's line and not on the
#             boot menu's, and the box reboots into the OS. Control: a boot menu line with console=ttyS9 last, put in
#             the menu files by hand, does not boot (what the product wrote before), so that reboot can fail
#   Trim: the action's stop leaves the trim suspended, and a start resumes it (zpool's state word)
#   A stop of the core right after its start leaves no integrity-unchecked alarm
#   Smart-test on a disk that cannot do it (a virtual SCSI disk) is an error, on the CLI and in REST
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./update-lib.sh
serial_start
need_checks 80

BOX6=${BOX6:-2001:db8:90::11}
HOST6=${HOST6:-2001:db8:90::1}
# Tests 13 and 16 take the runner's IPv6 address off the bridge at their end: put it back.
ip -6 addr replace "$HOST6/64" dev vmbr90 nodad
PASS_HASH=$(test_password_hash)
export PASS_HASH
if [ -n "${R8_REUSE:-}" ]; then ensure_box; else LABEL=r8-platform install_and_boot "mgmt-ipv6=$BOX6/64" || results; fi
wait_settled
fl() { box "flint $* 2>&1"; }
cs() {
	_msg=$1
	shift
	_try=$(printf '%s\n' "$@" "/commit confirm=5m message=\"$_msg\"" '/confirm' | session)
	_ack=$(echo "$_try" | sed -n 's/.*\/commit acknowledge=\([A-Za-z0-9,-]*\).*/\1/p' | head -1)
	if [ -n "$_ack" ]; then _try=$(printf '%s\n' "$@" "/commit confirm=5m message=\"$_msg\" acknowledge=$_ack" '/confirm' | session); fi
	echo "$_try"
}
loaded() { box "grep -c '^$1 ' /proc/modules"; }

note "the defaults: sealed, nothing of the four loaded"
check "the kernel is sealed" 1 "$(box 'cat /proc/sys/kernel/modules_disabled')"
for m in dummy tcp_bbr; do check "control: $m is not loaded on a box that asks for nothing" 0 "$(loaded $m)"; done
check "control: the list for the next boot names none of them" 0 "$(box "{ cat /config/bootstrap/modules.in-use 2>/dev/null || true; } | grep -c -E '^(dummy|macvlan|veth|tcp_bbr)\$'")"
alarm_count() { # <id>: how many rows of the health answer have this alarm; "unread" when it is not a health answer
	_h=$(box 'flint get /system/health 2>&1')
	case "$_h" in
	*'"rows"'*) printf '%s\n' "$_h" | grep -c "\"id\": *\"$1\"" ;;
	*) echo unread ;;
	esac
}
cycle() { # <label>: a reboot, and the wait for the box and its boot to be done
	reboot_box "$1" || return 1
	wait_ssh 300 || { fail "$1: the box did not come back"; return 1; }
	wait_settled
}
IN_USE=/config/bootstrap/modules.in-use

note "A-4050: a loopback row, a congctl=bbr route in both families and a use-vmac instance on a sealed box"
LINES='/interface/loopback add name=lo1
/ip/address add interface=lo1 address=192.0.2.77/32
/ipv6/address add interface=lo1 address=2001:db8:77::1/128
/ip/route add dst-address=198.51.100.0/24 type=blackhole congctl=CC
/ipv6/route add dst-address=2001:db8:100::/64 type=blackhole congctl=CC'
lines() { echo "$LINES" | sed "s/CC/$1/"; }
out=$(cs "control: reno" '/ip/route add dst-address=203.0.113.0/24 type=blackhole congctl=reno' '/ipv6/route add dst-address=2001:db8:200::/64 type=blackhole congctl=reno')
check_has "control: a route naming reno (built in) commits" "rc=0" "$out"
check_hasnt "control: and is not warned about a driver" "W-SETTINGS-1" "$out"
out=$(cs "sealed" "$(lines bbr)")
echo "$out" | grep -a "W-SETTINGS-1" | head -3 | cut -c1-300 | sed 's/^/      /'
check_has "the loopback's driver is warned about at the commit" "the loopback driver (dummy)" "$out"
check_has "and the route's congestion control" "tcp_bbr" "$out"
check_has "and the commit that cannot apply is reverted, saying so" "reverted" "$out"
check "nothing of it is on the box: no lo1" 0 "$(box 'ip link show lo1 2>/dev/null | grep -c lo1')"
check "and the control routes are as they were (reno), the bbr ones were not made" "2 0" "$(box "{ ip route show 203.0.113.0/24; ip -6 route show 2001:db8:200::/64; } | grep -c 'congctl reno' | tr '
' ' '; { ip route show 198.51.100.0/24; ip -6 route show 2001:db8:100::/64; } | wc -l")"
out=$(cs "all" '/system/settings set preload-modules=all')
check_has "preload-modules=all commits" "rc=0" "$out"
cycle "preload all" || results
for m in dummy macvlan veth tcp_bbr; do check "after the boot with all: $m is loaded" 1 "$(loaded $m)"; done
out=$(cs "the four, loaded" "$(lines bbr | sed -n 1,5p)" '/system/ha/vrrp add name=v1 interface=eth0 virtual-router-id=51 virtual-address=10.90.0.200/24 use-vmac=yes')
echo "$out" | tail -3 | sed 's/^/      /' | cut -c1-200
check_has "with the drivers loaded the same config commits" "rc=0" "$out"
check_hasnt "and says nothing about a driver" "W-SETTINGS-1" "$out"
check "the loopback is a dummy link (kernel)" 1 "$(box "ip -d link show lo1 | grep -c ' dummy '")"
check "it has its IPv4 address" 1 "$(box "ip -4 -o addr show dev lo1 | grep -c '192.0.2.77/32'")"
check "and its IPv6 address" 1 "$(box "ip -6 -o addr show dev lo1 | grep -c '2001:db8:77::1/128'")"
check "the IPv4 route has congctl bbr (kernel)" 1 "$(box "ip route show 198.51.100.0/24 | grep -c 'congctl bbr'")"
check "the IPv6 route has congctl bbr (kernel)" 1 "$(box "ip -6 route show 2001:db8:100::/64 | grep -c 'congctl bbr'")"
out=$(cs "back to in-use" '/system/settings set preload-modules=in-use')
check_has "preload-modules=in-use commits" "rc=0" "$out"
check "the list for the next boot is exactly the three the config asks for" "dummy macvlan tcp_bbr " "$(box "sort $IN_USE | tr '\n' ' '")"
check "control: veth is not in it (no container with a network, no veth row)" 0 "$(box "{ cat $IN_USE; } | grep -c '^veth\$'")"
cycle "in-use again" || results
for m in dummy macvlan tcp_bbr; do check "after a boot with in-use: $m is loaded by the list" 1 "$(loaded $m)"; done
check "control: veth, in nobody's list, is not loaded" 0 "$(loaded veth)"
check "the kernel is sealed" 1 "$(box 'cat /proc/sys/kernel/modules_disabled')"
check "the loopback is back after the boot" 1 "$(box "ip -d link show lo1 | grep -c ' dummy '")"
check "with its two addresses" 2 "$(box "ip -o addr show dev lo1 | grep -c -E '192.0.2.77/32|2001:db8:77::1/128'")"
check "the IPv4 and IPv6 routes keep bbr" 2 "$(box "{ ip route show 198.51.100.0/24; ip -6 route show 2001:db8:100::/64; } | grep -c 'congctl bbr'")"
check "no failsafe after it" 0 "$(alarm_count failsafe)"
check_has "IPv6 management read answers" "NAME" "$(ADMIN_ADDR=$BOX6 admin '/system/identity print' 2>&1)"

note "A-3870: a serial-port the box does not have"
check "control: ttyS0 is a port this box has (a type other than 0)" 1 "$([ "$(box 'cat /sys/class/tty/ttyS0/type')" != 0 ] && echo 1)"
check "and ttyS9 is not a port here" 0 "$(box 'ls /sys/class/tty | grep -c "^ttyS9$"')"
out=$(cs "control: a port it has" '/system/console set serial-port=ttyS0')
check_hasnt "control: the port the box has is not warned about" "W-CONSOLE-6" "$out"
out=$(cs "a port it does not have" '/system/console set serial-port=ttyS9')
echo "$out" | grep -a "W-CONSOLE-6" | head -2 | cut -c1-300 | sed 's/^/      /'
check_has "a port the box does not have is warned about at the commit" "W-CONSOLE-6" "$out"
check_has "and the commit goes through" "rc=0" "$out"
st=$(box 'flint status /system/console 2>&1')
check_has "the OS's line keeps the name (a login comes up when the port does)" "console=tty0 console=ttyS9,115200n8" "$(echo "$st" | grep next-boot-consoles)"
menu=$(echo "$st" | sed -n '/next-boot-menu/,/\]/p')
check_hasnt "the boot menu's line does not name it" "ttyS9" "$menu"
check_has "and the menu is on the display" "console=tty0" "$menu"
check "the status says a reboot is pending" yes "$(echo "$st" | sed -n 's/.*"reboot-pending": "\(.*\)".*/\1/p')"
cycle "a port the box does not have" || results
check "the box booted, so the menu started, and the OS has the console on its line" 1 "$(box "grep -c 'console=ttyS9,115200n8' /proc/cmdline")"
_t=$(date +%s)
while [ "$(alarm_count console-missing:ttyS9)" != 1 ] && [ $(($(date +%s) - _t)) -lt 120 ]; do sleep 5; done
check "the missing console is raised (the core's own alarm)" 1 "$(alarm_count console-missing:ttyS9)"
check_has "IPv6 management read answers" "NAME" "$(ADMIN_ADDR=$BOX6 admin '/system/identity print' 2>&1)"
out=$(cs "the port back" '/system/console set serial-port=ttyS0')
check_has "the default port goes back" "rc=0" "$out"
cycle "the port back" || results
check "the alarm for the missing console clears with it" 0 "$(alarm_count console-missing:ttyS9)"
menu=$(box 'flint status /system/console 2>&1' | sed -n '/next-boot-menu/,/\]/p')
check_has "and the menu files name ttyS0 again" "console=tty0 console=ttyS0,115200n8" "$menu"


note "A-4053: a suspended trim is resumed by the next slot of trim-schedule"
trim_state() { box 'zpool status -t zroot 2>&1' | grep -a -E 'trimmed|suspended|trim' | head -3; }
# A trim of a pool that was trimmed before ends in seconds, so it is started at a low rate (zpool's own -r) and
# stopped by the product's action, which suspends it.
box 'zpool trim -r 100K zroot' >/dev/null 2>&1
sleep 2
check "a rate-limited trim is running (kernel)" 1 "$(box 'zpool status -t zroot 2>&1' | grep -a -c 'trimmed, started')"
out=$(fl /system/disk trim action=stop)
check_has "the trim action's stop is accepted" "ok: yes" "$out"
sleep 3
check "zpool says the trim is suspended (kernel)" 1 "$(box 'zpool status -t zroot 2>&1' | grep -a -c 'suspended')"
slot=$(box "date -u -d @\$((\$(date -u +%s) + 120)) +%H:%M")
echo "      the slot is $slot UTC"
out=$(cs "trim in two minutes" "/system/disk set trim-schedule=\"daily $slot\"")
check_has "the schedule commits" "rc=0" "$out"
check "control: before the slot the trim is still suspended" 1 "$(box 'zpool status -t zroot 2>&1' | grep -a -c 'suspended')"
_t=$(date +%s)
while [ "$(box 'zpool status -t zroot 2>&1' | grep -a -c 'suspended')" != 0 ] && [ $(($(date +%s) - _t)) -lt 300 ]; do sleep 5; done
echo "      the trim now: $(trim_state)"
check "the slot resumed the suspended trim (zpool no longer says suspended)" 0 "$(box 'zpool status -t zroot 2>&1' | grep -a -c 'suspended')"
check "and the box's trim is going or done, not cancelled" 1 "$(box 'zpool status -t zroot 2>&1' | grep -a -c -E 'trimmed, started|completed')"
echo "      last-trim: $(box 'flint status /system/disk 2>&1' | grep -a last-trim)"
out=$(cs "no schedule" '/system/disk set trim-schedule=none')
check_has "the schedule is put back" "rc=0" "$out"

note "A-4057: a stop of the core during its first integrity walk"
check "control: before it, no integrity-unchecked alarm, and the health answer is read" 0 "$(alarm_count integrity-unchecked)"
t0=$(date +%s)
box 'rc-service flintwalld restart >/dev/null 2>&1; sleep 1; rc-service flintwalld stop 2>&1; echo stop-rc=$?' | tail -2 | sed 's/^/      /'
took=$(($(date +%s) - t0))
check "the core stopped within 30 s of the start's first walk" 1 "$([ "$took" -le 30 ] && echo 1)"
box 'rc-service flintwalld start >/dev/null 2>&1'
_t=$(date +%s)
while [ "$(alarm_count integrity-unchecked)" = unread ] && [ $(($(date +%s) - _t)) -lt 90 ]; do sleep 3; done
check "a walk cut short by the stop raised no integrity-unchecked" 0 "$(alarm_count integrity-unchecked)"
check "nor integrity" 0 "$(alarm_count integrity)"


note "A-4058: smart-test on a disk that cannot do it (a virtual SCSI disk)"
SM=FWLABSMART01
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
qm set "$VMID" --scsi1 "$DISK_STORE:1" >/dev/null
V1=$(qm config "$VMID" | sed -n "s/^scsi1: \($DISK_STORE:[^,]*\).*/\1/p")
qm set "$VMID" --scsi1 "$V1,serial=$SM" >/dev/null
cold_boot "a disk with a serial"
wait_ssh 200 || fail "the box did not come back with a second disk"
wait_settled
check_has "control: the drive is listed by its serial" "serial:$SM" "$(box 'printf "%s\n" "/system/disk/device print" | flint 2>&1')"
for t in short long abort; do
	out=$(fl /system/disk/device smart-test disk=serial:$SM type=$t)
	echo "      $t: $(echo "$out" | tr '\n' ' ' | cut -c1-200)"
	check_has "smart-test $t on a drive that refuses it is an error, with smartctl's words" "E-ACTION-FAILED: smartctl could not" "$out"
	check_has "$t: and the words are the tool's own" "unsupported scsi opcode" "$out"
	check_hasnt "$t: it is not a result a caller takes for a test that started" "rc=0" "$out"
done
out=$(fl /system/disk/device smart-test disk=serial:NOSUCHDRIVE type=short)
check_has "control: a drive that is not there is refused by its serial, not by smartctl" "E-DISK-6" "$out"
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
qm set "$VMID" --delete scsi1 >/dev/null 2>&1
for u in $(qm config "$VMID" | cut -d: -f1 | grep '^unused'); do qm set "$VMID" --delete "$u" >/dev/null 2>&1; done
check "the box has its one disk again" 0 "$(qm config "$VMID" | grep -c '^scsi1:')"
cold_boot "the second disk removed"
wait_ssh 200 || fail "the box did not come back"
wait_settled

note "A-3870: the line the product must not write"
# A boot menu line with console=ttyS9 LAST is what the product wrote before A-3870 for a port it did not have.
# It is put in the menu files by hand (five bytes, as the box's own grep has no -b), and the box must not come
# back: that is what the reboot with serial-port=ttyS9 above guards against, so this shows that check can fail.
# An early-setup hook cannot save such a line (tried and removed, A-3870): the initramfs's own start-up fails first.
esp_mount() { # the boot partition on /run/esp; the core mounts it too at times, so a failed mount is tried again
	_n=0
	while [ "$_n" -lt 20 ]; do
		box 'mkdir -p /run/esp && { mountpoint -q /run/esp || mount -t vfat /dev/sda1 /run/esp; } >/dev/null 2>&1' && box 'test -e /run/esp/EFI/ZBM/ZFSBOOTMENU.EFI' && return 0
		_n=$((_n + 1))
		sleep 3
	done
	fail "the boot partition could not be mounted on the box"
	return 1
}
esp_replace() { # <old> <new> (the same length): in each boot menu file
	esp_mount || return 1
	for _f in ZBM/ZFSBOOTMENU.EFI BOOT/BOOTX64.EFI; do
		box "cat /run/esp/EFI/$_f" >"$WORK/esp.efi"
		_o=$(OLD="$1" python3 -c "
import os
d = open('$WORK/esp.efi', 'rb').read()
old = os.environ['OLD'].encode()
print(d.index(old) if d.count(old) == 1 else 'found-%d' % d.count(old))
")
		case "$_o" in
		*[!0-9]*) echo "$_f: $_o" ;;
		*) printf '%s' "$2" | box "dd of=/run/esp/EFI/$_f bs=1 seek=$_o conv=notrunc 2>/dev/null" && echo "$_f patched" ;;
		esac
		rm -f "$WORK/esp.efi"
	done
	box 'sync; umount /run/esp'
}
out=$(esp_replace 'console=tty0 console=ttyS0,115200n8' 'console=tty0 console=ttyS9,115200n8')
check "both boot menu files now end their line with a console that has no device" "ZBM/ZFSBOOTMENU.EFI patched BOOT/BOOTX64.EFI patched" "$(echo "$out" | tr '\n' ' ' | sed 's/ $//')"
serial_mark "a menu line with a console that has no device, last"
reboot_box "the line the product must not write" || true
if wait_ssh 150; then
	fail "a boot menu line with console=ttyS9 last booted: the reboot with serial-port=ttyS9 above does not prove the menu's line is kept clean"
else
	pass "a boot menu line with console=ttyS9 last does not boot (150 s): the check above can fail"
fi
note "the box is put right by a fresh install"
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
LABEL=r8-platform install_and_boot "mgmt-ipv6=$BOX6/64" || results
results

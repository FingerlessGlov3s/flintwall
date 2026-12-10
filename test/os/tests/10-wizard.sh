#!/bin/sh
# The text wizard, on the serial console, the way an operator would use it: reads each prompt from
# the console, types an answer, and installs a mirror with no answer file anywhere.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start

second_disk() {
	qm stop "$VMID" >/dev/null 2>&1
	wait_stopped 30
	qm config "$VMID" | grep -q '^scsi1:' || qm set "$VMID" --scsi1 "$DISK_STORE:$(partner_gb)" >/dev/null
	# One disk with a serial, and one with none, as the wizard has to show either.
	DISK1=$(qm config "$VMID" | sed -n "s/^scsi0: \($DISK_STORE:[^,]*\).*/\1/p")
	qm set "$VMID" --scsi0 "$DISK1,serial=FWLABWIZARDAAA" >/dev/null
	# The size the wizard should print for each disk, read from the disk itself.
	_p=$(pvesm path "$DISK1")
	SIZE_GIB=$(( $(blockdev --getsize64 "$_p" 2>/dev/null || (lvchange -ay "$_p"; blockdev --getsize64 "$_p")) / 1073741824 ))
}

second_disk
blank_box
ANSWER_MEDIA=none boot_installer "wizard, no answer file"

# say <prompt to wait for> <what to type>
say() {
	if ! serial_wait "$1" 60 >/dev/null; then
		fail "the wizard didn't ask: $1"
		serial_since | tail -10 | cut -c1-120
		qm stop "$VMID"
		results
	fi
	serial_mark "answering: $1"
	serial_send "$2\r"
}

PW=$(test_password)
if serial_wait 'no answer file found' 90 >/dev/null; then pass "with no answer file, it says so"; else fail "it didn't say so"; fi
serial_wait 'Press Enter to install from this console' 60 >/dev/null || fail "no prompt"
serial_mark "the wizard waits"
sleep 200
check "no reset in 200 s at the wizard" 0 "$(serial_since | grep -ac 'BdsDxe: starting')"
serial_mark "the disks, as the wizard shows them"
serial_send '\r'
serial_wait 'Install on' 20 >/dev/null || fail "no prompt for the disks"
listing=$(serial_since)
check_has "the wizard shows the serial" FWLABWIZARDAAA "$listing"
check_has "and says when a disk has none" "(no serial)" "$listing"
check_has "and each disk's size" "$SIZE_GIB GiB" "$listing"
say 'Install on' '/dev/nosuch'
say 'isn.t on this machine' 'serial:NOSUCHSERIAL'
say 'no disk has the serial' '/dev/sda /dev/sdb'
say 'Serial console' ''
say 'Boot menu on' ''
# The wait: a number the core refuses is asked again (A-3052); -1 is a wait, and ends this attempt anyway
say 'Boot menu wait' '601'
say 'from 0 to 600' '-2'
say 'from 0 to 600' '-1'
say 'Management port' 'blink eth0'
say 'flashed eth0' 'eth9'
say 'wasn.t found' 'eth0'
say 'IPv4' '192.0.2.0/24'
say 'network address' "$BOX/24"
say 'IPv4 gateway' '10.90.0.1'
say 'IPv6 .an address' '2001:DB8:90::11/64'
say 'IPv6 gateway' 'FE80::1'
say 'DNS servers' '192.0.2.53 2001:db8::53'
# A-131: a password always, first, and a key as well if wanted
say 'Password:' ''
# The refusal, then the prompt again, with echo off once more before it's printed
_t=$(date +%s)
until serial_since | grep -aq 'A password is required' && serial_since | grep -aq 'Password:'; do
	[ $(($(date +%s) - _t)) -lt 20 ] || break
	sleep 0.5
done
if serial_since | grep -aq 'A password is required'; then pass "a blank password is refused"; else fail "a blank password wasn't refused"; fi
serial_mark "the password, after the refusal"
serial_send "$PW\r"
say 'Password again' "$PW"
say 'SSH public key' "$(pubkey)"
say 'Type ERASE' 'erase'
if serial_wait 'Nothing was changed' 15 >/dev/null; then pass "anything but ERASE stops it, and it says nothing changed"; else fail "it didn't stop on the wrong word"; fi
# Answers again, the short way, from the top. It's the same wizard.
say 'Press Enter to start again' ''
say 'Press Enter to install from this console' ''
# The disk with no serial is /dev/sda or /dev/sdb, as the kernel probed them this boot: the listing says.
noserial=$(echo "$listing" | grep -a '(no serial)' | grep -ao '/dev/sd[a-z]*' | head -1)
[ -n "$noserial" ] || fail "the listing names no disk without a serial"
say 'Install on' "serial:FWLABWIZARDAAA $noserial"
say 'Serial console' ''
say 'Boot menu on' ''
say 'Boot menu wait' ''
say 'Management port' 'eth0'
say 'IPv4' "$BOX/24"
say 'IPv4 gateway' '10.90.0.1'
say 'IPv6 .an address' '2001:DB8:90::11/64'
say 'IPv6 gateway' 'FE80::1'
say 'DNS servers' '192.0.2.53 2001:db8::53'
say 'Password:' "$PW"
say 'Password again' "$PW"
say 'SSH public key' "$(pubkey)"
serial_mark "the install"
say 'Type ERASE' 'ERASE'
if serial_wait 'flintwall-install: DONE|flintwall-install: FAILED' 300 >/dev/null; then
	check_hasnt "the wizard's install finished" FAILED "$(serial_since | grep -a 'flintwall-install: [DF]')"
else
	fail "the wizard's install said nothing final"
fi
serial_wait 'Press Enter to reboot' 20 >/dev/null && pass "it waits for Enter before rebooting" || fail "no prompt to reboot"
check_hasnt "the password never appeared on the console" "$PW" "$(serial_since)"
qm stop "$VMID" >/dev/null
wait_stopped 20
to_real_boot_order
cold_boot "from the wizard's install"
# The key the wizard was given is the first user's (A-460): wait_ssh turns root's login on with it.
wait_ssh 180 && pass "up on the address the wizard was given, with the key it was given" || fail "no SSH"
check "the first user, from the wizard's key, logs in to the CLI" flintwall "$(admin '/system/identity get name')"
check_has "a mirror, as asked" mirror-0 "$(box 'zpool status zroot')"
check_has "IPv6, stored in one spelling" "MGMT_IPV6=2001:db8:90::11/64" "$(box cat /config/bootstrap/net.conf)"
check_has "the kernel has it" "inet6 2001:db8:90::11/64" "$(box ip -6 addr show dev eth0)"
check_has "the gateway in one spelling" "default via fe80::1" "$(box ip -6 route show default)"
# The wizard's password is admin's (A-460): the harness gives admin none, so this is the wizard's.
if serial_root "$PW" "the console, as admin"; then pass "admin logs in on the console with the wizard's password, and /system/shell is root"; else fail "no console login as admin with the wizard's password"; fi
serial_root_exit
box poweroff
wait_stopped 60
qm set "$VMID" --delete scsi1 >/dev/null 2>&1
qm set "$VMID" --scsi0 "$DISK1" >/dev/null
for u in $(qm config "$VMID" | cut -d: -f1 | grep '^unused'); do qm set "$VMID" --delete "$u" >/dev/null 2>&1; done
results

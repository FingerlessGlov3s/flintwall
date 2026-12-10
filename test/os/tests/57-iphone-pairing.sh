#!/bin/sh
# iPhone pairing on the sealed image (A-3302 to A-3310): usbmuxd and idevicepair are in the image, run
# as the unprivileged usbmux account, started and stopped, and the pairing record's directory is on the
# state dataset and survives a reboot. The lab has no iPhone, so what needs one (the Trust tap, the check at
# a reconnect, the carrier coming up, IPv6) is a GAP, said at the end; the net test's emulated phone does
# not play Apple's pairing.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start
ensure_box
wait_settled

commit() {
	_msg=$1
	shift
	_in=""
	for _c in "$@"; do _in="$_in '$_c'"; done
	box "printf '%s\n' $_in '/commit message=\"$_msg\"' | flint 2>&1"
}

# In the image: the daemon, the tool, the account (not root's), and the record's place on the state dataset.
check "usbmuxd is in the image" "yes" "$(box 'test -x /usr/sbin/usbmuxd && echo yes')"
check "idevicepair is in the image" "yes" "$(box 'test -x /usr/bin/idevicepair && echo yes')"
uid=$(box 'id -u usbmux')
case "$uid" in "" | 0 | *[!0-9]*) fail "the usbmux account has uid '$uid'" ;; *) pass "the usbmux account has uid $uid, not root's" ;; esac
check "usbmux's uid is the one the build expects" "107" "$uid"
check "/var/lib/lockdown is a link to the records one level down on the state dataset" "/var/lib/flintwall/lockdown/records" "$(box 'readlink /var/lib/lockdown')"
check "the directory above the records is usbmux's, mode 700" "usbmux 700" "$(box 'stat -c "%U %a" /var/lib/flintwall/lockdown')"
check "the pairing account is not in the output rules' way (uid 107 is dropped in the bootstrap table)" "yes" "$(box 'nft list ruleset 2>/dev/null | grep -q "skuid 107" && echo yes || echo no')"
# The account's group must not own the box's consoles.
check "the pairing account has a group of its own, and is in no other" "usbmux usbmux" "$(box 'echo $(id -gn usbmux) $(id -Gn usbmux)')"
check "the console ports are not writable by the pairing account's group" "" "$(box 'g=$(id -g usbmux); for n in /dev/ttyS0 /dev/ttyACM0; do [ -e $n ] || continue; case "$(stat -c "%g %A" $n)" in "$g "?????w*) echo bad $n;; esac; done')"
check "the package's own service is not installed" "no" "$(box 'test -e /etc/init.d/usbmuxd && echo yes || echo no')"
# Control: nothing runs with no phone.
check "no usbmuxd runs on a box with no iPhone" "" "$(box 'pidof usbmuxd')"

# Start, look, ask and stop it as the core does (internal/iphone/host_linux.go): the same flags, account,
# socket and pid file.
run=/run/flintwall/usbmuxd
out=$(box "set -e
mkdir -p $run; chown root:root $run; chmod 755 $run
mkdir -p /var/lib/flintwall/lockdown/records; chown usbmux /var/lib/flintwall/lockdown/records
before=\$(stat -c %a /var/lib/flintwall/lockdown)
/usr/sbin/usbmuxd -U usbmux -p -S $run/sock -P $run/pid
sleep 2
pid=\$(cat $run/pid)
echo pid=\$pid
echo parent_before=\$before parent_after=\$(stat -c %a /var/lib/flintwall/lockdown) records_after=\$(stat -c %a /var/lib/lockdown)
echo user=\$(stat -c %U /proc/\$pid)
echo sock=\$(test -S $run/sock && echo yes || echo no)
echo cmd=\$(tr '\\0' ' ' </proc/\$pid/cmdline)
su -s /bin/sh usbmux -c \"HOME=/var/lib/flintwall/lockdown XDG_CONFIG_HOME=/var/lib/flintwall/lockdown USBMUXD_SOCKET_ADDRESS=UNIX:$run/sock /usr/bin/idevicepair validate\" 2>&1 || echo exit=\$?
kill \$pid
for i in 1 2 3 4 5 6 7 8 9 10; do [ -d /proc/\$pid ] || break; sleep 0.5; done
echo gone=\$([ -d /proc/\$pid ] && echo no || echo yes)" 2>&1)
echo "$out"
check_has "usbmuxd starts and runs as usbmux (dropped from root)" "user=usbmux" "$out"
check_has "its socket is made" "sock=yes" "$out"
# The daemon opens its own directory (measured: 2775 when its group was dialout, 777 with a group of its own) each start; the directory above it stays the account's alone.
check_has "the daemon's own directory is opened up by it, as measured (the reason for the level above)" "records_after=777" "$out"
check_has "and the directory above it is still mode 700" "parent_after=700" "$out"
check_has "its command line is the one the core stops by" "/usr/sbin/usbmuxd -U usbmux -p" "$out"
check_has "the check with no phone says no device, not success" "No device found" "$out"
check_hasnt "and is not mistaken for a success" "SUCCESS" "$out"
check_has "it stops" "gone=yes" "$out"

# The pair action with no phone says so (the row has none to pair), and starts nothing.
out=$(commit "test 57: an iPhone row" '/interface/usb-tether add name=tether0 protocol=iphone' '/firewall/zone add name=TETHER interfaces=tether0 role=wan')
check_has "a row for an iPhone commits: applied" "applied" "$out"
sleep 3
out=$(box 'flint /interface/usb-tether pair tether0 2>&1')
echo "$out"
check_has "pair with no phone says what to do" "no USB network device plugged in matches this row" "$out"
check_hasnt "and does not claim success" "paired" "$(echo "$out" | grep -iv 'not paired')"
check "pair with no phone starts no usbmuxd" "" "$(box 'pidof usbmuxd')"
check_hasnt "no phone raises no pairing alarm (control)" "iphone-not-paired" "$(box 'flint get /system/health 2>&1')"

# The record's directory survives a reboot, and is given back to its account.
box 'su -s /bin/sh usbmux -c "mkdir -p /var/lib/lockdown/libimobiledevice && echo kept > /var/lib/lockdown/libimobiledevice/test57"'
check "a file the account wrote is there" "kept" "$(box 'cat /var/lib/lockdown/libimobiledevice/test57')"
box 'chown root:root /var/lib/flintwall/lockdown; chmod 755 /var/lib/flintwall/lockdown'
reboot_box "pairing record"
wait_ssh 180 || fail "no SSH after the reboot"
wait_settled
check "after a reboot the record is kept" "kept" "$(box 'cat /var/lib/lockdown/libimobiledevice/test57')"
check "and the directory above is the account's again, mode 700" "usbmux 700" "$(box 'stat -c "%U %a" /var/lib/flintwall/lockdown')"
check "and nothing runs" "" "$(box 'pidof usbmuxd')"

out=$(commit "test 57: tidy" '/interface/usb-tether remove tether0' '/firewall/zone remove where name=TETHER')
check_has "the tidy commit is applied" "applied" "$out"
box 'rm -rf /var/lib/flintwall/lockdown/records/libimobiledevice'
gap "no iPhone in the lab: the Trust tap, the check at a reconnect, the carrier coming up, usbmuxd opening a phone as usbmux, where idevicepair keeps the record, and IPv6 are not tested"
results

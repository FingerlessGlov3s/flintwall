#!/bin/sh
# Fixes to the image's boot scripts, proved on a real box.
# Each has its control, and the first has the failure it prevents shown on the same box.
#
#   a. no log dataset: supervise-daemon can't open a log file on the read-only root, and so ended the
#      start of logd and the core. Shown with a supervised command on /var/log, then logd and the core
#      are started with the dataset unmounted and run, their logs under /run; with it mounted again
#      their logs are under /var/log (the control).
#   b. the core's designed restarts: seven in a row, inside the supervisor's two minutes, leave the
#      supervisor's process alone and say no alarm; a kill -9 is still an alarm (the control).
#   c. MODULE_LOCK read by busybox's own awk: only exactly no leaves loading open.
#   d. the boot applied its sysctl file whole and the protected links are on (no false alarm).
#   e. an SSH host key cut short is replaced and said at the next boot; a good one is kept.
#   f. a sensor input that can't be read is said, not shown as 0 (the core reading a fake hwmon tree
#      bind-mounted over the box's, with a directory where an input should be).
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start
ensure_box
wait_settled

pb() { box "$@"; }
core_says() { pb /usr/libexec/flintwall/core-state 2>&1; }
wait_core() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "${1:-90}" ]; do
		[ -z "$(core_says)" ] && return 0
		sleep 2
	done
	fail "the core hasn't taken over: $(core_says)"
	note "the core's log: $(pb 'tail -n 12 /var/log/flintwalld.log /run/flintwall/flintwalld.log 2>/dev/null' | cut -c1-300)"
	note "the boot log: $(pb 'tail -n 6 /var/log/flintwall-boot.log' | cut -c1-300)"
	return 1
}
wait_pid() { # wait_pid <seconds> <name>: the pid of a process, or nothing
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$1" ]; do
		_p=$(pb "pidof $2" 2>/dev/null | cut -d' ' -f1)
		[ -n "$_p" ] && {
			echo "$_p"
			return 0
		}
		sleep 1
	done
	return 1
}
cleanup() {
	pb 'umount /sys/class/hwmon 2>/dev/null; rm -rf /run/p4hwmon; rm -f /run/flintwall/core-restart' >/dev/null 2>&1
	pb 'mountpoint -q /var/log || zfs mount zroot/data/log' >/dev/null 2>&1
}
trap 'cleanup; vm_unlock' EXIT
trap 'exit 1' INT TERM HUP

wait_core 120 || results

# ---------------------------------------------------------------------------------------------------
note "a. no log dataset"
pb 'rc-service flintwalld stop; rc-service flintwall-logd stop' >/dev/null 2>&1
if pb 'zfs unmount zroot/data/log' 2>&1; then
	pass "the log dataset is unmounted"
else
	fail "can't unmount zroot/data/log: $(pb 'fuser -vm /var/log 2>&1 | head -5')"
fi
[ "$(pb 'mountpoint -q /var/log && echo mounted || echo not')" = not ] && pass "/var/log is the read-only root's directory" || fail "/var/log is still a mount"
# The failure this prevents: supervise-daemon opening its log there ends the start before the command runs.
pb 'supervise-daemon p4ctl --start --stdout /var/log/p4ctl.log --stderr /var/log/p4ctl.log /bin/sleep -- 31 >/dev/null 2>&1; sleep 3; ps w | grep -q "[s]leep 31" && echo ran || echo ended; supervise-daemon p4ctl --stop >/dev/null 2>&1; true' >"$WORK/p4ctl" 2>&1
check_has "control: a supervised command with its log on /var/log can't start" ended "$(cat "$WORK/p4ctl")"
pb 'rc-service flintwall-logd start' >"$WORK/logd-start" 2>&1
LP=$(wait_pid 20 flintwall-logd) && pass "logd runs with no log dataset, pid $LP" || fail "no logd: $(cat "$WORK/logd-start" | tail -3)"
pb 'rc-service flintwalld start' >"$WORK/core-start" 2>&1
CP=$(wait_pid 30 flintwalld) && pass "the core runs with no log dataset, pid $CP" || fail "no core: $(tail -3 "$WORK/core-start")"
wait_core 120 && pass "and has taken the firewall over" || true
check_has "logd's own log is in /run/flintwall" flintwall-logd.log "$(pb 'ls /run/flintwall/')"
check_has "the core's log is in /run/flintwall" flintwalld.log "$(pb 'ls /run/flintwall/')"
check_has "the boot log says the log dataset isn't mounted" "log dataset is not mounted" "$(pb 'dmesg | grep -a flintwall: | tail -20')"
# Mounted again: the logs are where they always were (the control)
pb 'rc-service flintwalld stop; rc-service flintwall-logd stop' >/dev/null 2>&1
pb 'zfs mount zroot/data/log' && pass "the log dataset is mounted again" || fail "can't mount it"
pb 'rc-service flintwall-logd start; rc-service flintwalld start' >/dev/null 2>&1
wait_pid 20 flintwalld >/dev/null && wait_core 120
check_has "control: with the dataset mounted, the core's log is /var/log/flintwalld.log" "flintwalld.log" "$(pb 'ls -l /var/log/')"
check_has "control: and logd's" "flintwall-logd.log" "$(pb 'ls -l /var/log/')"

# ---------------------------------------------------------------------------------------------------
note "b. the core's designed restarts"
wait_core 120
RC=$(pb "ps w | grep '[r]un-core' | head -n 1 | awk '{print \$1}'")
case "$RC" in ''|*[!0-9]*) fail "no run-core pid: '$RC'" ;; *) pass "run-core pid is a number" ;; esac
[ -n "$RC" ] && pass "run-core is pid $RC" || fail "no run-core"
BEFORE=$(pb 'grep -c "the core stopped" /var/log/flintwall-boot.log')
INFO0=$(pb 'grep -c "the core restarted itself" /var/log/flintwall-boot.log')
n=0
while [ "$n" -lt 7 ]; do
	n=$((n + 1))
	old=$(pb 'pidof flintwalld' | cut -d' ' -f1)
	pb 'echo "by test" >/run/flintwall/core-restart; kill -TERM '"$old"
	_t=$(date +%s)
	new=
	while [ $(($(date +%s) - _t)) -lt 40 ]; do
		new=$(pb 'pidof flintwalld' 2>/dev/null | cut -d' ' -f1)
		[ -n "$new" ] && [ "$new" != "$old" ] && break
		new=
		sleep 1
	done
	[ -n "$new" ] || {
		fail "restart $n: no new core after 40 s: $(pb 'tail -3 /var/log/flintwalld.log')"
		break
	}
done
[ "$n" -eq 7 ] && pass "seven designed restarts, each one a new core"
check_has "run-core is still the same process, so the supervisor saw no exit" "$RC" "$(pb "ps w | grep '[r]un-core' | awk '{print \$1}'")"
check "no alarm for them" "$BEFORE" "$(pb 'grep -c "the core stopped" /var/log/flintwall-boot.log')"
check "each said as information" $((INFO0 + 7)) "$(pb 'grep -c "the core restarted itself" /var/log/flintwall-boot.log')"
check_has "the service is started (the supervisor didn't give up after five)" started "$(pb 'rc-service flintwalld status 2>&1')"
wait_core 120 && pass "and the core took the firewall over again"
# The control: a kill -9 is an alarm, and the supervisor restarts it
old=$(pb 'pidof flintwalld' | cut -d' ' -f1)
pb "kill -KILL $old"
sleep 5
check_has "control: a kill -9 is said as an alarm" "ALARM: the core stopped" "$(pb 'tail -5 /var/log/flintwall-boot.log')"
wait_pid 40 flintwalld >/dev/null && pass "control: the supervisor restarted it" || fail "control: no restart after a kill -9"
wait_core 120 || true

# ---------------------------------------------------------------------------------------------------
note "c. MODULE_LOCK, by the box's own busybox"
pb 'cp /config/bootstrap/boot.conf /run/boot.conf.keep'
for c in 'MODULE_LOCK=no:no' 'MODULE_LOCK=yes:yes' 'MODULE_LOCK=maybe:other' 'MODULE_LOCK=NO:other' 'MODULE_LOCK=:other'; do
	line=${c%:*}
	want=${c##*:}
	got=$(pb "printf '%s\\n' '$line' >/run/boot.conf.t; . /usr/libexec/flintwall/common; module_lock_value /run/boot.conf.t")
	check "$line is $want" "$want" "$got"
done
got=$(pb "printf 'MODULE_LOCK=no\\r\\n' >/run/boot.conf.t; . /usr/libexec/flintwall/common; module_lock_value /run/boot.conf.t")
check "no with a carriage return is no, as the core reads it" no "$got"
got=$(pb "printf 'MODULE_LOCK=yes\\nMODULE_LOCK=no\\n' >/run/boot.conf.t; . /usr/libexec/flintwall/common; module_lock_value /run/boot.conf.t")
check "the last line wins" no "$got"
# fw-seal itself, with a corrupt value: it seals and says so (modules_disabled is already 1)
pb "printf 'MODULE_LOCK=garbled\\n' >/config/bootstrap/boot.conf; rc-service fw-seal restart" >/dev/null 2>&1
check_has "fw-seal with a corrupt value says it sealed" "neither yes nor no" "$(pb 'dmesg | grep -a flintwall: | tail -5')"
check "and modules_disabled is 1" 1 "$(pb 'cat /proc/sys/kernel/modules_disabled')"
pb 'cp /run/boot.conf.keep /config/bootstrap/boot.conf; rm -f /run/boot.conf.t /run/boot.conf.keep'

# ---------------------------------------------------------------------------------------------------
note "d. the sysctl file applied whole, protected links on"
check "protected_links_off says nothing on this box" "" "$(pb '. /usr/libexec/flintwall/common; protected_links_off')"
check_hasnt "no 'could not be applied' alarm this boot" "could not be applied in full" "$(pb 'cat /var/log/flintwall-boot.log; dmesg')"
check_hasnt "no protected-links alarm this boot" "is not 1" "$(pb 'cat /var/log/flintwall-boot.log; dmesg | grep -a flintwall:')"
pb 'echo 0 >/proc/sys/fs/protected_symlinks'
check "control: with one turned off it is named" "fs.protected_symlinks" "$(pb '. /usr/libexec/flintwall/common; protected_links_off')"
pb 'echo 1 >/proc/sys/fs/protected_symlinks'

# ---------------------------------------------------------------------------------------------------
note "e. a damaged SSH host key"
KEY=/var/lib/flintwall/ssh/ssh_host_ed25519_key
FP=$(pb "ssh-keygen -l -f $KEY.pub 2>/dev/null | cut -d' ' -f2")
[ -n "$FP" ] && pass "the box has a host key, $FP" || fail "no host key to start from"
pb "cp $KEY /run/hostkey.keep; head -c 120 /run/hostkey.keep >$KEY"
check "the cut key does not load" "no" "$(pb "ssh-keygen -y -f $KEY >/dev/null 2>&1 && echo yes || echo no")"
reboot_box "a damaged SSH host key"
wait_ssh 180 || fail "no SSH after the reboot with a damaged host key"
wait_settled
check "the key loads now" yes "$(pb "ssh-keygen -y -f $KEY >/dev/null 2>&1 && echo yes || echo no")"
check_has "the damaged one was kept aside" "damaged-" "$(pb "ls $KEY.damaged-* 2>&1")"
check_has "the boot said so, as an alarm" "SSH host key was damaged" "$(pb 'cat /var/log/flintwall-boot.log')"
ASIDE0=$(pb "ls $KEY.damaged-* 2>/dev/null | wc -l")
NEW=$(pb "ssh-keygen -l -f $KEY.pub 2>/dev/null | cut -d' ' -f2")
[ -n "$NEW" ] && [ "$NEW" != "$FP" ] && pass "a new key, $NEW" || fail "the fingerprint is $NEW"
# the control: the good key kept at the next boot
reboot_box "the control: a good host key"
wait_ssh 180 || fail "no SSH after the second reboot"
wait_settled
check "control: a good key is kept across a boot" "$NEW" "$(pb "ssh-keygen -l -f $KEY.pub 2>/dev/null | cut -d' ' -f2")"
check "control: and none was set aside by that boot" "$ASIDE0" "$(pb "ls $KEY.damaged-* | wc -l")"

# ---------------------------------------------------------------------------------------------------
note "f. a sensor that can't be read"
wait_core 120 || true
if [ "$(pb '[ -d /sys/class/hwmon ] && echo yes')" = yes ]; then
	pb 'rm -rf /run/p4hwmon; mkdir -p /run/p4hwmon/hwmon0/temp1_input /run/p4hwmon/hwmon0/fan1_input
echo p4chip >/run/p4hwmon/hwmon0/name
echo 300 >/run/p4hwmon/hwmon0/fan1_min
echo 41000 >/run/p4hwmon/hwmon0/temp2_input
mount --bind /run/p4hwmon /sys/class/hwmon'
	T1=p4chip/virtual/temp1
	T2=p4chip/virtual/fan1
	OK=p4chip/virtual/temp2
elif [ "$(pb '[ -d /sys/class/thermal ] && echo yes')" = yes ]; then
	# no hwmon class here: a thermal zone whose temp can't be read, and one that can
	pb 'rm -rf /run/p4hwmon; mkdir -p /run/p4hwmon/thermal_zone0/temp /run/p4hwmon/thermal_zone1
echo p4zone >/run/p4hwmon/thermal_zone0/type
echo p4ok >/run/p4hwmon/thermal_zone1/type
echo 41000 >/run/p4hwmon/thermal_zone1/temp
mount --bind /run/p4hwmon /sys/class/thermal'
	T1=thermal/p4zone
	T2=
	OK=thermal/p4ok
else
	gap "neither /sys/class/hwmon nor /sys/class/thermal on this box, so no fake tree can be mounted"
	results
fi
cleanup_sensors() { pb 'umount /sys/class/hwmon 2>/dev/null; umount /sys/class/thermal 2>/dev/null; rm -rf /run/p4hwmon' >/dev/null 2>&1; }
trap 'cleanup_sensors; cleanup; vm_unlock' EXIT
_t=$(date +%s)
H=
while [ $(($(date +%s) - _t)) -lt 100 ]; do
	H=$(pb 'flint get /system/health 2>&1')
	echo "$H" | grep -q "health-sensor-unreadable:$T1" && break
	sleep 5
done
check_has "the unreadable temperature is said" "health-sensor-unreadable:$T1" "$H"
[ -z "$T2" ] || check_has "and the unreadable fan" "health-sensor-unreadable:$T2" "$H"
check_hasnt "no fan is called stopped" "fan-stopped" "$H"
check_hasnt "control: the readable sensor raises nothing" "$OK" "$H"
cleanup_sensors

results

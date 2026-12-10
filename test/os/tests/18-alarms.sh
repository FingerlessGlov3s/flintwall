#!/bin/sh
# T-HEALTH-5. The disk alarms on a real box, with real ZFS and smartctl: a source that cannot be read keeps what was
# raised and says so, and a healthy one raises nothing. No address family is involved (nothing here
# reads a network), so IPv4 and IPv6 are not separate cases; the box is reached on its management
# address only to run commands. Everything is read from the box: the alarm list from the core's own
# view at /system/health, the pool from zpool, the program that is made to fail from its own exit.
#
# The failing zpool is a wrapper put in front of the real one at the path the core runs, on the
# box's root (made writable for that, as test 13 does) and taken out again at the end.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start
ensure_box

ZP=/usr/sbin/zpool
TP=fwtest
pb() { box "$@"; }
core_says() { pb /usr/libexec/flintwall/core-state 2>&1; }
wait_core() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "${1:-90}" ]; do
		[ -z "$(core_says)" ] && return 0
		sleep 2
	done
	fail "the core hasn't taken over: $(core_says)"
	return 1
}
with_root_writable() {
	_be=$(pb "awk '\$2 == \"/\" { print \$1 }' /proc/mounts")
	pb "zfs set readonly=off $_be; mount -o remount,rw /; $1; mount -o remount,ro /; zfs set readonly=on $_be"
}
health() { pb 'flint get /system/health 2>&1'; }
# wait_for <seconds> <pattern in the health list, or its absence with ! in front>
wait_health() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$1" ]; do
		_h=$(health)
		case "$2" in
		!*) echo "$_h" | grep -q -- "${2#!}" || return 0 ;;
		*) echo "$_h" | grep -q -- "$2" && return 0 ;;
		esac
		sleep 3
	done
	return 1
}
mode() { pb "echo $1 >/run/zpool-mode"; }
cleanup() {
	pb "rm -f /run/zpool-mode; zpool destroy -f $TP 2>/dev/null; rm -f /var/tmp/$TP-a /var/tmp/$TP-b" >/dev/null 2>&1
	pb "test -e $ZP.real" >/dev/null 2>&1 && with_root_writable "mv -f $ZP.real $ZP" >/dev/null 2>&1
}
trap 'cleanup; vm_unlock' EXIT
trap 'exit 1' INT TERM HUP

wait_core 120 || results
note "what the box has"
pb "zpool --version | head -1; command -v smartctl; ls -l $ZP"
check_has "smartctl is on the box" smartctl "$(pb 'command -v smartctl')"
check_has "the box's own pool is healthy" ONLINE "$(pb 'zpool status -x zroot; zpool list -H -o health zroot')"

note "a. control: a healthy pool and a drive that reads, no disk alarm"
sleep 20
h=$(health)
echo "$h" | head -20
check "the list names no disk alarm" "" "$(echo "$h" | grep -o 'disk-[a-z:-]*' | sort -u | tr '\n' ' ')"

note "b. zpool made to fail, then to hang, with no pool alarm raised before"
with_root_writable "mv -f $ZP $ZP.real && printf '%s\n' '#!/bin/sh' 'm=\$(cat /run/zpool-mode 2>/dev/null)' 'case \"\$m\" in fail) echo wrapped failure >&2; exit 1 ;; text) echo not json; exit 0 ;; sleep) exec sleep 120 ;; esac' 'exec $ZP.real \"\$@\"' >$ZP && chmod 755 $ZP"
check_has "the wrapper is in place at the core's path" "zpool-mode" "$(pb "cat $ZP")"
mode fail
check_has "the wrapper really fails" "wrapped failure" "$(pb 'zpool status 2>&1')"
if wait_health 120 disk-zpool-unreadable; then pass "disk-zpool-unreadable is raised when zpool exits 1"; else fail "no disk-zpool-unreadable in 120 s"; fi
health | grep -i "disk-" | cut -c1-300
mode text
sleep 1
check_has "the wrapper answers text" "not json" "$(pb 'zpool status 2>&1')"
mode real
if wait_health 120 '!disk-zpool-unreadable'; then pass "control: it clears when zpool reads again"; else fail "disk-zpool-unreadable stayed after zpool was back"; fi
check "control: no disk alarm left" "" "$(health | grep -o 'disk-[a-z:-]*' | sort -u | tr '\n' ' ')"
mode sleep
t0=$(date +%s)
if wait_health 150 "disk-busy\|disk-zpool-unreadable"; then pass "a zpool that hangs is cut and an alarm raised after $(($(date +%s) - t0)) s"; else fail "a hanging zpool raised nothing in 150 s"; fi
health | grep -i "disk-" | cut -c1-300
mode real
wait_health 150 '!disk-busy' && wait_health 60 '!disk-zpool-unreadable' && pass "control: both clear when zpool reads again" || fail "a disk alarm stayed after zpool was back"

note "c. a real pool alarm on a degraded pool, kept through a failing read, cleared when healthy"
pb "truncate -s 128M /var/tmp/$TP-a /var/tmp/$TP-b && zpool create -f -m none $TP mirror /var/tmp/$TP-a /var/tmp/$TP-b" || fail "could not make the test pool"
check_has "the test pool is online" ONLINE "$(pb "zpool list -H -o health $TP")"
sleep 15
check "control: a healthy second pool raises no disk-pool" "" "$(health | grep -o "disk-pool:[a-z]*")"
pb "zpool offline $TP /var/tmp/$TP-b"
check_has "the pool is degraded by the kernel's account" DEGRADED "$(pb "zpool list -H -o health $TP")"
if wait_health 120 "disk-pool:$TP"; then pass "disk-pool:$TP is raised for the degraded pool"; else fail "no disk-pool:$TP in 120 s"; fi
health | grep -i "disk-" | cut -c1-300
mode fail
if wait_health 120 disk-zpool-unreadable; then pass "zpool failing: unreadable raised"; else fail "no unreadable alarm"; fi
h=$(health)
check_has "and the pool alarm is kept" "disk-pool:$TP" "$h"
check_has "and says it was not read" "not-read-since" "$(pb "flint get /system/health 2>&1" | tr -s ' ' )"
mode real
wait_health 120 '!disk-zpool-unreadable' && pass "unreadable cleared" || fail "unreadable stayed"
check_has "the pool alarm is still there while the pool is degraded" "disk-pool:$TP" "$(health)"
pb "zpool online $TP /var/tmp/$TP-b"
sleep 5
check_has "the kernel says the pool is healthy again" ONLINE "$(pb "zpool list -H -o health $TP")"
if wait_health 120 "!disk-pool:$TP"; then pass "the pool alarm clears when the pool is healthy"; else fail "disk-pool:$TP stayed after the pool was healthy"; fi

note "d. /system/health: severity, acknowledge, unacknowledge, audited"
pb "zpool offline $TP /var/tmp/$TP-b"
wait_health 120 "disk-pool:$TP" || fail "no pool alarm to acknowledge"
h=$(health)
echo "$h" | grep -B2 -A12 "disk-pool:$TP" | head -30
check_has "the list gives a severity" "severity" "$h"
check_has "the degraded pool alarm has severity error, in the table" " error " "$(pb '/usr/bin/flint /system/health print 2>&1' | grep "disk-pool:$TP")"
check_hasnt "control: nothing is acknowledged before" '"acknowledged": true' "$h"
# The audit read gives 200 entries a page, oldest first, and this test's own logins take the log past
# that, so the entries the acknowledgement writes are read after the last sequence number before it.
mark=$(pb 'i=0; s=0; while [ $i -lt 1000 ]; do n=$(flint audit after=$s 2>/dev/null | grep -o "\"seq\": [0-9]*" | tail -1 | grep -o "[0-9]*$"); [ -n "$n" ] || break; s=$n; i=$((i + 1)); done; echo $s')
case "$mark" in '' | *[!0-9]* | 0) fail "no audit sequence number to read after: '$mark'"; mark=0 ;; *) pass "the audit log's last entry before the acknowledgement is $mark" ;; esac
check_hasnt "control: no acknowledgement after it yet" '"event": "alarm.acknowledged"' "$(pb "flint audit after=$mark 2>&1")"
pb "flint /system/health acknowledge id=disk-pool:$TP comment=lab-smoke"
a=$(health)
check_has "after the acknowledgement, one alarm reads acknowledged: true" '"acknowledged": true' "$a"
check_has "and still listed" "disk-pool:$TP" "$a"
check_has "with who and why" "lab-smoke" "$a"
check_has "the history has the acknowledgement" "acknowledged" "$(pb 'flint get /system/health/history 2>&1')"
pb "flint /system/health unacknowledge id=disk-pool:$TP"
check_has "the history has the unacknowledgement" "unacknowledged" "$(pb 'flint get /system/health/history 2>&1')"
a=$(pb "flint audit after=$mark 2>&1")
check_hasnt "the read starts after the mark" "\"seq\": $mark," "$a"
check_has "the audit log holds the acknowledgement" '"event": "alarm.acknowledged"' "$a"
check_has "and the unacknowledgement" '"event": "alarm.unacknowledged"' "$a"
control=$(pb "flint /system/health acknowledge id=no-such-alarm 2>&1")
check_has "control: an alarm that is not raised is refused" "no alarm no-such-alarm is raised" "$control"
echo "refusal said: $control" | cut -c1-200
pb "zpool online $TP /var/tmp/$TP-b"
wait_health 120 "!disk-pool:$TP" || fail "the pool alarm stayed"

note "tidying up"
cleanup
check "the real zpool is back at the core's path" "" "$(pb "test -e $ZP.real && echo still-wrapped")"
results

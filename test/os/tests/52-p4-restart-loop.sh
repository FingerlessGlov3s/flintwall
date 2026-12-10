#!/bin/sh
# Repeats the log-dataset cycle (51 part a) and the designed restarts (51 part b) on one box, to see
# whether the core ever fails to take over after them (seen once in five runs of 51). On a failure it
# prints the core's log, run-core's state, the restart note, rc-status and ps. ROUNDS is 12.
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


ROUNDS=${ROUNDS:-12}
bad=0
diag() {
	note "DIAGNOSTICS at round $1: $2"
	for c in '/usr/libexec/flintwall/core-state' 'ps w | grep -E "[f]lintwalld|[r]un-core|[s]upervise|[l]ogd"' 'ls -l /run/flintwall/core-restart; cat /run/flintwall/core-restart' 'rc-status -a 2>&1 | grep -E "flintwall|fw-"' 'tail -n 15 /var/log/flintwalld.log' 'tail -n 15 /run/flintwall/flintwalld.log' 'tail -n 12 /var/log/flintwall-boot.log' 'dmesg | grep -a flintwall: | tail -n 12'; do
		note "-- $c"
		pb "$c 2>&1; true" 2>&1 | head -n 25 | cut -c1-300
	done
}
r=0
while [ "$r" -lt "$ROUNDS" ]; do
	r=$((r + 1))
	note "round $r"
	# part a: the log dataset away and back, both services restarted
	pb 'rc-service flintwalld stop; rc-service flintwall-logd stop' >/dev/null 2>&1
	pb 'zfs unmount zroot/data/log' >/dev/null 2>&1
	pb 'rc-service flintwall-logd start; rc-service flintwalld start' >/dev/null 2>&1
	wait_pid 30 flintwalld >/dev/null || { fail "round $r: no core after the start with no log dataset"; diag "$r" "start"; bad=$((bad + 1)); }
	wait_core 120 >/dev/null 2>&1 || { fail "round $r: no take-over with no log dataset"; diag "$r" "a"; bad=$((bad + 1)); }
	pb 'rc-service flintwalld stop; rc-service flintwall-logd stop; zfs mount zroot/data/log; rc-service flintwall-logd start; rc-service flintwalld start' >/dev/null 2>&1
	wait_core 120 >/dev/null 2>&1 || { fail "round $r: no take-over after the dataset came back"; diag "$r" "a2"; bad=$((bad + 1)); }
	# part b: seven designed restarts
	RC=$(pb "ps w | grep '[r]un-core' | head -n 1 | awk '{print \$1}'")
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
			fail "round $r: restart $n: no new core in 40 s"
			diag "$r" "restart $n"
			bad=$((bad + 1))
			break
		}
	done
	if wait_core 120 >/dev/null 2>&1; then
		pass "round $r: seven restarts, and the core took the firewall over (run-core $RC)"
	else
		fail "round $r: the core did not take over after the seven restarts"
		diag "$r" "after b"
		bad=$((bad + 1))
	fi
	old=$(pb 'pidof flintwalld' | cut -d' ' -f1)
	pb "kill -KILL $old"
	if wait_pid 40 flintwalld >/dev/null && wait_core 120 >/dev/null 2>&1; then
		pass "round $r: after a kill -9 the supervisor's restart took over"
	else
		fail "round $r: no take-over after a kill -9"
		diag "$r" "kill"
		bad=$((bad + 1))
	fi
done
note "rounds $ROUNDS, failures $bad"
results

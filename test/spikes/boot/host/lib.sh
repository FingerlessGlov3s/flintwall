# Helpers for the tests. Sourced on the Proxmox host, which has qm and the serial socket.
#
# Tests must be able to fail, so each one checks what it expected with pass/fail, and uses evidence
# from the serial log and the box itself rather than assuming.

VMID=${VMID:-902}
BOX=${BOX:-10.90.0.11}
WORK=${WORK:-/root/flintwall-boot}
LOG=$WORK/serial-$VMID.log
FIFO=$WORK/serial-$VMID.fifo
SSH_OPTS="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=3"
FAILED=0

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILED=1; }
note() { echo "--- $(date +%H:%M:%S) $*"; }
box() { ssh $SSH_OPTS "root@$BOX" "$@"; }

# Starts the serial logger if it isn't running. Everything after this is on the record.
serial_start() {
	pgrep -f "serial.py $VMID " >/dev/null && return 0
	nohup python3 "$WORK/host/serial.py" "$VMID" "$LOG" "$FIFO" >/dev/null 2>&1 &
	sleep 0.3
}
serial_stop() { pkill -f "serial.py $VMID " || true; }
# Marks the log, and remembers where. serial_wait only looks at what comes after.
serial_mark() {
	echo "$(date +%H:%M:%S.000) ===== $* =====" >>"$LOG"
	MARK=$(wc -l <"$LOG")
}
serial_since() { tail -n +"$((MARK + 1))" "$LOG"; }
# serial_wait <regex> <seconds>: waits for a line after the mark. Prints seconds taken.
serial_wait() {
	_start=$(date +%s)
	while [ $(($(date +%s) - _start)) -lt "$2" ]; do
		if serial_since | grep -qE -- "$1"; then
			echo $(($(date +%s) - _start))
			return 0
		fi
		sleep 0.5
	done
	return 1
}
# Sends keystrokes to the console. printf format, so "\r" is Enter.
serial_send() { printf "$1" >"$FIFO"; }

# wait_ssh <seconds>: returns when the box answers SSH
wait_ssh() {
	_start=$(date +%s)
	while [ $(($(date +%s) - _start)) -lt "$1" ]; do
		box true 2>/dev/null && return 0
		sleep 1
	done
	return 1
}
# wait_down <seconds>: returns when the box stops answering
wait_down() {
	_start=$(date +%s)
	while [ $(($(date +%s) - _start)) -lt "$1" ]; do
		box true 2>/dev/null || return 0
		sleep 1
	done
	return 1
}

status() { box fw-status; }
status_get() { box fw-status | sed -n "s/^$1=//p"; }

# expect_be <dataset> <seconds>: passes if the box comes up on that root
expect_be() {
	if ! wait_ssh "$2"; then
		fail "no SSH within $2 s, expected $1"
		return 1
	fi
	_root=$(status_get root)
	if [ "$_root" = "$1" ]; then
		pass "running $_root"
	else
		fail "running $_root, expected $1"
		return 1
	fi
}

results() {
	if [ "$FAILED" -eq 0 ]; then echo "RESULT: all passed"; else echo "RESULT: FAILED"; fi
	exit "$FAILED"
}

# One test drives a VM at a time. Sourced by lib.sh, and by its own test.
#
# Round 12 had a box installed and powered down under test 15 by something else driving the VM. The
# first lock, flock on a descriptor, was inherited by serial.py, which the tests start in the
# background and which outlives them, so the next test found the lock held, and named itself as the
# holder (round 14). This one is a directory holding the owner's pid, which nothing inherits:
#
#   - the run that takes it exports FW_VM_LOCK_OWNER, so anything it starts that sources lib.sh again
#     is the same run, and doesn't take it twice;
#   - a lock whose owner isn't running any more is stale, and is taken over, with a line saying so;
#   - it's released when the run that took it exits.
#
#   vm_lock <work dir> <vmid>     0 if this run has it, 1 with the holder named if another has
#   vm_unlock                     releases it. A script that sets its own EXIT trap replaces the one
#                                 vm_lock set, so its trap must call this.
#
# The owner's pid is kept with its start time (field 22 of /proc/<pid>/stat), so a pid the system has
# since given to another process doesn't make a stale lock look held.

_vm_starttime() { sed 's/^.*) //' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f20; }

vm_unlock() {
	if [ -n "${_VM_LOCK_DIR:-}" ] && [ "$(cat "$_VM_LOCK_DIR/pid" 2>/dev/null)" = "$$" ]; then
		rm -rf "$_VM_LOCK_DIR"
	fi
}

vm_lock() {
	_dir=$1/vm-$2.lock.d
	if [ -n "${FW_VM_LOCK_OWNER:-}" ] && [ "$(cat "$_dir/pid" 2>/dev/null)" = "$FW_VM_LOCK_OWNER" ]; then
		return 0
	fi
	mkdir -p "$1"
	if ! mkdir "$_dir" 2>/dev/null; then
		_owner=$(cat "$_dir/pid" 2>/dev/null)
		_then=$(cat "$_dir/starttime" 2>/dev/null)
		if [ -n "$_owner" ] && kill -0 "$_owner" 2>/dev/null && { [ -z "$_then" ] || [ "$_then" = "$(_vm_starttime "$_owner")" ]; }; then
			echo "FAIL: another test is driving VM $2: pid $_owner, since $(cat "$_dir/started" 2>/dev/null), running: $(tr '\0' ' ' <"/proc/$_owner/cmdline" 2>/dev/null | cut -c1-200)"
			return 1
		fi
		echo "vm_lock: the lock on VM $2 was left by pid ${_owner:-unknown}, which isn't running: taking it"
		rm -rf "$_dir"
		mkdir "$_dir" || return 1
	fi
	echo "$$" >"$_dir/pid"
	date -u +%FT%TZ >"$_dir/started"
	_vm_starttime "$$" >"$_dir/starttime"
	_VM_LOCK_DIR=$_dir
	FW_VM_LOCK_OWNER=$$
	export FW_VM_LOCK_OWNER
	# shellcheck disable=SC2064
	trap vm_unlock EXIT
	return 0
}

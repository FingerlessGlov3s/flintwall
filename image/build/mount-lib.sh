# Sourced by build-rootfs.sh. The build bind-mounts the host's /dev into the tree it is
# building; if a step fails with that mounted, the next run's rm -rf of the tree would walk through
# it and unlink the host's device nodes.
#
# fw_clear_tree DIR unmounts whatever is mounted below DIR (deepest first), and only when none is
# left removes DIR. If one won't unmount it deletes nothing and returns 1.
# $MOUNTS_FILE is the mount table, /proc/self/mounts unless a test says otherwise.

# fw_mounts_under DIR: the mount points below DIR, deepest first.
fw_mounts_under() {
	_d=$(cd "$1" 2>/dev/null && pwd -P) || return 0
	awk -v d="$_d" '{ p = $2; gsub(/\040/, " ", p); if (index(p, d "/") == 1) print p }' "${MOUNTS_FILE:-/proc/self/mounts}" | sort -r
}

fw_clear_tree() {
	[ -n "$1" ] && [ "$1" != / ] || {
		echo "fw_clear_tree: refusing '$1'" >&2
		return 1
	}
	[ -e "$1" ] || return 0
	for _m in $(fw_mounts_under "$1"); do
		umount "$_m" || {
			echo "fw_clear_tree: $_m is still mounted and won't unmount: nothing under $1 was deleted" >&2
			return 1
		}
	done
	[ -z "$(fw_mounts_under "$1")" ] || {
		echo "fw_clear_tree: something is still mounted under $1: nothing was deleted" >&2
		return 1
	}
	rm -rf "$1"
}

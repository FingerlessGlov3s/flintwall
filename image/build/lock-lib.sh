# Sourced by build-container-component.sh. The libraries linked statically into the container runtime,
# its compiler and the Go toolchain are whatever the builder's mirror has that day, so two builds of the
# same component version could sign different bytes, and after an advisory for one of them nobody could
# say which version a shipped runtime holds. The image's own packages have packages.lock for
# this; the component has the same: a list of name-version lines, checked before anything is built.

lock_die() {
	echo "lock: $*" >&2
	exit 1
}

# lock_lines FILE: the lines of a lock file that name something: no comments, no blanks.
lock_lines() {
	grep -v '^[[:space:]]*\(#\|$\)' "$1" | sort
}

# lock_check LOCK ACTUAL: ACTUAL, the versions this builder has, must be exactly what LOCK says. A lock
# with nothing in it fails, as does any difference, so a builder that has moved stops the build rather
# than make bytes nobody recorded.
lock_check() {
	[ -f "$1" ] || lock_die "$1 isn't there"
	[ -n "$(lock_lines "$1")" ] || lock_die "$1 names no versions: run the build once with UPDATE_MANIFEST=1 on the builder and copy the lock it writes back"
	lock_lines "$1" >"$2.locked.$$"
	lock_lines "$2" >"$2.actual.$$"
	if ! diff -u "$2.locked.$$" "$2.actual.$$" >&2; then
		rm -f "$2.locked.$$" "$2.actual.$$"
		lock_die "this builder's versions differ from $(basename "$1"). UPDATE_MANIFEST=1 takes the new ones on purpose, after reading what changed"
	fi
	rm -f "$2.locked.$$" "$2.actual.$$"
}

# lock_pkg_versions PKG...: "name-version" for each installed package, exactly one line each, from
# LOCK_APK_INFO (apk list -I by default).
lock_pkg_versions() {
	for _p in "$@"; do
		# apk-tools 3 (Alpine 3.24) prints a description for apk info -v, so the list of installed packages is
		# read: its first field is name-version, and only the package of exactly this name is kept.
		_v=$(${LOCK_APK_INFO:-apk list -I} "$_p" | awk -v p="$_p" 'index($1, p "-") == 1 && substr($1, length(p) + 2, 1) ~ /[0-9]/ { print $1 }')
		[ -n "$_v" ] && [ "$(printf '%s\n' "$_v" | wc -l)" -eq 1 ] || lock_die "$_p: expected one installed version, got '$_v'"
		printf '%s\n' "$_v"
	done
}

# lock_binary_go_version FILE: the Go version a program was built with, such as go1.27.3, read from the
# build information the toolchain writes into it (the "\xff Go buildinf:" header, 16-byte aligned, then
# the version as a length-prefixed string), so the builder needs no Go. Prints nothing and fails when the
# file has none. python3 reads it, and the file's bytes are only ever read.
lock_binary_go_version() {
	python3 - "$1" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
magic = b"\xff Go buildinf:"
i = data.find(magic)
while i >= 0 and i % 16:
    i = data.find(magic, i + 1)
if i < 0 or len(data) < i + 34:
    sys.exit(1)
if not data[i + 15] & 2:  # flag: the version and modinfo follow the header inline (Go 1.18 and later)
    sys.exit(1)
j, n, shift = i + 32, 0, 0
while True:
    b = data[j]
    j += 1
    n |= (b & 0x7f) << shift
    if b < 0x80:
        break
    shift += 7
v = data[j:j + n].decode("ascii", "strict")
if not v.startswith("go1.") or not all(c.isalnum() or c == "." for c in v):
    sys.exit(1)
print(v)
PY
}

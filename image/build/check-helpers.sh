#!/bin/sh
# Every program the core runs by default must be in the image. A missing one is a setting that
# exists and never works, with nothing at build or boot to say so: this is how fw-notify was missed, and
# how BIRD and keepalived were left out after M11 and M12 were built, so HA could not be turned on
# (A-1700). Reads every absolute path to a program in the non-test Go sources of cmd/flintwalld (the
# flags' defaults) and internal/ (the subsystems' own defaults).
#
#   sh check-helpers.sh <rootfs> <source tree> [<branch's absent list>]
#
# KNOWN_GAPS are programs that are deliberately not in the image yet, each with where it is tracked.
# They are named in the output every build, never skipped quietly. A program not listed fails: since
# A-1747 that is every program, fw-addon-run too, so none is a known gap now. Another
# Alpine branch's image (A-603) may leave more out on purpose, listed in its own helpers.absent as
# "<path> <reason>" lines (v3.23's test fixture has no BIRD or keepalived, A-1699): warned the same way.
set -eu
R=${1:?rootfs}
SRC=${2:?source tree}
# Each is deliberately absent, with the reason. Warned about on every build.
KNOWN_GAPS=""
ABSENT=${3:-}
if [ -n "$ABSENT" ]; then
	[ -f "$ABSENT" ] || {
		echo "check-helpers: no $ABSENT" >&2
		exit 1
	}
	KNOWN_GAPS="$KNOWN_GAPS $(awk '!/^#/ && NF { sub(/^\//, "", $1); print $1 }' "$ABSENT" | tr '\n' ' ')"
fi
gap_reason() {
	if [ -n "$ABSENT" ] && awk -v p="/$1" '$1 == p { found = 1 } END { exit !found }' "$ABSENT"; then
		awk -v p="/$1" '$1 == p { $1 = ""; sub(/^ /, ""); print "this branch leaves it out: " $0 }' "$ABSENT"
		return
	fi
	:
}
for d in cmd/flintwalld internal; do
	[ -d "$SRC/$d" ] || {
		echo "check-helpers: no $SRC/$d to read the programs from: the scan would miss some" >&2
		exit 1
	}
done

missing=""
find "$SRC/cmd/flintwalld" "$SRC/internal" -name '*.go' ! -name '*_test.go' -exec grep -hEo '"/usr/(s?bin|libexec/flintwall)/[A-Za-z0-9._-]+"' {} + |
	tr -d '"' | sort -u >"${TMPDIR:-/tmp}/helpers.$$" || true
trap 'rm -f "${TMPDIR:-/tmp}/helpers.$$"' EXIT
[ -s "${TMPDIR:-/tmp}/helpers.$$" ] || {
	echo "check-helpers: found no programs named in $SRC/cmd/flintwalld or $SRC/internal: the scan is broken" >&2
	exit 1
}
while read -r p; do
	rel=${p#/}
	if [ -e "$R/$rel" ] || [ -L "$R/$rel" ]; then continue; fi
	case " $KNOWN_GAPS " in
	*" $rel "*) echo "check-helpers: WARNING $p isn't in the image yet (known gap: $(gap_reason "$rel"))" >&2 ;;
	*) missing="$missing $p" ;;
	esac
done <"${TMPDIR:-/tmp}/helpers.$$"
# Programs fw-platform runs by name, which the scan above (absolute paths in the core's sources) does not see. zdb
# tells a pool member's own disk from a new disk that took its name: without it the image brings back the fault of
# a replace by a dead drive's serial naming the wrong disk, with nothing to say so.
for rel in usr/sbin/zdb; do
	if [ ! -e "$R/$rel" ] && [ ! -L "$R/$rel" ]; then missing="$missing /$rel"; fi
done
if [ -n "$missing" ]; then
	echo "check-helpers: the core runs programs the image does not have:$missing" >&2
	exit 1
fi
echo "check-helpers: every program the core names is in the image ($(wc -l <"${TMPDIR:-/tmp}/helpers.$$") read)"

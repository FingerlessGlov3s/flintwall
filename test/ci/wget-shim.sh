#!/bin/sh
# The wget the builder VM has first on its PATH (test/ci/vm-prepare.sh puts it there, with REAL_WGET set to
# BusyBox's): it sends Alpine's GitLab aports URLs to Alpine's GitHub mirror of aports, as GitLab answers a
# hosted runner with HTTP 418 (the build scripts check every file against image/build/supply.pins, so where it
# comes from doesn't matter), and tries a failed fetch again, three more times at 5, 15 and 45 seconds, since an
# upstream host answered one run's fetch with HTTP 403 and the same URLs 200 every time after (REL-BUILD-1).
# A fetch that still fails fails the build, and each failure is said.
for a; do
	shift
	case $a in
	https://gitlab.alpinelinux.org/alpine/aports/-/raw/*) a=https://raw.githubusercontent.com/alpinelinux/aports/${a#https://gitlab.alpinelinux.org/alpine/aports/-/raw/} ;;
	esac
	set -- "$@" "$a"
done
: "${REAL_WGET:?}"
for wait in 5 15 45 0; do
	"$REAL_WGET" "$@" && exit 0
	rc=$?
	[ "$wait" != 0 ] || exit "$rc"
	echo "wget $* failed ($rc): trying again in $wait s" >&2
	sleep "$wait"
done

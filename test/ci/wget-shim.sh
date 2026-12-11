#!/bin/sh
# The wget the builder VM has first on its PATH (test/ci/vm-prepare.sh puts it there, with REAL_WGET set to
# BusyBox's): it sends Alpine's GitLab aports URLs to Alpine's GitHub mirror of aports, as GitLab answers a
# hosted runner with HTTP 418 (the build scripts check every file against image/build/supply.pins, so where it
# comes from doesn't matter), and tries a failed fetch again, three more times at 5, 15 and 45 seconds, since an
# upstream host answered one run's fetch with HTTP 403 and the same URLs 200 every time after (REL-BUILD-1).
# A fetch of the plain form the build scripts use ("-q [-T secs] -O file url") goes through curl when the builder
# has it, not BusyBox's wget: gitlab.nic.cz answered BusyBox's wget in the builder VM with 403 on every try, a minute
# apart (run 48676612450), and curl and GNU wget, from the same hosted runner, with 200 every time (fetch-test).
# Anything else (a flag not listed here, as abuild's own fetches may carry) is left to BusyBox's wget.
# A fetch that still fails fails the build, and each failure is said.
for a; do
	shift
	case $a in
	https://gitlab.alpinelinux.org/alpine/aports/-/raw/*) a=https://raw.githubusercontent.com/alpinelinux/aports/${a#https://gitlab.alpinelinux.org/alpine/aports/-/raw/} ;;
	esac
	set -- "$@" "$a"
done
: "${REAL_WGET:?}"
use_curl=0
if command -v curl >/dev/null 2>&1; then
	out="" url="" skip="" ok=1
	for a; do
		case $skip in
		O) out=$a skip="" ; continue ;;
		T) skip="" ; continue ;;
		esac
		case $a in
		-q) ;;
		-O) skip=O ;;
		-T) skip=T ;;
		-*) ok=0 ;;
		*) [ -z "$url" ] && url=$a || ok=0 ;;
		esac
	done
	[ "$ok" = 1 ] && [ -n "$out" ] && [ -n "$url" ] && use_curl=1
fi
fetch() {
	if [ "$use_curl" = 1 ]; then curl -fsSL -o "$out" "$url"; else "$REAL_WGET" "$@"; fi
}
for wait in 5 15 45 0; do
	fetch "$@" && exit 0
	rc=$?
	[ "$wait" != 0 ] || exit "$rc"
	echo "wget $* failed ($rc): trying again in $wait s" >&2
	sleep "$wait"
done

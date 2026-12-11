#!/bin/sh
# The wget the builder VM has first on its PATH (test/ci/vm-prepare.sh installs it, with REAL_WGET set to
# BusyBox's wget). The build scripts call wget as "wget -q [-T secs] -O file url", and the shim does three
# jobs between them and the network, because a hosted runner is not an ordinary client:
#
#   1. Alpine's GitLab answers a hosted runner with HTTP 418, so a URL of its aports (https://gitlab.alpinelinux.org/
#      alpine/aports/-/raw/<ref>/<path>) is read from Alpine's GitHub copy of aports instead. Where a recipe comes
#      from doesn't matter to what is built: the build scripts check every file against image/build/supply.pins.
#   2. A fetch of the plain form above goes through curl when the builder has it. gitlab.nic.cz answered
#      BusyBox's wget in the builder VM with HTTP 403 on every try, a minute apart, and curl from the same runner
#      with 200 every time (REL-BUILD-1). Anything else (a flag this doesn't know, as abuild's own fetches may
#      carry) is left to BusyBox's wget.
#   3. A fetch that fails is tried again, three more times, after 5, 15 and 45 seconds, since an upstream host
#      once answered one run with a 403 and the same URLs with 200 on every try after. A fetch that still fails
#      exits with its client's own status, so the build stops.
#
# Each try is said on one line on standard error, with the client that made it, so a build's log shows the route:
# one line for a fetch that worked first time, and a line more for each retry. Tested by test/image/wget-shim-test.sh.
: "${REAL_WGET:?}"
log() { echo "wget-shim: $*" >&2; }

gitlab=https://gitlab.alpinelinux.org/alpine/aports/-/raw/
github=https://raw.githubusercontent.com/alpinelinux/aports/
note=""
for a; do
	shift
	case $a in
	"$gitlab"*)
		a=$github${a#"$gitlab"}
		note=" (aports from GitHub's copy)"
		;;
	esac
	set -- "$@" "$a"
done

# The plain form: -q, -T <n>, -O <file>, one URL, nothing else.
use_curl=0
out="" url=""
if command -v curl >/dev/null 2>&1; then
	skip="" ok=1
	for a; do
		case $skip in
		O)
			out=$a skip=""
			continue
			;;
		T)
			skip=""
			continue
			;;
		esac
		case $a in
		-q) ;;
		-O) skip=O ;;
		-T) skip=T ;;
		-*) ok=0 ;;
		*)
			if [ -z "$url" ]; then url=$a; else ok=0; fi
			;;
		esac
	done
	[ -z "$skip" ] && [ "$ok" = 1 ] && [ -n "$out" ] && [ -n "$url" ] && use_curl=1
fi

if [ "$use_curl" = 1 ]; then client=curl; else client="busybox wget"; fi
fetch() {
	if [ "$use_curl" = 1 ]; then curl -fsSL -o "$out" "$url"; else "$REAL_WGET" "$@"; fi
}
what=$url
[ -n "$what" ] || for what; do :; done
tries=0
for wait in 5 15 45 0; do
	tries=$((tries + 1))
	rc=0
	fetch "$@" || rc=$?
	if [ "$rc" = 0 ]; then
		log "$what: $client, try $tries, ok$note"
		exit 0
	fi
	if [ "$wait" = 0 ]; then
		log "$what: $client, try $tries, failed ($rc), giving up$note"
		exit "$rc"
	fi
	log "$what: $client, try $tries, failed ($rc), trying again in $wait s$note"
	sleep "$wait"
done

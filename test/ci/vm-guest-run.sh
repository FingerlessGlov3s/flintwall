#!/bin/sh
# Runs inside the CI VM, as root, from the copy of the checkout in /root/src: started by the VM's
# /usr/local/sbin/flintwall-ci-boot (made by test/ci/vm-prepare.sh), which vm-test.sh boots. Checks the
# VM is what it should be, runs go test with the toolchain go.mod pins and FLINTWALL_TEST_PRIVILEGED=1,
# and writes the results to the share, /mnt/ci/out:
#
#   rc            go test's exit code, or 90 and up if the run couldn't start (said on the console)
#   go-test.json  go test -json, everything
#   go-test.log   the same as text, as go test -v would print it
#   summary.txt   counts, failed packages and tests, and skipped tests
#   dmesg.txt     the kernel's log
#
# The console shows each package's result, and the output of every test that fails or skips, as it
# happens; a passing test's output is only in the files.
set -u
CI=/mnt/ci
OUT=$CI/out
SRC=/root/src
export HOME=/root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
GO_TEST_ARGS="-count=1 -timeout 40m ./..."
SAVE_GOCACHE=0
# shellcheck disable=SC1091
[ -f "$CI/env" ] && . "$CI/env"
mkdir -p "$OUT"

say() { echo "== $(date -u +%H:%M:%S) $*"; }
stop() {
	echo "vm-guest-run: $2" >&2
	echo "$1" >"$OUT/rc"
	dmesg >"$OUT/dmesg.txt" 2>&1
	exit 0
}

say "checking the VM"
[ "$(id -u)" = 0 ] || stop 90 "not root"
branch=$(sed -n 's/^ALPINE_BRANCH=v//p' "$SRC/image/platform.conf")
case "$(cat /etc/alpine-release)" in "$branch".*) ;; *) stop 90 "Alpine $(cat /etc/alpine-release), not the image's $branch" ;; esac
case "$(uname -r)" in *-lts) ;; *) stop 90 "kernel $(uname -r), not linux-lts" ;; esac
# IPv6 on, with an address on lo: the tests cover both families.
[ -e /proc/net/if_inet6 ] || stop 90 "the kernel has no IPv6"
[ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6)" = 0 ] || stop 90 "IPv6 is disabled"
ip -6 addr show dev lo | grep -q 'inet6 ::1/128' || stop 90 "lo has no ::1"
grep -q ' /sys/fs/cgroup cgroup2 ' /proc/mounts || stop 90 "cgroup2 isn't mounted on /sys/fs/cgroup"
ip netns add ci-probe && ip netns del ci-probe || stop 90 "can't make a network namespace"
nft list ruleset >/dev/null || stop 90 "nft can't read the ruleset"
for p in bird keepalived libnetfilter_conntrack; do
	v=$(apk info -v 2>/dev/null | grep -E "^$p-[0-9][^-]*-r[0-9]+$")
	case $v in *-r1[0-9][0-9]) ;; *) stop 90 "$p is '$v', not our build" ;; esac
	echo "ours: $v"
done
echo "Alpine $(cat /etc/alpine-release), kernel $(uname -r), $(nproc) CPUs, $(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo) MiB"
ip -br addr

say "Go"
if [ -f "$CI/in/gocache.tar.zst" ]; then
	zstd -q -dc "$CI/in/gocache.tar.zst" | tar -C / -xf - || echo "Go's caches didn't unpack: starting without them"
fi
export GOPATH=/root/go GOMODCACHE=/root/go/pkg/mod GOCACHE=/root/.cache/go-build
# As the image's binaries are built (run-all.sh, run-net-tests.sh): no cgo.
export CGO_ENABLED=0
# Exactly the toolchain go.mod names, which Go fetches and checks against its checksum database;
# Alpine's go only starts it, and the run stops if anything else would compile.
GOTOOLCHAIN=$(sed -n 's/^toolchain //p' "$SRC/go.mod")
[ -n "$GOTOOLCHAIN" ] || stop 91 "go.mod names no toolchain"
export GOTOOLCHAIN
have=$(go -C "$SRC" env GOVERSION) || stop 91 "go can't start $GOTOOLCHAIN"
[ "$have" = "$GOTOOLCHAIN" ] || stop 91 "go is $have, not the pinned $GOTOOLCHAIN"
go -C "$SRC" version
go -C "$SRC" mod download || stop 91 "the modules didn't download"

say "go test -json $GO_TEST_ARGS (FLINTWALL_TEST_PRIVILEGED=1)"
export FLINTWALL_TEST_PRIVILEGED=1
start=$(date +%s)
# go test's exit code goes through a file, as the pipe's is the filter's. The filter (jq, then awk)
# keeps each test's output until it ends, and prints it only if the test failed or skipped; output
# outside a test (package results, build errors) is printed at once, and tests still running when
# the stream ends are printed with what they said.
# shellcheck disable=SC2086
{
	go -C "$SRC" test -json $GO_TEST_ARGS
	echo $? >/root/go-test.rc
} 2>&1 | tee "$OUT/go-test.json" |
	jq -R -r --unbuffered '. as $l | try (fromjson | [.Action // "", .Package // .ImportPath // "", .Test // "", ((.Output // "") | rtrimstr("\n"))] | @tsv) catch ("raw\t\t\t" + ($l | gsub("\t"; " ")))' |
	awk -F '\t' '
		function unesc(s) { gsub(/\\\\/, "\001", s); gsub(/\\t/, "\t", s); gsub(/\\n/, "\n", s); gsub(/\\r/, "\r", s); gsub(/\001/, "\\", s); return s }
		{
			a = $1; k = $2 " " $3; o = unesc($4)
			if (a == "raw") { print o; fflush(); next }
			if ($3 == "") { if ((a == "output" || a == "build-output") && o != "PASS") { print o; fflush() } next }
			if (a == "output") { if (o !~ /^=== (RUN|PAUSE|CONT|NAME)/) buf[k] = buf[k] o "\n"; next }
			if (a == "pass") { delete buf[k]; next }
			if (a == "fail" || a == "skip") { printf "%s", buf[k]; fflush(); delete buf[k]; next }
		}
		END { for (k in buf) { print "--- DID NOT FINISH: " k; printf "%s", buf[k] } }'
rc=$(cat /root/go-test.rc 2>/dev/null || echo 92)
took=$(($(date +%s) - start))
say "go test exited $rc after ${took} s"

jq -j 'select(.Output) | .Output' "$OUT/go-test.json" >"$OUT/go-test.log" 2>/dev/null
{
	echo "go test -json $GO_TEST_ARGS: exit $rc after ${took} s, $(uname -r), Alpine $(cat /etc/alpine-release), $have"
	echo "tests:"
	jq -r 'select(.Test and (.Action == "pass" or .Action == "fail" or .Action == "skip")) | .Action' "$OUT/go-test.json" 2>/dev/null | sort | uniq -c
	echo "packages that failed:"
	jq -r 'select(.Test == null and .Action == "fail") | "  " + .Package' "$OUT/go-test.json" 2>/dev/null | sort -u
	jq -r 'select(.Action == "build-fail") | "  " + .ImportPath + " (build)"' "$OUT/go-test.json" 2>/dev/null | sort -u
	echo "tests that failed:"
	jq -r 'select(.Test and .Action == "fail") | "  " + .Package + " " + .Test' "$OUT/go-test.json" 2>/dev/null | sort
	echo "tests that skipped:"
	jq -r 'select(.Test and .Action == "skip") | "  " + .Package + " " + .Test' "$OUT/go-test.json" 2>/dev/null | sort
} >"$OUT/summary.txt"
dmesg >"$OUT/dmesg.txt" 2>&1

if [ "$SAVE_GOCACHE" = 1 ]; then
	say "saving Go's caches"
	go clean -testcache 2>/dev/null
	tar -C / -cf - root/go/pkg/mod root/.cache/go-build | zstd -q -T0 -3 -o "$OUT/gocache.tar.zst" -f ||
		echo "Go's caches weren't saved"
fi
echo "$rc" >"$OUT/rc"

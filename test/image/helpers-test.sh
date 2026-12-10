#!/bin/sh
# Tests: every helper program the core's flags name is in the image, and fw-notify and its
# user are built. check-helpers.sh is given a rootfs and the core's source and says what is missing.
#   sh test/image/helpers-test.sh
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
B=$here/image/build
fails=0
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }

# the build installs fw-notify, makes its user, and the test harness builds it
if grep -q 'BIN/fw-notify' "$B/build-rootfs.sh" && grep -q 'flintwall-notify:x:' "$B/build-rootfs.sh"; then
	ok "build-rootfs.sh installs fw-notify and makes flintwall-notify"; else bad "build-rootfs.sh installs fw-notify and makes flintwall-notify"; fi
grep -q 'cmd/fw-notify' "$here/test/os/run-all.sh" && ok "run-all.sh builds fw-notify" || bad "run-all.sh builds fw-notify"
[ -f "$B/check-helpers.sh" ] || { bad "image/build/check-helpers.sh exists"; echo "$fails failed"; exit 1; }

# a fake core source naming three helpers, and a fake rootfs
mkdir -p "$t/src/cmd/flintwalld" "$t/src/internal/x" "$t/r/usr/sbin" "$t/r/usr/libexec/flintwall"
cat >"$t/src/cmd/flintwalld/a.go" <<'EOS'
package main

var _ = flag.String("x-helper", "/usr/libexec/flintwall/fw-notify", "x")
var _ = flag.StringVar(&o.a, "a", "/usr/sbin/kea-dhcp4", "x")
var _ = flag.String("sock", "/run/flintwall/core.sock", "not a program")
EOS
cat >"$t/src/cmd/flintwalld/a_test.go" <<'EOS'
package main

var _ = "/usr/sbin/only-in-a-test"
EOS
: >"$t/r/usr/sbin/kea-dhcp4"
if sh "$B/check-helpers.sh" "$t/r" "$t/src" >"$t/out" 2>&1; then bad "a missing helper fails the check"; else ok "a missing helper fails the check"; fi
grep -q 'fw-notify' "$t/out" && ok "the missing helper is named" || bad "the missing helper is named"
grep -q 'only-in-a-test\|core.sock' "$t/out" && bad "test files and sockets are not helpers" || ok "test files and sockets are not helpers"
: >"$t/r/usr/libexec/flintwall/fw-notify"
# zdb is run by name from fw-platform, so the scan of the core's sources cannot see it: an image without it fails the
# build. Everything else is present here, so zdb is the only thing named.
if sh "$B/check-helpers.sh" "$t/r" "$t/src" >"$t/outz" 2>&1; then bad "an image with no zdb fails the check"; else
	grep -q '/usr/sbin/zdb' "$t/outz" && ok "an image with no zdb fails the check, naming it" || bad "an image with no zdb fails the check, naming it"
fi
: >"$t/r/usr/sbin/zdb"
sh "$B/check-helpers.sh" "$t/r" "$t/src" >/dev/null 2>&1 && ok "all present passes (positive control)" || bad "all present passes (positive control)"
# a program a subsystem names in internal/, not in a flag, is read too (A-1700: keepalived and BIRD's
# defaults are there), and its test files are not
cat >"$t/src/internal/x/x.go" <<'EOS'
package x

const keepalived = "/usr/sbin/keepalived"
EOS
cat >"$t/src/internal/x/x_test.go" <<'EOS'
package x

const y = "/usr/sbin/only-in-an-internal-test"
EOS
if sh "$B/check-helpers.sh" "$t/r" "$t/src" >"$t/out5" 2>&1; then bad "a program named only in internal/ is checked"; else
	grep -q '/usr/sbin/keepalived' "$t/out5" && ok "a program named only in internal/ is checked" || bad "a program named only in internal/ is checked"
fi
grep -q 'only-in-an-internal-test' "$t/out5" && bad "internal/'s test files are not read" || ok "internal/'s test files are not read"
: >"$t/r/usr/sbin/keepalived"
sh "$B/check-helpers.sh" "$t/r" "$t/src" >/dev/null 2>&1 && ok "control: with keepalived in the rootfs it passes" || bad "control: with keepalived in the rootfs it passes"
# a source tree with no internal/ is refused, as the scan would be short
mkdir -p "$t/nointernal/cmd/flintwalld" && cp "$t/src/cmd/flintwalld/a.go" "$t/nointernal/cmd/flintwalld/"
sh "$B/check-helpers.sh" "$t/r" "$t/nointernal" >"$t/out6" 2>&1 && bad "a tree with no internal/ is refused" || ok "a tree with no internal/ is refused"
# a listed gap is a warning, not a failure, and is named; an unlisted missing program still fails
mkdir -p "$t/g/cmd/flintwalld" "$t/g/internal" "$t/empty/usr/sbin" && : >"$t/empty/usr/sbin/zdb"
printf 'package main

var _ = flag.String("b", "/usr/libexec/flintwall/fw-addon-run", "x")
' >"$t/g/cmd/flintwalld/a.go"
# fw-addon-run is no longer a gap either (A-1747): an image without it fails, and with it passes
if sh "$B/check-helpers.sh" "$t/empty" "$t/g" >"$t/out3" 2>&1; then bad "a missing fw-addon-run fails"; else
	grep -q 'does not have:.*fw-addon-run' "$t/out3" && ok "a missing fw-addon-run fails, and is named" || bad "a missing fw-addon-run fails, and is named"
fi
mkdir -p "$t/withrun/usr/libexec/flintwall" "$t/withrun/usr/sbin" && : >"$t/withrun/usr/libexec/flintwall/fw-addon-run" && : >"$t/withrun/usr/sbin/zdb"
sh "$B/check-helpers.sh" "$t/withrun" "$t/g" >/dev/null 2>&1 && ok "control: with fw-addon-run in the rootfs it passes" || bad "control: with fw-addon-run in the rootfs it passes"
# BIRD and keepalived are no longer gaps (A-1700): an image without either fails, naming it
for p in /usr/sbin/bird /usr/sbin/keepalived /usr/sbin/not-a-gap; do
	printf 'package main

var _ = flag.String("b", "%s", "x")
' "$p" >"$t/g/cmd/flintwalld/a.go"
	if sh "$B/check-helpers.sh" "$t/empty" "$t/g" >"$t/out4" 2>&1; then bad "a missing $p fails"; else
		grep -q "does not have:.*$p" "$t/out4" && ok "a missing $p fails, and is named" || bad "a missing $p fails, and is named"
	fi
done
# the real source against an empty rootfs fails and names fw-notify, so the scan sees the real flags
sh "$B/check-helpers.sh" "$t/empty" "$here" >"$t/out2" 2>&1
grep -q 'fw-notify' "$t/out2" && ok "the real core's flags are scanned" || bad "the real core's flags are scanned"
grep -q '/usr/sbin/bird' "$t/out2" && grep -q '/usr/sbin/keepalived' "$t/out2" && ok "the real core's BIRD and keepalived are scanned, and fail when missing" || bad "the real core's BIRD and keepalived are scanned, and fail when missing"
grep -q 'fw-addon-run' "$here/test/os/run-all.sh" && grep -q 'BIN/fw-addon-run' "$B/build-rootfs.sh" && ok "the build makes and installs fw-addon-run" || bad "the build makes and installs fw-addon-run"
grep -q 'check-helpers.sh' "$B/build-rootfs.sh" && ok "build-rootfs.sh runs the check" || bad "build-rootfs.sh runs the check"

# another branch's helpers.absent: a listed program warns with its reason and passes; the default
# branch, with no list, still fails on the same tree (A-1699)
printf 'package main

var _ = flag.String("b", "/usr/sbin/bird", "x")
' >"$t/g/cmd/flintwalld/a.go"
printf '# comment\n/usr/sbin/bird the fixture leaves it out\n' >"$t/absent"
if sh "$B/check-helpers.sh" "$t/empty" "$t/g" "$t/absent" >"$t/out7" 2>&1 && grep -q 'WARNING /usr/sbin/bird.*the fixture leaves it out' "$t/out7"; then ok "a branch's listed absence warns, with its reason, and passes"; else bad "a branch's listed absence warns, with its reason, and passes"; cat "$t/out7"; fi
sh "$B/check-helpers.sh" "$t/empty" "$t/g" >/dev/null 2>&1 && bad "control: without the list it fails" || ok "control: without the list it fails"
sh "$B/check-helpers.sh" "$t/empty" "$t/g" "$t/nosuchfile" >/dev/null 2>&1 && bad "a list that isn't there is refused" || ok "a list that isn't there is refused"
grep -q 'helpers.absent' "$B/build-rootfs.sh" && [ -f "$here/image/branches/v3.23/helpers.absent" ] && ok "build-rootfs.sh passes a branch's list, and v3.23 has one" || bad "build-rootfs.sh passes a branch's list, and v3.23 has one"
echo "$fails failed"
[ "$fails" -eq 0 ]

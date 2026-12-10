#!/bin/sh
# Tests: the container component's build dependencies are locked and checked as
# packages.lock is. A builder whose versions differ, or a lock with nothing in it, stops the build;
# the build script uses the check and records the versions beside the bundle.
#   sh test/image/lock-test.sh
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
B=$here/image/build
fails=0
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }
check() { sh -c ". '$B/lock-lib.sh'; lock_check '$1' '$2'" >/dev/null 2>&1; }

printf 'libcap-static-2.76-r0\nyajl-static-2.1.0-r7\ngo-go1.27.4\n' >"$t/actual"
printf '# a comment\n\ngo-go1.27.4\nlibcap-static-2.76-r0\nyajl-static-2.1.0-r7\n' >"$t/same"
printf 'libcap-static-2.76-r0\nyajl-static-2.1.0-r6\ngo-go1.27.4\n' >"$t/older"
printf 'libcap-static-2.76-r0\ngo-go1.27.4\n' >"$t/fewer"
printf '# nothing yet\n' >"$t/empty"

check "$t/same" "$t/actual" && ok "the same versions, in any order, with comments, pass (positive control)" || bad "the same versions pass (positive control)"
check "$t/older" "$t/actual" && bad "a library that moved is refused" || ok "a library that moved is refused"
check "$t/fewer" "$t/actual" && bad "a library the lock doesn't name is refused" || ok "a library the lock doesn't name is refused"
check "$t/empty" "$t/actual" && bad "a lock with no versions is refused" || ok "a lock with no versions is refused"
check "$t/nonesuch" "$t/actual" && bad "a missing lock is refused" || ok "a missing lock is refused"

# lock_pkg_versions: one line a package, and a package with none or two is an error.
printf '#!/bin/sh\ncase "$1" in a) echo a-1.0-r0;; b) ;; c) echo c-1; echo c-2;; esac\n' >"$t/fakeapk"
chmod +x "$t/fakeapk"
pv() { LOCK_APK_INFO="$t/fakeapk" sh -c ". '$B/lock-lib.sh'; lock_pkg_versions $*" 2>/dev/null; }
[ "$(pv a)" = "a-1.0-r0" ] && ok "an installed package gives its version (positive control)" || bad "an installed package gives its version (positive control)"
pv b >/dev/null && bad "a package that isn't installed is refused" || ok "a package that isn't installed is refused"
pv c >/dev/null && bad "a package with two versions is refused" || ok "a package with two versions is refused"

# apk-tools 3's list: one line a package with more after the name-version, and a package whose name only
# starts with the asked one (libcap and libcap-static) is not it.
printf '#!/bin/sh
case "$1" in gcc) echo "gcc-15.2.0-r5 x86_64 {gcc} (GPL-2.0-or-later) [installed]";; libcap) echo "libcap-static-2.78-r0 x86_64 {libcap} (BSD-3-Clause) [installed]";; esac
' >"$t/fakelist"
chmod +x "$t/fakelist"
pl() { LOCK_APK_INFO="$t/fakelist" sh -c ". '$B/lock-lib.sh'; lock_pkg_versions $*" 2>/dev/null; }
[ "$(pl gcc)" = "gcc-15.2.0-r5" ] && ok "a listed package gives name-version only (positive control)" || bad "a listed package gives name-version only (positive control)"
pl libcap >/dev/null && bad "a package that only shares a name prefix is not taken for it" || ok "a package that only shares a name prefix is not taken for it"

# A-2835: lock_binary_go_version reads the Go version out of a finished program's build information. The
# expected value is the toolchain that built the program (go env), which is independent of the reader.
if command -v go >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1 && python3 -c 'pass' >/dev/null 2>&1; then
	mkdir -p "$t/hello"
	printf 'module hello

go 1.21
' >"$t/hello/go.mod"
	printf 'package main

func main() { println("hi") }
' >"$t/hello/main.go"
	if (cd "$t/hello" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -ldflags "-s -w" -o "$t/hello.bin" .) >/dev/null 2>&1; then
		want=$(cd "$t/hello" && GOTOOLCHAIN=local go env GOVERSION)
		gv() { sh -c ". '$B/lock-lib.sh'; lock_binary_go_version '$1'" 2>/dev/null; }
		[ "$(gv "$t/hello.bin")" = "$want" ] && ok "a Go program's recorded version is read (positive control: $want)" || bad "a Go program's recorded version is read (wanted $want, got '$(gv "$t/hello.bin")')"
		gv "$B/lock-lib.sh" >/dev/null && bad "a file that isn't a Go program has no version" || ok "a file that isn't a Go program has no version"
		head -c 4096 "$t/hello.bin" >"$t/cut.bin"
		gv "$t/cut.bin" >/dev/null && bad "a program cut off before its build information has no version" || ok "a program cut off before its build information has no version"
		gv "$t/nonesuch" >/dev/null && bad "a missing file has no version" || ok "a missing file has no version"
		# Hand-made files: a header cut off right after the magic, a header whose flags say the version is not
		# inline (an old toolchain's), and a misaligned decoy header before the real one.
		python3 - "$t" <<'PY'
import sys
t = sys.argv[1]
m = b"\xff Go buildinf:"
def hdr(flags, ver, pad=16):
    return m + bytes([8, flags]) + b"\0" * 16 + bytes([len(ver)]) + ver + b"\0" * pad
open(t + "/cutmagic.bin", "wb").write(b"\0" * 64 + m + b"\x08\x02")
open(t + "/noninline.bin", "wb").write(b"\0" * 64 + hdr(0, b"go1.99.9"))
open(t + "/good.bin", "wb").write(b"\0" * 64 + hdr(2, b"go1.88.8"))
first = b"\0" * 65 + hdr(2, b"go1.99.9")
open(t + "/decoy.bin", "wb").write(first + b"\0" * (-len(first) % 16) + hdr(2, b"go1.88.8"))
PY
		[ "$(gv "$t/good.bin")" = "go1.88.8" ] && ok "a hand-made header is read (positive control)" || bad "a hand-made header is read (positive control)"
		gv "$t/cutmagic.bin" >/dev/null && bad "a header cut off after the magic has no version" || ok "a header cut off after the magic has no version"
		gv "$t/noninline.bin" >/dev/null && bad "a header whose version is not inline has no version" || ok "a header whose version is not inline has no version"
		[ "$(gv "$t/decoy.bin")" = "go1.88.8" ] && ok "a misaligned decoy header is skipped" || bad "a misaligned decoy header is skipped (got '$(gv "$t/decoy.bin")')"
	else
		echo "skip a Go program's recorded version: the test program didn't build"
	fi
else
	echo "skip a Go program's recorded version: needs go and python3"
fi

# the build uses it
grep -q 'lock_check "\$LOCK"' "$B/build-container-component.sh" && ok "the build checks the lock" || bad "the build checks the lock"
# A-2835: the builder compiles no Go. The build takes the finished flintwall-ctr and locks the Go version
# the binary records, never the output of a go command.
grep -v '^[[:space:]]*#' "$B/build-container-component.sh" | grep -Eq '(^|[[:space:](])go (build|env|version)([[:space:])]|$)|GOTOOLCHAIN' && bad "the build runs no go command" || ok "the build runs no go command"
grep -q '^: "${CTR_BINARY:?' "$B/build-container-component.sh" && ok "the build needs a finished flintwall-ctr" || bad "the build needs a finished flintwall-ctr"
grep -q 'echo "go-$CTR_GO"' "$B/build-container-component.sh" && grep -q 'CTR_GO=$(lock_binary_go_version "$CTR_BINARY")' "$B/build-container-component.sh" && ok "the locked Go version is the binary's" || bad "the locked Go version is the binary's"
grep -q 'containers-\$COMPONENT_VERSION.build' "$B/build-container-component.sh" && ok "the versions are recorded beside the bundle" || bad "the versions are recorded beside the bundle"
for p in libcap-static libseccomp-static yajl-static json-c-dev; do
	grep -q "$p" "$B/build-container-component.sh" && sed -n '/^LOCKED_PKGS=/p' "$B/build-container-component.sh" | grep -q "$p" && ok "$p is locked" || bad "$p is locked"
done

echo "$fails failed"
[ "$fails" -eq 0 ]

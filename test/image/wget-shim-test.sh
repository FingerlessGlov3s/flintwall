#!/bin/sh
# Tests: the wget the release build's builder VM has first on its PATH (test/ci/wget-shim.sh). curl, wget and
# sleep are stubs on a PATH of their own, so nothing is fetched and nothing waits, and each stub writes down
# how it was called. Every refusal has a positive control: the plain form goes to curl, and the same fetch
# with a flag the shim doesn't know goes to BusyBox's wget; a fetch that fails once passes on the retry, and one
# that fails every time exits with the client's own status; a GitLab aports URL is read from GitHub, and other
# GitLab URLs are left as they are.
#   sh test/image/wget-shim-test.sh
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
SHIM=$here/test/ci/wget-shim.sh
SH=$(command -v sh)
fails=0
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

# Stubs: a client fails its first $CURL_FAILS (or $WGET_FAILS) calls, with 22 (curl's HTTP error) or $WGET_RC,
# then writes a body to the file it is asked for.
mkdir -p "$t/with" "$t/without"
cat >"$t/with/curl" <<'EOF'
#!/bin/sh
echo "curl $*" >>"$STATE/calls"
n=0
[ ! -f "$STATE/curl" ] || read -r n <"$STATE/curl"
n=$((n + 1))
echo "$n" >"$STATE/curl"
[ "$n" -gt "${CURL_FAILS:-0}" ] || exit 22
while [ $# -gt 0 ]; do
	[ "$1" != -o ] || { echo "from curl" >"$2"; break; }
	shift
done
exit 0
EOF
cat >"$t/with/wget" <<'EOF'
#!/bin/sh
echo "wget $*" >>"$STATE/calls"
n=0
[ ! -f "$STATE/wget" ] || read -r n <"$STATE/wget"
n=$((n + 1))
echo "$n" >"$STATE/wget"
[ "$n" -gt "${WGET_FAILS:-0}" ] || exit "${WGET_RC:-1}"
while [ $# -gt 0 ]; do
	[ "$1" != -O ] || { echo "from wget" >"$2"; break; }
	shift
done
exit 0
EOF
cat >"$t/with/sleep" <<'EOF'
#!/bin/sh
echo "$1" >>"$STATE/sleeps"
EOF
cp "$t/with/wget" "$t/without/wget"
cp "$t/with/sleep" "$t/without/sleep"
chmod +x "$t"/with/* "$t"/without/*

# run <with|without> <name> args...: the shim, on a PATH of the stubs alone. Sets $rc, and the case's
# calls, sleeps and log in $STATE.
run() {
	dirs=$1 name=$2
	shift 2
	STATE=$t/$name
	rm -rf "$STATE"
	mkdir -p "$STATE"
	export STATE
	rc=0
	PATH=$t/$dirs REAL_WGET=$t/with/wget "$SH" "$SHIM" "$@" >"$STATE/stdout" 2>"$STATE/log" || rc=$?
}
calls() { cat "$STATE/calls" 2>/dev/null; }
count() { calls | grep -c "^$1 "; }
sleeps() { tr '\n' ' ' <"$STATE/sleeps" 2>/dev/null; }

U=https://example.test/dir/file.tar.gz
G6=https://gitlab.alpinelinux.org/alpine/aports/-/raw/0123456789abcdef/main/bird/APKBUILD

# 1. The plain form goes through curl, and wget is not touched.
run with plain -q -O "$t/out1" "$U"
check "the plain form (-q -O file url) goes through curl" '[ "$rc" = 0 ] && [ "$(count curl)" = 1 ] && [ "$(count wget)" = 0 ] && [ "$(cat "$t/out1")" = "from curl" ]'
check "curl is given the file and the URL" 'calls | grep -q -- "-o $t/out1 $U\$"'
check "the log says curl, the URL and the first try" 'grep -qx "wget-shim: $U: curl, try 1, ok" "$STATE/log"'
check "one fetch is one log line" '[ "$(wc -l <"$STATE/log" | tr -d " ")" = 1 ]'
run with plainT -q -T 30 -O "$t/out1b" "$U"
check "the plain form with -T goes through curl" '[ "$rc" = 0 ] && [ "$(count curl)" = 1 ] && [ "$(count wget)" = 0 ] && [ "$(cat "$t/out1b")" = "from curl" ]'

# 2. The control: a flag the shim doesn't know goes to BusyBox's wget, with every argument.
run with flag -q --no-check-certificate -O "$t/out2" "$U"
check "another flag goes to BusyBox's wget (control for the plain form)" '[ "$rc" = 0 ] && [ "$(count wget)" = 1 ] && [ "$(count curl)" = 0 ] && [ "$(cat "$t/out2")" = "from wget" ]'
check "wget is given every argument" 'calls | grep -qx "wget -q --no-check-certificate -O $t/out2 $U"'
check "the log says BusyBox's wget" 'grep -qx "wget-shim: $U: busybox wget, try 1, ok" "$STATE/log"'
run with twourls -q -O "$t/out2b" "$U" "$U.sig"
check "two URLs go to BusyBox's wget" '[ "$(count wget)" = 1 ] && [ "$(count curl)" = 0 ]'
run with dangling -q -O "$t/out2d" "$U" -T
check "a -T with no value goes to BusyBox's wget, to say what is wrong with it" '[ "$(count wget)" = 1 ] && [ "$(count curl)" = 0 ]'
run with nofile -q "$U"
check "a fetch with no -O goes to BusyBox's wget" '[ "$(count wget)" = 1 ] && [ "$(count curl)" = 0 ]'
run without nocurl -q -O "$t/out2c" "$U"
check "the plain form goes to BusyBox's wget when the builder has no curl" '[ "$rc" = 0 ] && [ "$(count wget)" = 1 ] && [ "$(count curl)" = 0 ]'

# 3. Retries: a fetch that fails twice passes on the third try, after 5 and 15 seconds.
export CURL_FAILS=2
run with retry -q -O "$t/out3" "$U"
unset CURL_FAILS WGET_FAILS WGET_RC
check "a fetch that fails twice passes on the third try" '[ "$rc" = 0 ] && [ "$(count curl)" = 3 ] && [ "$(cat "$t/out3")" = "from curl" ]'
check "the waits were 5 and 15 seconds" '[ "$(sleeps)" = "5 15 " ]'
check "each retry and the pass have a line" '[ "$(grep -c "trying again in" "$STATE/log")" = 2 ] && grep -qx "wget-shim: $U: curl, try 3, ok" "$STATE/log"'
export CURL_FAILS=3
run with retry3 -q -O "$t/out3b" "$U"
unset CURL_FAILS WGET_FAILS WGET_RC
check "a fetch that fails three times passes on the fourth, after 5, 15 and 45 seconds" '[ "$rc" = 0 ] && [ "$(count curl)" = 4 ] && [ "$(sleeps)" = "5 15 45 " ]'

# 4. A fetch that fails every time exits non-zero with its client's status, after four tries and no more.
export CURL_FAILS=99
run with giveup -q -O "$t/out4" "$U"
unset CURL_FAILS WGET_FAILS WGET_RC
check "curl failing every time exits 22 after four tries" '[ "$rc" = 22 ] && [ "$(count curl)" = 4 ] && [ "$(sleeps)" = "5 15 45 " ]'
check "the file was not made" '[ ! -f "$t/out4" ]'
check "the last line says it gave up" 'tail -n 1 "$STATE/log" | grep -qx "wget-shim: $U: curl, try 4, failed (22), giving up"'
export WGET_FAILS=99
export WGET_RC=3
run with giveupw -q --no-check-certificate -O "$t/out4b" "$U"
unset CURL_FAILS WGET_FAILS WGET_RC
check "wget failing every time exits with its own status (3) after four tries" '[ "$rc" = 3 ] && [ "$(count wget)" = 4 ] && [ "$(sleeps)" = "5 15 45 " ]'
unset CURL_FAILS WGET_FAILS WGET_RC

# 5. The GitLab aports rewrite, on both routes, with the others left alone.
run with gitlab -q -O "$t/out5" "$G6"
check "an aports URL on GitLab is fetched from GitHub's copy, at the same ref and path" 'calls | grep -q -- " https://raw.githubusercontent.com/alpinelinux/aports/0123456789abcdef/main/bird/APKBUILD\$"'
check "GitLab is not asked" '! calls | grep -q gitlab'
check "the log says where it was read from" 'grep -q "aports from GitHub" "$STATE/log"'
run with gitlabw -q --no-check-certificate -O "$t/out5b" "$G6"
check "the rewrite holds on BusyBox's wget too" 'calls | grep -q "^wget .* https://raw.githubusercontent.com/alpinelinux/aports/0123456789abcdef/main/bird/APKBUILD\$" && ! calls | grep -q gitlab'
for other in https://gitlab.nic.cz/labs/bird/-/commit/40e011d04.patch https://gitlab.alpinelinux.org/alpine/aports/-/archive/master/aports-master.tar.gz https://gitlab.alpinelinux.org/alpine/apk-tools/-/raw/master/README.md; do
	run with other -q -O "$t/out5c" "$other"
	check "$other is not rewritten" 'calls | grep -q -- " $other\$" && ! grep -q "GitHub" "$STATE/log"'
done

if [ "$fails" = 0 ]; then
	echo "all passed"
else
	echo "$fails failed"
	exit 1
fi

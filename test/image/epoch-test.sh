#!/bin/sh
# Tests: the build never stamps a made-up time. SOURCE_DATE_EPOCH unset takes the commit
# time; no commit, a non-number or a time before 2020 is refused.
#   sh test/image/epoch-test.sh
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
B=$here/image/build
fails=0
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }
run() { # run <dir> <env value or -> : prints the epoch, exit status is build_epoch's
	d=$1; v=$2
	if [ "$v" = - ]; then env -u SOURCE_DATE_EPOCH sh -c ". '$B/epoch-lib.sh'; build_epoch '$d'"
	else env SOURCE_DATE_EPOCH="$v" sh -c ". '$B/epoch-lib.sh'; build_epoch '$d'"; fi
}

[ "$(run "$t" 1790000000 2>/dev/null)" = 1790000000 ] && ok "an explicit epoch is used (positive control)" || bad "an explicit epoch is used (positive control)"
run "$t" 1 >/dev/null 2>&1 && bad "epoch 1 is refused" || ok "epoch 1 is refused"
run "$t" 0 >/dev/null 2>&1 && bad "epoch 0 is refused" || ok "epoch 0 is refused"
run "$t" 1577836799 >/dev/null 2>&1 && bad "epoch just before 2020 is refused" || ok "epoch just before 2020 is refused"
[ "$(run "$t" 1577836800 2>/dev/null)" = 1577836800 ] && ok "epoch at 2020-01-01 is accepted" || bad "epoch at 2020-01-01 is accepted"
run "$t" abc >/dev/null 2>&1 && bad "a non-number is refused" || ok "a non-number is refused"
run "$t" "1790000000; true" >/dev/null 2>&1 && bad "a number with junk is refused" || ok "a number with junk is refused"
run "$t" - >/dev/null 2>&1 && bad "unset with no git commit is refused (nothing invented)" || ok "unset with no git commit is refused (nothing invented)"

# unset, inside a repository: the commit's time
if command -v git >/dev/null 2>&1; then
	git -C "$t" init -q r 2>/dev/null && : >"$t/r/f" && git -C "$t/r" add f &&
		GIT_COMMITTER_DATE="@1790000000 +0000" GIT_AUTHOR_DATE="@1790000000 +0000" git -C "$t/r" -c user.name=t -c user.email=t@example.invalid commit -qm x
	[ "$(run "$t/r" - 2>/dev/null)" = 1790000000 ] && ok "unset takes the commit time" || bad "unset takes the commit time"
fi

# the scripts use it, and none keeps the old fallback
for s in build-rootfs.sh make-installer.sh make-release.sh build-container-component.sh; do
	grep -q 'build_epoch' "$B/$s" && ok "$s uses build_epoch" || bad "$s uses build_epoch"
	grep -q 'SOURCE_DATE_EPOCH:-1' "$B/$s" && bad "$s has no :-1 fallback" || ok "$s has no :-1 fallback"
done

echo "$fails failed"
[ "$fails" -eq 0 ]

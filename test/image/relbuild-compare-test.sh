#!/bin/sh
# Tests: the comparison of two release builds (test/ci/relbuild-compare.sh). Two identical lists of hashes pass
# (the positive control for everything below); a one-hex-digit change to the hash of any one file class, each
# in turn, fails and names it; an output missing from one build, or from both, fails; an extra one fails; an
# empty or absent list fails. The update file's signature-only difference is told apart from a content one.
#   sh test/image/relbuild-compare-test.sh
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
CMP=$here/test/ci/relbuild-compare.sh
fails=0
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

V=0.1.0
OUTS="out/zfsbootmenu.efi out/rootfs-$V.tar out/rootfs-$V.zfs-modules.tar out/rootfs-$V.packages out/rootfs-$V.lock
out/flintwall-$V-installer.efi out/flintwall-$V.iso out/flintwall-$V-usb.img out/flintwall-$V-x86_64.fwi"
BINS="flint flint-auth flintwall-connlog flintwall-hook flintwall-kea-hook flintwall-logd flintwall-web flintwalld
fw-addon-run fw-notify fw-platform fw-release fw-update go-version rust-version schema-version"
NAMES=$OUTS
for b in $BINS; do NAMES="$NAMES bin/$b"; done
FWI=out/flintwall-$V-x86_64.fwi

# A list of hashes, as the guest writes it: sha256sum's "<hash>  <name>", the hash made from the name, and the
# update file's unsigned hash beside it.
mklist() {
	for n in $NAMES $FWI.unsigned; do
		printf '%s  %s\n' "$(printf '%s' "$n" | sha256sum | cut -d' ' -f1)" "$n"
	done
}
mklist >"$t/a"
cp "$t/a" "$t/b"
# change <list> <name>: the same list with the first hex digit of that name's hash changed.
change() {
	awk -v n="$2" '$2 == n { c = substr($1, 1, 1); $1 = (c == "0" ? "1" : "0") substr($1, 2) } { print $1 "  " $2 }' "$1"
}
# without <list> <name>
without() { grep -v "  $2\$" "$1"; }
run() { out=$(sh "$CMP" "$1" "$2" 2>&1) && rc=0 || rc=$?; }

run "$t/a" "$t/b"
check "identical builds pass (positive control)" '[ "$rc" = 0 ] && echo "$out" | grep -q "^0 of 26 names differ"'
run "$t/a" "$t/a"
check "a build against itself passes" '[ "$rc" = 0 ]'
check "the table says every name is the same" '[ "$(echo "$out" | grep -c "^same ")" = 26 ]'

# One byte of each class, in B and then in A.
for n in $NAMES $FWI.unsigned; do
	change "$t/a" "$n" >"$t/changed"
	cmp -s "$t/a" "$t/changed" && bad "the change to $n changed nothing"
	run "$t/a" "$t/changed"
	check "a changed $n in B fails and is named" '[ "$rc" = 1 ] && echo "$out" | grep -q "^DIFFERENT     $n\$"'
	run "$t/changed" "$t/a"
	check "a changed $n in A fails" '[ "$rc" = 1 ] && echo "$out" | grep -q "^DIFFERENT     $n\$"'
done

# Missing outputs.
for n in $NAMES; do
	without "$t/a" "$n" >"$t/less"
	run "$t/a" "$t/less"
	check "$n missing from B fails" '[ "$rc" = 1 ] && echo "$out" | grep -q "^MISSING in B  $n\$"'
	run "$t/less" "$t/less"
	check "$n missing from both fails (a smaller build is not the same build)" '[ "$rc" = 1 ] && echo "$out" | grep -q "^REQUIRED"'
done
cp "$t/a" "$t/more"
printf '%s  out/extra\n' "$(printf extra | sha256sum | cut -d' ' -f1)" >>"$t/more"
run "$t/a" "$t/more"
check "a file only B has fails" '[ "$rc" = 1 ] && echo "$out" | grep -q "^MISSING in A  out/extra\$"'
# Two root file system tars are not one: the ZFS-module tar is not the root file system's.
for l in a b; do
	cp "$t/a" "$t/two$l"
	printf '%s  out/rootfs-0.2.0.tar\n' "$(printf two | sha256sum | cut -d' ' -f1)" >>"$t/two$l"
done
run "$t/twoa" "$t/twob"
check "two root file system tars in both builds fails" '[ "$rc" = 1 ] && echo "$out" | grep -q "^REQUIRED .*rootfs.*2 in A, 2 in B"'

# Lists that can't be compared.
: >"$t/empty"
run "$t/a" "$t/empty"
check "an empty list fails" '[ "$rc" = 1 ]'
run "$t/empty" "$t/a"
check "an empty list in A fails" '[ "$rc" = 1 ]'
printf 'not a hash  out/x\n' >"$t/junk"
run "$t/junk" "$t/junk"
check "a list with no hashes fails, though it is the same as itself" '[ "$rc" = 1 ]'
run "$t/a" "$t/nonesuch"
check "an absent list fails" '[ "$rc" = 1 ]'

# The update file's signature. Only it differs, and its unsigned content is the same: said, and still a failure.
change "$t/a" "$FWI" >"$t/sigonly"
run "$t/a" "$t/sigonly"
check "the update file alone differing fails" '[ "$rc" = 1 ] && echo "$out" | grep -q "^DIFFERENT     $FWI\$"'
check "and says it differs only in its signature" 'echo "$out" | grep -q "^NOTE: the update file differs only in its signature"'
# Its content differs too: no note.
change "$t/sigonly" "$FWI.unsigned" >"$t/content"
run "$t/a" "$t/content"
check "the update file and its unsigned content differing fails without the note" '[ "$rc" = 1 ] && ! echo "$out" | grep -q "^NOTE"'
# The update file differs because the root file system's tar does: no note.
change "$t/sigonly" "out/rootfs-$V.tar" >"$t/also"
run "$t/a" "$t/also"
check "a root file system tar that differs too fails without the note" '[ "$rc" = 1 ] && ! echo "$out" | grep -q "^NOTE"'
# The control: the note never appears when everything is the same.
run "$t/a" "$t/b"
check "no note when nothing differs" '! echo "$out" | grep -q "^NOTE"'

if [ "$fails" = 0 ]; then
	echo "all passed"
else
	echo "$fails failed"
	exit 1
fi

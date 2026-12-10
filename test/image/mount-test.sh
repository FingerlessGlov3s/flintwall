#!/bin/sh
# Tests: build-rootfs.sh never deletes through a live bind mount. fw_clear_tree unmounts
# whatever is mounted below the tree first, and refuses (leaving every file) if one won't unmount.
# The mount table and umount are replaced, so this runs unprivileged.
#   sh test/image/mount-test.sh
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
B=$here/image/build
fails=0
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }

[ -f "$B/mount-lib.sh" ] || { bad "image/build/mount-lib.sh exists"; echo "$fails failed"; exit 1; }

# mk <name>: a tree with a "host device" file under dev/ standing for the bind-mounted /dev
mk() {
	mkdir -p "$t/$1/dev" "$t/$1/proc" "$t/$1/etc"
	: >"$t/$1/dev/null-node"; : >"$t/$1/etc/f"
}
mkdir "$t/bin"
# the fake umount logs the target, and removes its line from the fake mount table unless told to fail
cat >"$t/bin/umount" <<'EOS'
#!/bin/sh
echo "$1" >>"$FAKE_LOG"
[ -z "${FAKE_BUSY:-}" ] || exit 1
grep -v " $1 " "$MOUNTS_FILE" >"$MOUNTS_FILE.new"; mv "$MOUNTS_FILE.new" "$MOUNTS_FILE"
EOS
chmod +x "$t/bin/umount"
run() { PATH="$t/bin:$PATH" FAKE_LOG="$t/log" MOUNTS_FILE="$t/mounts" sh -c ". '$B/mount-lib.sh'; fw_clear_tree '$1'"; }

d=$(cd "$t" && pwd -P)
# 1. nothing mounted: the tree goes (positive control)
mk a; : >"$t/log"; printf 'tmpfs /elsewhere tmpfs rw 0 0\n' >"$t/mounts"
run "$t/a" >/dev/null 2>&1 && [ ! -e "$t/a" ] && [ ! -s "$t/log" ] && ok "an unmounted tree is removed, nothing unmounted" || bad "an unmounted tree is removed, nothing unmounted"

# 2. leftover mounts: unmounted deepest first, then removed
mk b; : >"$t/log"
printf 'proc %s/b/proc proc rw 0 0\ndevtmpfs %s/b/dev devtmpfs rw 0 0\ntmpfs %s/b/dev/shm tmpfs rw 0 0\n' "$d" "$d" "$d" >"$t/mounts"
run "$t/b" >/dev/null 2>&1; rc=$?
[ $rc -eq 0 ] && [ ! -e "$t/b" ] && ok "leftover mounts are unmounted, then the tree is removed" || bad "leftover mounts are unmounted, then the tree is removed (rc $rc)"
[ "$(grep -n "dev/shm" "$t/log" | cut -d: -f1)" -lt "$(grep -n "^$d/b/dev\$" "$t/log" | cut -d: -f1)" ] && [ "$(wc -l <"$t/log" | tr -d ' ')" = 3 ] && ok "the nested mount is unmounted before its parent" || bad "the nested mount is unmounted before its parent: $(cat "$t/log")"

# 3. a mount that will not unmount: nothing is deleted
mk c; : >"$t/log"; printf 'devtmpfs %s/c/dev devtmpfs rw 0 0\n' "$d" >"$t/mounts"
FAKE_BUSY=1 run "$t/c" >/dev/null 2>&1 && bad "a busy mount stops the removal" || ok "a busy mount stops the removal"
[ -e "$t/c/dev/null-node" ] && [ -e "$t/c/etc/f" ] && ok "nothing was deleted under a busy mount" || bad "nothing was deleted under a busy mount"

# 4. a similarly named sibling mount is not ours
mk e; : >"$t/log"; printf 'tmpfs %s/e2 tmpfs rw 0 0\n' "$d" >"$t/mounts"
run "$t/e" >/dev/null 2>&1 && [ ! -s "$t/log" ] && ok "a mount at e2 is not taken for one under e" || bad "a mount at e2 is not taken for one under e"

# 5. the build script uses it and traps its own mounts
grep -q 'fw_clear_tree "\$R"' "$B/build-rootfs.sh" && ok "build-rootfs.sh clears R with fw_clear_tree" || bad "build-rootfs.sh clears R with fw_clear_tree"
grep -v '^[[:space:]]*#' "$B/build-rootfs.sh" | grep -q '^rm -rf "\$R"$' && bad "build-rootfs.sh has no bare rm -rf of R" || ok "build-rootfs.sh has no bare rm -rf of R"
grep -q "trap .*umount.*EXIT" "$B/build-rootfs.sh" && ok "build-rootfs.sh unmounts on exit" || bad "build-rootfs.sh unmounts on exit"

echo "$fails failed"
[ "$fails" -eq 0 ]

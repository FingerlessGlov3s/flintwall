#!/bin/sh
# Tests: build-rootfs.sh refuses to go on without getcap (its capability
# check would pass silently), and setup-builder.sh writes no real resolver address.
#   sh test/image/build-guards-test.sh
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
B=$here/image/build
fails=0
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }

# The guard is before the getcap use, and it dies when getcap is not there. The guard line
# is run on its own, with a PATH that has no getcap, and with one that has.
use=$(grep -n 'getcap -r' "$B/build-rootfs.sh" | head -1 | cut -d: -f1)
guard=$(grep -n 'command -v getcap' "$B/build-rootfs.sh" | head -1 | cut -d: -f1)
if [ -n "$guard" ] && [ -n "$use" ] && [ "$guard" -lt "$use" ]; then ok "build-rootfs.sh checks for getcap before using it"; else bad "build-rootfs.sh checks for getcap before using it"; fi
if [ -n "$guard" ]; then
	line=$(sed -n "${guard}p" "$B/build-rootfs.sh")
	mkdir -p "$t/empty" "$t/with"
	printf '#!/bin/sh\n' >"$t/with/getcap"
	chmod +x "$t/with/getcap"
	if (die() { echo "died: $*"; exit 1; }; PATH="$t/empty"; eval "$line") >/dev/null 2>&1; then bad "no getcap on PATH makes the build die"; else ok "no getcap on PATH makes the build die"; fi
	if (die() { echo "died: $*"; exit 1; }; PATH="$t/with:$PATH"; eval "$line") >/dev/null 2>&1; then ok "getcap present passes (positive control)"; else bad "getcap present passes (positive control)"; fi
fi

# No resolver address that belongs to a real network
if grep -nE '(^|[^0-9.])(1\.1\.1\.1|1\.0\.0\.1|8\.8\.8\.8|8\.8\.4\.4|9\.9\.9\.9)([^0-9.]|$)' "$B"/*.sh >"$t/out"; then bad "a real resolver address is written in image/build: $(cat "$t/out")"; else ok "no real resolver address in image/build"; fi
grep -q 'NAMESERVER:?' "$B/setup-builder.sh" && ok "setup-builder.sh takes its resolver from NAMESERVER" || bad "setup-builder.sh takes its resolver from NAMESERVER"

echo "$fails failed"
[ "$fails" = 0 ]

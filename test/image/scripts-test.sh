#!/bin/sh
# Tests: the build makes every script of the overlay executable, and parses every one, not a
# list of names. A script that is not on the old list, and one whose mode is 644 as git holds it, is the case.
#   sh test/image/scripts-test.sh
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
B=$here/image/build
fails=0
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }

[ -f "$B/scripts-lib.sh" ] || { bad "image/build/scripts-lib.sh exists"; echo "$fails failed"; exit 1; }
. "$B/scripts-lib.sh"

mkdir -p "$t/r/etc/init.d" "$t/r/usr/libexec/flintwall"
for f in etc/init.d/fw-new etc/init.d/flintwalld usr/libexec/flintwall/fw-clock usr/libexec/flintwall/net-apply usr/libexec/flintwall/brand-new; do
	printf '#!/bin/sh\necho hi\n' >"$t/r/$f"
	chmod 644 "$t/r/$f"
done
printf 'plain text, no interpreter line\n' >"$t/r/usr/libexec/flintwall/notes"
chmod 644 "$t/r/usr/libexec/flintwall/notes"

fw_mark_scripts "$t/r"
for f in etc/init.d/fw-new etc/init.d/flintwalld usr/libexec/flintwall/fw-clock usr/libexec/flintwall/net-apply usr/libexec/flintwall/brand-new; do
	[ -x "$t/r/$f" ] && ok "$f is executable" || bad "$f is executable"
done
[ ! -x "$t/r/usr/libexec/flintwall/notes" ] && ok "a file with no interpreter line is left alone (control)" || bad "a file with no interpreter line is left alone (control)"
[ "$(fw_scripts "$t/r" | wc -l | tr -d ' ')" = 5 ] && ok "five scripts are found" || bad "five scripts are found"

fw_parse_scripts "$t/r" >/dev/null && ok "good scripts parse" || bad "good scripts parse"
printf '#!/bin/sh\nif true; then\necho hi\n' >"$t/r/usr/libexec/flintwall/brand-new"
out=$(fw_parse_scripts "$t/r")
[ "$out" = "$t/r/usr/libexec/flintwall/brand-new" ] && ok "a script off the old list that does not parse is named" || bad "a script off the old list that does not parse is named: '$out'"

echo "$fails failed"
[ "$fails" = 0 ]

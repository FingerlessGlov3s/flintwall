#!/bin/sh
# Tests that make-release.sh refuses to build a release whose shipped key list
# is empty, unless ALLOW_EMPTY_TRUST=1, which warns.
#   sh test/image/trustroot-test.sh
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
B=$here/image/build
fails=0
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }

printf '# comments only\n#   key=<minisign public key> roles=image\n\n' >"$t/empty"
printf '# a key\nkey=RWQexampleexampleexampleexampleexampleexampleexample roles=image,index channels=testing name=t\n' >"$t/full"
: >"$t/chain"
printf '' >"$t/key"
chmod 600 "$t/key"

# The script stops at the first missing input after the gate: "no ...rootfs". Reaching that means the gate passed.
mk() { # mk <keys file> [env...]: runs make-release.sh, prints its stderr
	k=$1; shift
	env "$@" TRUST_KEYS="$k" TRUST_CHAIN="$t/chain" VERSION=9.9.9 OUT="$t/out" RELEASE_KEY="$t/key" SOURCE_DATE_EPOCH=1790000000 sh "$B/make-release.sh" 2>&1 >/dev/null
}
mkdir -p "$t/out"

o=$(mk "$t/full" ALLOW_EMPTY_TRUST=0)
case $o in *"no $t/out/rootfs"*) ok "a non-empty key list passes the gate (positive control)" ;; *) bad "a non-empty key list passes the gate: $o" ;; esac
case $o in *WARNING*) bad "a non-empty list gives no warning" ;; *) ok "a non-empty list gives no warning" ;; esac

o=$(mk "$t/empty" ALLOW_EMPTY_TRUST=0)
case $o in *"lists no keys"*) case $o in *"no $t/out/rootfs"*) bad "an empty list is refused before anything else" ;; *) ok "an empty list (comments only) is refused" ;; esac ;; *) bad "an empty list is refused: $o" ;; esac

o=$(mk "$t/missing" ALLOW_EMPTY_TRUST=0)
case $o in *"lists no keys"*) ok "a missing list is refused" ;; *) bad "a missing list is refused: $o" ;; esac

o=$(mk "$t/empty" ALLOW_EMPTY_TRUST=1)
case $o in *WARNING*"no $t/out/rootfs"*) ok "empty with ALLOW_EMPTY_TRUST=1 passes the gate with a warning" ;; *) bad "empty with ALLOW_EMPTY_TRUST=1: $o" ;; esac

o=$(mk "$t/empty" ALLOW_EMPTY_TRUST=yes)
case $o in *"lists no keys"*"") case $o in *WARNING*) bad "only =1 allows it" ;; *) ok "only ALLOW_EMPTY_TRUST=1 allows it" ;; esac ;; *) bad "ALLOW_EMPTY_TRUST=yes: $o" ;; esac

# The shipped list, as the repo has it: judged by the same rule, whichever way it falls.
real=$(grep -v '^[[:space:]]*#' "$here/image/update/keys" | grep -c 'key=[^[:space:]]' || true)
o=$(env -u TRUST_KEYS -u TRUST_CHAIN ALLOW_EMPTY_TRUST=0 VERSION=9.9.9 OUT="$t/out" RELEASE_KEY="$t/key" SOURCE_DATE_EPOCH=1790000000 sh "$B/make-release.sh" 2>&1 >/dev/null)
if [ "$real" -eq 0 ]; then
	case $o in *"lists no keys"*) ok "the repo's own empty list is refused" ;; *) bad "the repo's own empty list is refused: $o" ;; esac
else
	case $o in *"lists no keys"*) bad "the repo's list has keys and passes" ;; *) ok "the repo's list has keys and passes" ;; esac
fi

# The lab and OS-test build scripts that need it set it.
for f in test/os/run-all.sh test/os/build-tests/make-update-releases.sh; do
	grep -q 'ALLOW_EMPTY_TRUST=1' "$here/$f" && ok "$f sets ALLOW_EMPTY_TRUST=1" || bad "$f sets ALLOW_EMPTY_TRUST=1"
done

echo "$fails failed"
[ "$fails" -eq 0 ]

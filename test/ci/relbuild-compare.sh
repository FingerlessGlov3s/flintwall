#!/bin/sh
# Compares the hashes two image builds wrote (test/ci/vm-build-guest.sh's hashes.txt, "<sha256>  <name>"):
# every name must be in both, with the same hash. Prints a table, and exits 1 if any differ or are
# missing from one side, or if either file has no entries (an empty list must never read as "the same").
#
#   sh test/ci/relbuild-compare.sh <hashes of build A> <hashes of build B>
set -eu
A=${1:?hashes of build A}
B=${2:?hashes of build B}
for f in "$A" "$B"; do
	[ "$(grep -c '^[0-9a-f]\{64\}  ' "$f")" -gt 0 ] || {
		echo "relbuild-compare: $f has no hashes" >&2
		exit 1
	}
done
awk '
	FNR == NR { if ($1 ~ /^[0-9a-f]+$/ && length($1) == 64) { a[$2] = $1; order[++n] = $2 } next }
	{ if ($1 ~ /^[0-9a-f]+$/ && length($1) == 64) b[$2] = $1 }
	END {
		bad = 0
		for (i = 1; i <= n; i++) {
			k = order[i]
			if (!(k in b)) { printf "MISSING in B  %s\n", k; bad++ }
			else if (a[k] != b[k]) { printf "DIFFERENT     %s\n  A %s\n  B %s\n", k, a[k], b[k]; bad++ }
			else printf "same          %s  %s\n", substr(a[k], 1, 16), k
		}
		for (k in b) if (!(k in a)) { printf "MISSING in A  %s\n", k; bad++ }
		printf "%d of %d names differ or are missing\n", bad, n
		exit bad > 0
	}' "$A" "$B"

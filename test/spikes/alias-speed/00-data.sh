#!/bin/sh
# Builds the data sets in $DATA, which is never in the repo. Real ones come from 02-mmdb.sh and are
# named by what they are; synthetic ones live in 240.0.0.0/4 and 2001:db8::/32, which are nobody's.
# Also the sources for flood tests: addresses across the space and in none of the lists.
. "$(dirname "$0")/lib.sh"
mkdir -p "$DATA"
"$BIN" gen -profile sep -n 100000 -out "$DATA/sep100k"
"$BIN" gen -profile sep -n 400000 -out "$DATA/sep400k"
"$BIN" gen -profile mixed -n 100000 -nomerge -out "$DATA/mixed100k.raw"
"$BIN" gen -profile mixed -n 100000 -out "$DATA/mixed100k"
"$BIN" gen -profile mixed -n 400000 -out "$DATA/mixed400k"
"$BIN" gen -profile sep -family 6 -n 100000 -out "$DATA/sep100k6"
"$BIN" gen -profile sep -family 6 -n 400000 -out "$DATA/sep400k6"
"$BIN" gen -profile mixed -family 6 -n 400000 -out "$DATA/mixed400k6"
"$BIN" gen -profile mixed -family 6 -n 100000 -nomerge -out "$DATA/mixed100k6.raw"
"$BIN" gen -profile mixed -family 6 -n 100000 -out "$DATA/mixed100k6"
# Flood sources: from the far end of each synthetic space, so not in any set here. 8,192 different
# addresses per family, and the real lists don't reach into either range.
awk 'BEGIN { for (i = 0; i < 8192; i++) printf "out %d.%d.%d.%d\n", 255, 200 + i % 50, int(i / 256) % 256, i % 256 }' >"$DATA/flood4.classes"
awk 'BEGIN { for (i = 0; i < 8192; i++) printf "out 2001:db8:ffff:%x::%x\n", i, i + 1 }' >"$DATA/flood6.classes"
wc -l "$DATA"/sep* "$DATA"/mixed*

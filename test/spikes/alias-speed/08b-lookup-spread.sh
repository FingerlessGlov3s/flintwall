#!/bin/sh
# Q5: 08's flood sources are all beyond the end of the sets, so each lookup follows much the same
# path. Here the sources are the stay-out addresses from 06: right beside ranges, across the whole
# set, so the cache sees different paths. None is in the set, so nothing is dropped.
# usage: 08b-lookup-spread.sh <logfile> "<configs: name:family:list ...>" [rounds]
. "$(dirname "$0")/lib.sh"
LOG=$1; CONFIGS=$2; ROUNDS=${3:-5}
topology
round=0
while [ "$round" -lt "$ROUNDS" ]; do
	round=$((round + 1))
	for spec in $CONFIGS; do
		name=$(echo "$spec" | cut -d: -f1); fam=$(echo "$spec" | cut -d: -f2); list=$(echo "$spec" | cut -d: -f3)
		dst=10.2.0.2; [ "$fam" = 6 ] && dst=fd00:2::2
		sed 's/^/out /' "$DATA/$list.stayout" >"$OUT/spread"
		rules "$fam"
		f0=$("$BIN" probe -gw-mac "$(gwmac)" -dst "$dst" -sources "$OUT/spread" -rate 0 -dur 4 2>&1 | awk '/^sent=/ {print $2}')
		$FWX "$BIN" nl -op load -new "$DATA/$list" -family "$fam" >/dev/null
		f1=$("$BIN" probe -gw-mac "$(gwmac)" -dst "$dst" -sources "$OUT/spread" -rate 0 -dur 4 2>&1 | awk '/^sent=/ {print $2}')
		echo "$name empty_$f0 full_$f1 hit=$(counter hit)" | tee -a "$LOG"
	done
done
rm -f "$OUT/spread"

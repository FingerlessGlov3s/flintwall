#!/bin/sh
# Memory a loaded set holds, and first-load time from empty, nft and Go, per data set.
# "kern_settled_kb" is what stays in slab, vmalloc and per-CPU memory once the load is over.
# usage: 05b-load.sh <logfile> "<data sets: name:family ...>" [reps]
. "$(dirname "$0")/lib.sh"
LOG=$1; SETS=$2; REPS=${3:-3}
topology
for spec in $SETS; do
	ds=${spec%%:*}; fam=${spec##*:}
	"$BIN" render -op load -new "$DATA/$ds" -out "$OUT/load.nft"
	r=0
	while [ "$r" -lt "$REPS" ]; do
		r=$((r + 1))
		rules "$fam"; sleep 1
		"$BIN" memwatch -label "$ds/go-load" -- $FWX "$BIN" nl -op load -new "$DATA/$ds" -family "$fam" | cut -c1-200 | tee -a "$LOG"
		rules "$fam"; sleep 1
		"$BIN" memwatch -label "$ds/nft-load" -- $FWX nft -f "$OUT/load.nft" | cut -c1-200 | tee -a "$LOG"
	done
done
rm -f "$OUT/load.nft"

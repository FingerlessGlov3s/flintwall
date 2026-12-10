#!/bin/sh
# Q2d: do set options change anything? Each option on the same lists, with load time through nft and
# through Go, nft whole replace, Go difference, memory after the load and forwarding rate.
# Which kernel backend each set got is read from perf, under traffic.
# usage: 09-set-options.sh <logfile> <list-canonical> <list-unmerged> <family> [reps]
. "$(dirname "$0")/lib.sh"
LOG=$1; DS=$2; RAW=$3; FAM=$4; REPS=${5:-3}
topology
prepare "$DS"
dst=10.2.0.2; [ "$FAM" = 6 ] && dst=fd00:2::2
"$BIN" render -op load -new "$DATA/$DS" -out "$OUT/opt.load.nft"
"$BIN" render -op load -nomerge -new "$DATA/$RAW" -out "$OUT/opt.raw.nft"
run() { # option-name "option text"
	name=$1; text=$2
	r=0
	while [ "$r" -lt "$REPS" ]; do
		r=$((r + 1))
		rules "$FAM" "$text"
		sleep 0.5
		"$BIN" memwatch -label "$DS/$name/nft-load" -- $FWX nft -f "$OUT/opt.load.nft" | cut -c1-300 | tee -a "$LOG"
		"$BIN" memwatch -label "$DS/$name/nft-replace" -- $FWX nft -f "$DATA/$DS.replace.nft" | cut -c1-300 | tee -a "$LOG"
		"$BIN" memwatch -label "$DS/$name/go-replace-back" -- $FWX "$BIN" nl -op replace -new "$DATA/$DS" -family "$FAM" | cut -c1-300 | tee -a "$LOG"
		"$BIN" memwatch -label "$DS/$name/go-diff" -- $FWX "$BIN" nl -op diff -old "$DATA/$DS" -new "$DATA/$DS.next" -family "$FAM" | cut -c1-300 | tee -a "$LOG"
		# Unmerged input: entries as a feed would list them, some touching
		rules "$FAM" "$text"
		"$BIN" memwatch -label "$DS/$name/nft-load-unmerged" -- $FWX nft -f "$OUT/opt.raw.nft" | cut -c1-300 | tee -a "$LOG"
		echo "$DS/$name/unmerged-result elements=$($FWX nft list set inet t big | grep -o , | wc -l)" | tee -a "$LOG"
		# Forwarding, on the canonical list
		rules "$FAM" "$text"
		$FWX "$BIN" nl -op load -new "$DATA/$DS" -family "$FAM" >/dev/null
		f=$("$BIN" probe -gw-mac "$(gwmac)" -dst "$dst" -sources "$DATA/flood$FAM.classes" -rate 0 -dur 4 2>&1 | awk '/^sent=/ {print $2}')
		echo "$DS/$name/flood $f" | tee -a "$LOG"
	done
	# Backend, from where the lookup time goes
	"$BIN" probe -gw-mac "$(gwmac)" -dst "$dst" -sources "$DATA/flood$FAM.classes" -rate 0 -dur 4 >/dev/null 2>&1 &
	sleep 1
	perf record -q -a -F 999 -o "$OUT/opt.perf" -- sleep 2 >/dev/null 2>&1
	wait
	echo "$DS/$name backend symbols:" | tee -a "$LOG"
	perf report -q -i "$OUT/opt.perf" --sort symbol 2>/dev/null | grep -E "nft_(rbtree|pipapo|hash|bitmap|lookup)|rhash|nft_do_chain" | head -5 | cut -c1-70 | tee -a "$LOG"
}
run default ""
run automerge "auto-merge;"
run size2m "size 2000000;"
run polmem "policy memory;"
run polperf "policy performance;"
rm -f "$OUT"/opt.*

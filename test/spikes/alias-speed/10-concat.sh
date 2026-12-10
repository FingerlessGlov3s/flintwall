#!/bin/sh
# Q2e: can a different kernel backend do better? A one-field interval set is an rbtree. Adding a
# second field, the protocol over its whole range, forces the pipapo backend, which has a different
# update and lookup path. Rule: ip saddr . ip protocol @big, or the IPv6 equivalent.
# usage: 10-concat.sh <logfile> "<lists: name:family ...>" [reps] [timeout-seconds]
. "$(dirname "$0")/lib.sh"
LOG=$1; LISTS=$2; REPS=${3:-3}; LIMIT=${4:-300}
topology
rules_pipapo() { # family
	if [ "$1" = 6 ]; then _t=ipv6_addr; _m="ip6 saddr . ip6 nexthdr"; else _t=ipv4_addr; _m="ip saddr . ip protocol"; fi
	in_fw nft -f - <<NFT
flush ruleset
table inet t {
	set big { type $_t . inet_proto; flags interval; }
	counter passed { }
	chain forward { type filter hook forward priority 0; policy accept;
		$_m @big drop
		counter name passed
	}
}
NFT
}
for spec in $LISTS; do
	ds=${spec%%:*}; fam=${spec##*:}
	dst=10.2.0.2; [ "$fam" = 6 ] && dst=fd00:2::2
	prepare "$ds"
	# Each entry of the rendered scripts with the whole protocol range added
	sed -E '/^(flush|add|delete|\})/!s/^(.*),$/\1 . 0-255,/' "$DATA/$ds.replace.nft" >"$OUT/con.replace"
	"$BIN" render -op load -new "$DATA/$ds" -out "$OUT/con.base"
	sed -E -i '/^(flush|add|delete|\})/!s/^(.*),$/\1 . 0-255,/' "$OUT/con.base"
	r=0
	while [ "$r" -lt "$REPS" ]; do
		r=$((r + 1))
		rules_pipapo "$fam"
		sleep 0.5
		"$BIN" memwatch -label "$ds/pipapo/nft-load" -- timeout "$LIMIT" $FWX nft -f "$OUT/con.base" | cut -c1-300 | tee -a "$LOG"
		"$BIN" memwatch -label "$ds/pipapo/nft-replace" -- timeout "$LIMIT" $FWX nft -f "$OUT/con.replace" | cut -c1-300 | tee -a "$LOG"
		f=$("$BIN" probe -gw-mac "$(gwmac)" -dst "$dst" -sources "$DATA/flood$fam.classes" -rate 0 -dur 4 2>&1 | awk '/^sent=/ {print $2}')
		echo "$ds/pipapo/flood $f" | tee -a "$LOG"
	done
	"$BIN" probe -gw-mac "$(gwmac)" -dst "$dst" -sources "$DATA/flood$fam.classes" -rate 0 -dur 4 >/dev/null 2>&1 &
	sleep 1
	perf record -q -a -F 999 -o "$OUT/con.perf" -- sleep 2 >/dev/null 2>&1
	wait
	echo "$ds backend symbols:" | tee -a "$LOG"
	perf report -q -i "$OUT/con.perf" --sort symbol 2>/dev/null | grep -E "nft_(rbtree|pipapo|lookup)|nft_do_chain" | head -5 | cut -c1-70 | tee -a "$LOG"
done
rm -f "$OUT"/con.*

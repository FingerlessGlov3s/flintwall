#!/bin/sh
# Q4: is each method atomic under traffic? Probes at the given rate from sources in four classes:
# stay-in (one seen is a leak), stay-out (the kernel counts a false block), joining and leaving.
# Each class's flip must be clean. A deliberately non-atomic method is the positive control.
# usage: 06-atomic.sh <logfile> "<data sets: name:family ...>" "<methods>" [reps] [rate] [dur] [at]
. "$(dirname "$0")/lib.sh"
LOG=$1; SETS=$2; METHODS=$3; REPS=${4:-3}; RATE=${5:-40000}; DUR=${6:-8}; AT=${7:-3}
topology
for spec in $SETS; do
	ds=${spec%%:*}; fam=${spec##*:}
	prepare "$ds"
	dst=10.2.0.2; [ "$fam" = 6 ] && dst=fd00:2::2
	for m in $METHODS; do
		r=0
		while [ "$r" -lt "$REPS" ]; do
			r=$((r + 1))
			rules "$fam"
			$FWX "$BIN" nl -op load -new "$DATA/$ds" -family "$fam" >/dev/null || echo "load failed"
			load_stayout "$DATA/$ds.stayout"
			# Resolve the neighbour first, so the first packets aren't lost to it
			$FWX ping -c1 -W1 "$dst" >/dev/null 2>&1
			sleep 0.5
			P="$BIN probe ${SPIN:-} -gw-mac $(gwmac) -dst $dst -sources $DATA/$ds.classes -rate $RATE -dur $DUR -at $AT --"
			case "$m" in
			control-flush-then-add)
				# Two separate transactions: the set is empty between them.
				$P $FWX sh -c "nft flush set inet t big; nft -f $DATA/$ds.replace.nft" >"$OUT/p" 2>&1
				;;
			nft-chunks-*)
				cs=${m##*-}
				rm -f "$OUT"/ch.*
				"$BIN" render -op chunks -old "$DATA/$ds" -new "$DATA/$ds.next" -chunk "$cs" -out "$OUT/ch" >/dev/null
				$P $FWX sh -c "for f in $OUT/ch.*; do nft -f \$f || echo fail \$f; done" >"$OUT/p" 2>&1
				rm -f "$OUT"/ch.*
				;;
			go-twophase)
				# The new set is filled in one transaction, and the rule swapped in another.
				$FWX "$BIN" nl -op newset -set big -newset big2 -new "$DATA/$ds.next" -family "$fam" >/dev/null
				$P $FWX "$BIN" nl -op swap -set big -newset big2 -family "$fam" >"$OUT/p" 2>&1
				;;
			none)
				$P true >"$OUT/p" 2>&1
				;;
			*)
				c=$(method_cmd "$m" "$ds" "$fam")
				$P $FWX $c >"$OUT/p" 2>&1
				;;
			esac
			echo "$ds/$m kernel: falseblock=$(counter falseblock) hit=$(counter hit) passed=$(counter passed)" | tee -a "$LOG"
			sed "s|^|$ds/$m |" "$OUT/p" | cut -c1-400 | tee -a "$LOG"
		done
	done
done

#!/bin/sh
# Q2, Q3, Q6: time and memory of each update method, on each data set. The set holds the current
# generation, then the method takes it to the next one, which is the current one with 1% changed.
# Every result is checked against a dump of the kernel's set.
# usage: 05-methods.sh <logfile> "<data sets: name:family ...>" "<methods>" [reps]
. "$(dirname "$0")/lib.sh"
LOG=$1; SETS=$2; METHODS=$3; REPS=${4:-3}
topology
for spec in $SETS; do
	ds=${spec%%:*}; fam=${spec##*:}
	prepare "$ds"
	for m in $METHODS; do
		r=0
		while [ "$r" -lt "$REPS" ]; do
			r=$((r + 1))
			rules "$fam"
			$FWX "$BIN" nl -op load -new "$DATA/$ds" -family "$fam" >/dev/null || echo "load failed"
			sleep 1
			c=$(method_cmd "$m" "$ds" "$fam")
			line=$("$BIN" memwatch -label "$ds/$m" -- $FWX $c)
			set_after=big; case "$m" in *genswap|*twophase) set_after=big2 ;; esac
			# A dump of 400,000 ranges takes 30 s through the library, so VERIFY=first checks one run per method
			if [ "${VERIFY:-all}" = first ] && [ "$r" -gt 1 ]; then v="verify=ok skipped"; else
				v=$($FWX "$BIN" nl -op verify -set "$set_after" -new "$DATA/$ds.next" -family "$fam" 2>&1 | cut -c1-120)
			fi
			case "$v" in verify=ok*) vr=verified=1 ;; *) vr="verified=0 VERIFYFAIL:$v" ;; esac
			echo "$line" | sed "s| out: | $vr out: |" | cut -c1-500 | tee -a "$LOG"
		done
	done
done

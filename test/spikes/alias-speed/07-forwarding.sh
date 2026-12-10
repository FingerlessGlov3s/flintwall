#!/bin/sh
# Q3: how much does an update take from forwarding? iperf3 TCP through the firewall with 100 ms
# reports, the update starting part way through. The iperf3 source is outside the set, so nothing is
# dropped by policy. Scenario "free" lets the scheduler use all CPUs; "onecpu" pins iperf3, forwarding
# (which runs in the sender's softirq on veth) and the update to one CPU, the worst case.
# usage: 07-forwarding.sh <logfile> "<data sets: name:family>" "<methods>" [reps]
. "$(dirname "$0")/lib.sh"
LOG=$1; SETS=$2; METHODS=$3; REPS=${4:-3}
topology
ip netns exec fwa-net iperf3 -s -D --logfile "$OUT/ip3s.log" -p 5301
sleep 0.5
for spec in $SETS; do
	ds=${spec%%:*}; fam=${spec##*:}
	prepare "$ds"
	dst=10.2.0.2; [ "$fam" = 6 ] && dst=fd00:2::2
	for scen in free onecpu; do
		for m in none $METHODS; do
			pin=""; [ "$scen" = onecpu ] && pin="taskset -c 2"
			r=0
			while [ "$r" -lt "$REPS" ]; do
				r=$((r + 1))
				rules "$fam"
				$FWX "$BIN" nl -op load -new "$DATA/$ds" -family "$fam" >/dev/null || echo "load failed"
				if [ "$scen" = onecpu ]; then
					for pid in $(ip netns pids fwa-net); do taskset -p -c 2 "$pid" >/dev/null; done
				else
					for pid in $(ip netns pids fwa-net); do taskset -p -c 0-3 "$pid" >/dev/null; done
				fi
				t0=$(date +%s%N)
				$pin ip netns exec fwa-client iperf3 -c "$dst" -p 5301 -t 14 -i 0.1 -f m >"$OUT/ip3" 2>&1 &
				ip3=$!
				sleep 6
				c=$(method_cmd "$m" "$ds" "$fam"); [ "$m" = none ] && c=true
				u0=$(date +%s%N)
				$pin $FWX $c >/dev/null 2>"$OUT/err" || echo "update failed: $(head -c 200 "$OUT/err")"
				u1=$(date +%s%N)
				wait "$ip3"
				awk -v s="$(( (u0 - t0) / 1000000 ))" -v e="$(( (u1 - t0) / 1000000 ))" -v label="$ds/$scen/$m" '
					/sec/ && /Mbits/ && !/sender|receiver/ {
						split($3, t, "-"); a = t[1] * 1000 + 300; b = t[2] * 1000 + 300;
						for (i = 1; i <= NF; i++) if ($i == "Mbits/sec") r = $(i - 1);
						if (a > 2000 && (b <= s - 200 || a >= e + 200)) { base[++nb] = r }
						if (a < e && b > s) { dur += r; nd++; if (min == "" || r < min) min = r }
					}
					END {
						for (i = 1; i <= nb; i++) for (j = i + 1; j <= nb; j++) if (base[j] < base[i]) { x = base[i]; base[i] = base[j]; base[j] = x }
						printf "%s update_ms=%d base_median_mbps=%.0f base_p10_mbps=%.0f during_mean_mbps=%.0f during_min_mbps=%.0f intervals_during=%d\n",
							label, e - s, nb ? base[int((nb + 1) / 2)] : 0, nb ? base[int(nb / 10) + 1] : 0, nd ? dur / nd : 0, min, nd
					}' "$OUT/ip3" | tee -a "$LOG"
			done
		done
	done
done

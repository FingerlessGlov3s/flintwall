#!/bin/sh
# The worst case together, on one running machine, then pressure until something dies.
#
#   sh 05-worst.sh <arc cap in MiB, or default> <bird version> <conntrack max> <channel tables: off|spec>
#
# Order: cap the ARC, rules and aliases, conntrack at its limit, two full BGP peers into the FIB, all
# the other daemons, a full ARC. Then the things that spike: a whole-alias replacement while one BGP
# peer flaps. Then a program that grows until the kernel kills it, while the ARC is read, which
# measures what's left over and shows whether the ARC gives way.
#
# Reboot first, so slab and caches from earlier runs don't count.
. "$(dirname "$0")/lib.sh"
. "$(dirname "$0")/topo.sh"
HERE=$(dirname "$0")
TABLE=worst

CAP=${1:-512}; V=${2:-3.4.0}; CTMAX=${3:-262144}; TABLES=${4:-off}
TAG=worst-arc$CAP-bird$V-ct$CTMAX-$TABLES
PEERS=${PEERS:-2}
export RES RUN MEMTOOL

lsmod | grep -q '^zfs ' || modprobe zfs
zpool list mem >/dev/null 2>&1 || zpool import -d /dev mem
if [ "$CAP" = default ]; then
	arc_cap "$(cat /root/mem/arc_default)"
else
	arc_cap $((CAP << 20))
fi
snap "$TAG-0-start"
oom_before=$(awk '$1 == "oom_kill" {print $2}' /proc/vmstat)

sh "$HERE/02-nft.sh" || fail "02-nft.sh reported a failure"
snap "$TAG-1-nft"
sh "$HERE/03-conntrack.sh" -k "$CTMAX" || fail "03-conntrack.sh reported a failure"
snap "$TAG-2-conntrack"
LEAVE_UP=1 TABLE=worst sh "$HERE/bird-run.sh" "$V" "$PEERS" 1 "$TABLES" || fail "bird-run.sh reported a failure"
snap "$TAG-3-bird"
sh "$HERE/04-daemons.sh" || fail "04-daemons.sh reported a failure"
snap "$TAG-4-daemons"

# Now fill the ARC. It's read from disk, on a machine already holding all of the above.
arc_fill keep
sleep 3
snap "$TAG-5-arc-full"
procs "$TAG-5-arc-full"

# Everything counted again, because a check must read the value it claims.
r4=$(/opt/bird-"$V"/sbin/birdc -s "$RUN/bird.ctl" show route table master4 count | awk '/routes for/ {print $1}')
r6=$(/opt/bird-"$V"/sbin/birdc -s "$RUN/bird.ctl" show route table master6 count | awk '/routes for/ {print $1}')
k4=$(ip -4 route show table 100 | wc -l); k6=$(ip -6 route show table 100 | wc -l)
ct=$(cat /proc/sys/net/netfilter/nf_conntrack_count)
n4=$(nft list set inet flintwall big4 | tr ',' '\n' | grep -c '10\.')
n6=$(nft list set inet flintwall big6 | tr ',' '\n' | grep -c '2001:db8:a')
row "$TAG-counts" "rib4=$r4" "rib6=$r6" "fib4=$k4" "fib6=$k6" "ct=$ct" "ctmax=$(cat /proc/sys/net/netfilter/nf_conntrack_max)" "alias4=$n4" "alias6=$n6"
[ "$r4" = $((1000000 * PEERS)) ] && [ "$r6" = $((230000 * PEERS)) ] || fail "RIB counts are $r4 and $r6"
[ "$k4" = 1000000 ] && [ "$k6" = 230000 ] || fail "FIB counts are $k4 and $k6"
[ "$n4" = 400000 ] && [ "$n6" = 400000 ] || fail "alias counts are $n4 and $n6"
[ "$ct" -ge "$((CTMAX * 95 / 100))" ] || fail "conntrack has $ct entries of $CTMAX"

# The spikes. A whole-alias replacement in one transaction, during a BGP flap.
sampler_start "$RUN/$TAG-spike.sample" bird
BIRDC="/opt/bird-$V/sbin/birdc -s $RUN/bird.ctl"
$BIRDC disable p1v4 >/dev/null; $BIRDC disable p1v6 >/dev/null
sleep 3
$BIRDC enable p1v4 >/dev/null; $BIRDC enable p1v6 >/dev/null
/usr/bin/time -f '%M' -o "$RUN/spike.time" nft -f "$RUN/nft.replace"; nftst=$?
i=0
while [ "$i" -lt 300 ]; do
	[ "$($BIRDC show protocols all p1v4 | awk '$1 == "Routes:" {print $2; exit}')" = 1000000 ] && [ "$($BIRDC show protocols all p1v6 | awk '$1 == "Routes:" {print $2; exit}')" = 230000 ] && break
	sleep 2; i=$((i + 2))
done
sampler_stop
snap "$TAG-6-after-spike"
procs "$TAG-6-after-spike"
row "$TAG-spike" "nft_exit=$nftst" "nft_peak_rss_mib=$(($(cat "$RUN/spike.time") / 1024))" "reconverge_s=$i" "lowest_avail_mib=$(sampler_min_avail_mib "$RUN/$TAG-spike.sample")" "lowest_arc_mib=$(sampler_min_arc_mib "$RUN/$TAG-spike.sample")" "peak_bird_rss_mib=$(sampler_max_rss_mib "$RUN/$TAG-spike.sample")"

# Traffic through it all, both families, to catch what only a loaded data path uses
if [ "${TRAFFIC:-0}" = 1 ]; then
	ip netns exec fwt-ctsink sh -c 'iperf3 -s -D -p 5201; iperf3 -s -D -p 5202'
	sleep 1
	ip netns exec fwt-ctgen iperf3 -c 203.0.113.2 -p 5201 -b 700M -t 25 -J >"$RUN/iperf4.json" 2>&1 &
	I4=$!
	ip netns exec fwt-ctgen iperf3 -6 -c 2001:db8:ee::2 -p 5202 -b 700M -t 25 -J >"$RUN/iperf6.json" 2>&1 &
	I6=$!
	sampler_start "$RUN/$TAG-traffic.sample" bird
	sleep 15
	snap "$TAG-6b-during-traffic"
	wait "$I4" "$I6"
	sampler_stop
	pkill -x iperf3
	got4=$(awk -F: '/"bits_per_second"/ {v = $2} END {gsub(/[ ,]/, "", v); printf "%d", v / 1000000}' "$RUN/iperf4.json")
	got6=$(awk -F: '/"bits_per_second"/ {v = $2} END {gsub(/[ ,]/, "", v); printf "%d", v / 1000000}' "$RUN/iperf6.json")
	# CAKE holds the WAN at 100 Mb/s in this run, so 80 is working
	[ "$got4" -gt 80 ] && pass "IPv4 traffic ran at $got4 Mb/s" || fail "IPv4 traffic only reached $got4 Mb/s"
	[ "$got6" -gt 80 ] && pass "IPv6 traffic ran at $got6 Mb/s" || fail "IPv6 traffic only reached $got6 Mb/s"
	row "$TAG-traffic" "ipv4_mbps=$got4" "ipv6_mbps=$got6" "lowest_avail_mib=$(sampler_min_avail_mib "$RUN/$TAG-traffic.sample")"
fi

# The list of what must survive, taken before the pressure
ALIVE="bird unbound dnsmasq radvd chronyd pppd keepalived conntrackd sshd"

# Pressure, with reads to keep the ARC active, until the kernel kills the hog. It's the preferred
# victim, so anything else dying says the kernel ran out in a way that a target didn't help.
(while :; do for f in /mem/fill/*; do cat "$f" >/dev/null 2>&1; done; done) &
READER=$!
sampler_start "$RUN/$TAG-pressure.sample" memtool
HOGLOG=$RUN/$TAG-hog.log
rm -f "$HOGLOG"
start=$(date +%s)
sh -c "echo 1000 >/proc/self/oom_score_adj; exec $MEMTOOL hog -grow-mb 16 -every 250ms -log $HOGLOG" 2>/dev/null &
HOG=$!
i=0
while kill -0 "$HOG" 2>/dev/null && [ "$i" -lt 900 ]; do sleep 1; i=$((i + 1)); done
kill "$HOG" 2>/dev/null
wait "$HOG" 2>/dev/null
kill "$READER" 2>/dev/null
wait "$READER" 2>/dev/null
elapsed=$(($(date +%s) - start))
sampler_stop
sleep 5
snap "$TAG-7-after-pressure"
got=$(tail -1 "$HOGLOG" 2>/dev/null | awk '{print $2}')
oom_after=$(awk '$1 == "oom_kill" {print $2}' /proc/vmstat)

dmesg | grep -E 'Out of memory|oom-kill:|Killed process' >"$RES/$TAG-oom.txt"
victims=$(grep -E 'Killed process' "$RES/$TAG-oom.txt" | sed -E 's/.*Killed process [0-9]+ \(([^)]*)\).*/\1/' | sort | uniq -c | awk '{printf "%s:%s ", $2, $1}')
dead=""
for p in $ALIVE; do pidof "$p" >/dev/null || dead="$dead $p"; done
[ -z "$dead" ] && pass "all the daemons survived" || fail "daemons that died:$dead"
row "$TAG-pressure" "hog_reached_mib=${got:-0}" "seconds=$elapsed" "lowest_arc_mib=$(sampler_min_arc_mib "$RUN/$TAG-pressure.sample")" "lowest_avail_mib=$(sampler_min_avail_mib "$RUN/$TAG-pressure.sample")" "oom_kills=$((oom_after - oom_before))" "victims=$victims" "dead=$dead" "failed=$FAILED"
exit "$FAILED"

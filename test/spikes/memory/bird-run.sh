#!/bin/sh
# Runs one BIRD under one load and writes one row of results.
#
#   sh bird-run.sh <version> <peers: 1|2> <fib: 0|1> <tables: off|spec> [threads] [feeder: go|bird] [table: full|default]
#
# tables=spec is the channel defaults in the routing settings: import table, keep filtered, export
# table. off is all three off. BIRD runs in the main namespace, as on the appliance, and the routes
# go to kernel table 100, so nothing on this machine ever routes by them. Feeders run in namespaces.
#
# Set LEAVE_UP=1 to leave it all running after the checks, for the worst case run.
. "$(dirname "$0")/lib.sh"
TABLE=${TABLE:-bird}

V=$1; PEERS=$2; FIB=$3; TABLES=$4; THREADS=${5:-1}; FEEDER=${6:-go}; KIND=${7:-full}
N4=${N4:-1000000}; N6=${N6:-230000}
LEAVE_UP=${LEAVE_UP:-0}
[ "$KIND" = default ] && { N4=1; N6=1; }

LABEL=bird-$V-p$PEERS-fib$FIB-$TABLES-t$THREADS-$FEEDER-$KIND
PREFIX=/opt/bird-$V
SOCK=$RUN/bird.ctl
BIRDC="$PREFIX/sbin/birdc -s $SOCK"
CONF=$RUN/bird.conf
FAILED=0

stop_all() {
	[ -f "$RUN/bird.pid" ] && kill "$(cat "$RUN/bird.pid")" 2>/dev/null
	pkill -x bird 2>/dev/null
	pkill -f 'memtool bgpfeed' 2>/dev/null
	i=0
	while pidof bird >/dev/null && [ "$i" -lt 240 ]; do sleep 1; i=$((i + 1)); done
	# Not every BIRD stops on a signal: a feeder left with no neighbour has been seen ignoring it
	pkill -9 -x bird 2>/dev/null
	ip route flush table 100 2>/dev/null
	ip -6 route flush table 100 2>/dev/null
	for i in 1 2; do ip link del "peer$i" 2>/dev/null; ip netns del "fwt-peer$i" 2>/dev/null; done
	rm -f "$RUN/bird.pid" "$SOCK"
}
[ "$LEAVE_UP" = 1 ] || trap stop_all EXIT
trap 'exit 143' TERM INT
stop_all

# Peer n: 198.51.100.(4n-3)/30 here and 198.51.100.(4n-2) there, 2001:db8:f00n::1 and ::2
peer4_local() { echo "198.51.100.$((4 * $1 - 3))"; }
peer4_far() { echo "198.51.100.$((4 * $1 - 2))"; }
peer6_local() { echo "2001:db8:f00$1::1"; }
peer6_far() { echo "2001:db8:f00$1::2"; }

for n in $(seq 1 "$PEERS"); do
	ns=fwt-peer$n
	ip netns add "$ns"
	ip -n "$ns" link set lo up
	ip link add "peer$n" type veth peer name eth0 netns "$ns"
	ip addr add "$(peer4_local "$n")/30" dev "peer$n"
	ip addr add "$(peer6_local "$n")/64" dev "peer$n" nodad
	ip link set "peer$n" up
	ip -n "$ns" addr add "$(peer4_far "$n")/30" dev eth0
	ip -n "$ns" addr add "$(peer6_far "$n")/64" dev eth0 nodad
	ip -n "$ns" link set eth0 up
done

# The optional template lines
if [ "$TABLES" = spec ]; then
	CHAN="import table on; import keep filtered on; export table on;"
else
	CHAN="import table off; import keep filtered off; export table off;"
fi

{
	echo "router id 192.0.2.1;"
	echo "log \"$RUN/bird.log\" { warning, error, fatal };"
	case $V in
	3.*) [ "$THREADS" = default ] || echo "threads $THREADS;" ;;
	esac
	echo "protocol device { scan time 10; }"
	if [ "$FIB" = 1 ]; then
		echo "protocol kernel k4 { ipv4 { import none; export all; }; kernel table 100; }"
		echo "protocol kernel k6 { ipv6 { import none; export all; }; kernel table 100; }"
	fi
	for n in $(seq 1 "$PEERS"); do
		as=$((65000 + n))
		echo "protocol bgp p${n}v4 { local $(peer4_local "$n") as 65000; neighbor $(peer4_far "$n") as $as; hold time 240; ipv4 { import all; export none; $CHAN }; }"
		echo "protocol bgp p${n}v6 { local $(peer6_local "$n") as 65000; neighbor $(peer6_far "$n") as $as; hold time 240; ipv6 { import all; export none; $CHAN }; }"
	done
} >"$CONF"

# A second BIRD as the feeder, with a static table. Its filter-free routes all share one attribute
# set per peer, and it's in the same machine, so it's the cross-check rather than the main load.
start_bird_feeder() {
	FC=$RUN/feeder.conf
	{
		echo "router id 192.0.2.2;"
		echo "log \"$RUN/feeder.log\" { warning, error, fatal };"
		echo "protocol device { scan time 60; }"
		printf "protocol static s4 { ipv4;
include \"%s\";
}
" "$RUN/static4.conf"
		printf "protocol static s6 { ipv6;
include \"%s\";
}
" "$RUN/static6.conf"
		echo "protocol bgp p1v4 { local $(peer4_far 1) as 65001; neighbor $(peer4_local 1) as 65000; hold time 240; ipv4 { import none; export all; }; }"
		echo "protocol bgp p1v6 { local $(peer6_far 1) as 65001; neighbor $(peer6_local 1) as 65000; hold time 240; ipv6 { import none; export all; }; }"
		if [ "$PEERS" = 2 ]; then
			echo "protocol bgp p2v4 { local $(peer4_far 2) as 65002; neighbor $(peer4_local 2) as 65000; hold time 240; ipv4 { import none; export all; }; }"
			echo "protocol bgp p2v6 { local $(peer6_far 2) as 65002; neighbor $(peer6_local 2) as 65000; hold time 240; ipv6 { import none; export all; }; }"
		fi
	} >"$FC"
	[ -f "$RUN/static4.conf" ] || "$MEMTOOL" bgpfeed -dump 4 -count "$N4" >"$RUN/static4.conf"
	[ -f "$RUN/static6.conf" ] || "$MEMTOOL" bgpfeed -dump 6 -count "$N6" >"$RUN/static6.conf"
	# One namespace can't hold both peers' addresses and links here, so the feeder for two peers isn't built
	[ "$PEERS" = 1 ] || { echo "FATAL: the BIRD feeder only does one peer"; exit 2; }
	ip netns exec fwt-peer1 "$PREFIX/sbin/bird" -c "$FC" -s "$RUN/feeder.ctl" -P "$RUN/feeder.pid" || { echo "FATAL: feeder failed"; exit 2; }
}

expect=$N4
DEFARG=""
[ "$KIND" = default ] && DEFARG=-default-only

snap "$LABEL-before"
before_avail=$(mi MemAvailable); before_slab=$(mi Slab)

if [ "$FEEDER" = bird ]; then
	start_bird_feeder
else
	for n in $(seq 1 "$PEERS"); do
		as=$((65000 + n))
		ip netns exec "fwt-peer$n" "$MEMTOOL" bgpfeed -listen "$(peer4_far "$n")" -family 4 -count "$N4" -as "$as" -next-hop "$(peer4_far "$n")" -router-id "192.0.2.$((n + 1))" -salt "$n" -samples "$RUN/samples4" $DEFARG >"$RUN/feed-$n-4.log" 2>&1 &
		ip netns exec "fwt-peer$n" "$MEMTOOL" bgpfeed -listen "$(peer6_far "$n")" -family 6 -count "$N6" -as "$as" -next-hop "$(peer6_far "$n")" -router-id "192.0.2.$((n + 1))" -salt "$((n + 10))" -samples "$RUN/samples6" $DEFARG >"$RUN/feed-$n-6.log" 2>&1 &
	done
	sleep 1
fi

"$PREFIX/sbin/bird" -p -c "$CONF" || { echo "FATAL: config rejected"; cat "$CONF"; exit 2; }
sampler_start "$RUN/$LABEL.sample" bird
start=$(date +%s)
"$PREFIX/sbin/bird" -c "$CONF" -s "$SOCK" -P "$RUN/bird.pid" || { echo "FATAL: bird failed to start"; exit 2; }
sleep 1
DUTPID=$(cat "$RUN/bird.pid")

# Routes imported by a protocol, read from BIRD
imported() { # protocol
	$BIRDC show protocols all "$1" 2>/dev/null | awk '$1 == "Routes:" {print $2; exit}'
}
rib_total() { # table: routes in that table
	$BIRDC show route table "$1" count 2>/dev/null | awk '/routes for/ {print $1; exit}'
}
kernel_count() { # 4|6
	ip "-$1" route show table 100 2>/dev/null | wc -l
}

wait_converged() {
	i=0
	while [ "$i" -lt "${CONVERGE_LIMIT:-900}" ]; do
		if ! kill -0 "$DUTPID" 2>/dev/null; then
			echo "BIRD exited or crashed. Kernel log: $(dmesg | tail -1)"
			return 1
		fi
		good=1
		for n in $(seq 1 "$PEERS"); do
			[ "$(imported "p${n}v4")" = "$N4" ] || good=0
			[ "$(imported "p${n}v6")" = "$N6" ] || good=0
		done
		if [ "$good" = 1 ] && [ "$FIB" = 1 ]; then
			[ "$(kernel_count 4)" = "$N4" ] || good=0
			[ "$(kernel_count 6)" = "$N6" ] || good=0
		fi
		[ "$good" = 1 ] && return 0
		sleep 2
		i=$((i + 2))
	done
	return 1
}

if ! wait_converged; then
	fail "not converged"
	row "$LABEL" "not_converged=1" "crash=$(dmesg | grep -c 'bird.*trap')"
	$BIRDC show protocols
	tail -20 "$RUN/bird.log"
	sampler_stop
	exit 1
fi
conv=$(($(date +%s) - start))
echo "converged in $conv s"

# The table holds what it should: counted, and spot checked from the feeder's own list
r4=$(rib_total master4); r6=$(rib_total master6)
want4=$((N4 * PEERS)); want6=$((N6 * PEERS))
[ "$r4" = "$want4" ] && pass "master4 has $r4 routes" || fail "master4 has $r4 routes, wanted $want4"
[ "$r6" = "$want6" ] && pass "master6 has $r6 routes" || fail "master6 has $r6 routes, wanted $want6"
k4=0; k6=0
if [ "$FIB" = 1 ]; then
	k4=$(kernel_count 4); k6=$(kernel_count 6)
	[ "$k4" = "$N4" ] && pass "kernel table 100 has $k4 IPv4 routes" || fail "kernel has $k4 IPv4 routes, wanted $N4"
	[ "$k6" = "$N6" ] && pass "kernel table 100 has $k6 IPv6 routes" || fail "kernel has $k6 IPv6 routes, wanted $N6"
	if [ "$FEEDER" = go ]; then
		for p in $(cat "$RUN/samples4" "$RUN/samples6"); do
			fam=-4; case $p in *:*) fam=-6 ;; esac
			[ -n "$(ip "$fam" route show table 100 "$p")" ] || fail "sent prefix $p isn't in the kernel"
		done
	fi
	# And this control isn't: nothing was sent in 192.0.2.0/24
	[ -z "$(ip route show table 100 192.0.2.0/24)" ] && pass "unsent prefix is absent" || fail "unsent prefix is present"
else
	k4=$(kernel_count 4); k6=$(kernel_count 6)
	[ "$k4" = 0 ] && [ "$k6" = 0 ] && pass "no routes in the kernel, as configured" || fail "kernel has $k4 and $k6 routes with export off"
fi

sleep "${SETTLE_S:-30}"
snap "$LABEL-settled"
procs "$LABEL-settled" '^(bird|memtool)$'
$BIRDC show memory >"$RES/$LABEL.showmem" 2>&1
[ "$FIB" = 1 ] && grep -A6 '^Id 100\|^100:' /proc/net/fib_triestat >"$RES/$LABEL.triestat" 2>/dev/null

rd() { awk -v k="$1:" '$1 == k {print $2}' "/proc/$DUTPID/status"; }
rss=$(rd VmRSS); anon=$(rd RssAnon); hwm=$(rd VmHWM); th=$(rd Threads)
avail=$(mi MemAvailable); slab=$(mi Slab)
total=$($BIRDC show memory 2>/dev/null | awk '/^Total:/ {print $2, $3}')

if [ "$LEAVE_UP" = 1 ]; then
	sampler_stop
	row "$LABEL" "conv_s=$conv" "rss_mib=$((rss / 1024))" "anon_mib=$((anon / 1024))" "hwm_mib=$((hwm / 1024))" "threads=$th" "slab_delta_mib=$(((slab - before_slab) / 1024))" "avail_delta_mib=$(((before_avail - avail) / 1024))" "rib4=$r4" "rib6=$r6" "fib4=$k4" "fib6=$k6" "bird_total=$total" "failed=$FAILED"
	trap - EXIT
	exit "$FAILED"
fi

# Loaded: one peer drops its session and comes back. The whole table is withdrawn, and then sent
# again, and the second peer's routes take over in between when there's a second peer.
$BIRDC disable p1v4 >/dev/null; $BIRDC disable p1v6 >/dev/null
sleep 5
$BIRDC enable p1v4 >/dev/null; $BIRDC enable p1v6 >/dev/null
flap_start=$(date +%s)
sleep 5
if wait_converged; then
	flap=$(($(date +%s) - flap_start))
else
	flap=timeout
	fail "not converged after the flap"
fi
sleep "${SETTLE_S:-30}"
snap "$LABEL-after-flap"
procs "$LABEL-after-flap" '^(bird|memtool)$'
$BIRDC show memory >"$RES/$LABEL.showmem-flap" 2>&1
sampler_stop
rss2=$(rd VmRSS); hwm2=$(rd VmHWM)
min_av=$(sampler_min_avail_mib "$RUN/$LABEL.sample")

row "$LABEL" "conv_s=$conv" "flap_s=$flap" "rss_mib=$((rss / 1024))" "anon_mib=$((anon / 1024))" "hwm_mib=$((hwm / 1024))" "rss_flap_mib=$((rss2 / 1024))" "hwm_flap_mib=$((hwm2 / 1024))" "threads=$th" "slab_delta_mib=$(((slab - before_slab) / 1024))" "avail_delta_mib=$(((before_avail - avail) / 1024))" "min_avail_mib=$min_av" "rib4=$r4" "rib6=$r6" "fib4=$k4" "fib6=$k6" "bird_total=$total" "oom=$(awk '$1 == "oom_kill" {print $2}' /proc/vmstat)" "failed=$FAILED"
exit "$FAILED"

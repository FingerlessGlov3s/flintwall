#!/bin/sh
# What does a connection do to a dynamic BGP parent (neighbor range, dynamic name)? Specifically, can
# a remote host get a child protocol removed, which is what reaches the use after free in
# bgp_listen_free()? Also, connections that never establish, which is what any host in the range can do.
#
#   sh 09-dynamic-bgp.sh valgrind <prefix> control|parent   one valgrind session, small and read step by step
#   sh 09-dynamic-bgp.sh hammer <prefix> [attempts]         no valgrind, repeated connections
#
# valgrind control: after all the connections, a reconfigure removes an ordinary peer, as the positive
# control, so a clean result can't just mean valgrind saw nothing.
# valgrind parent: after all the connections, a reconfigure removes the dynamic parents, which removes
# their children. That's an operator doing it, not a peer.
#
# Runs in namespaces, on IPv4 and IPv6, with no routes to the kernel. Everything is read back, from
# birdc and the kernel's log.
set -u
HOW=$1; PREFIX=$2; ARG=${3:-}
MEMTOOL=${MEMTOOL:-$(dirname "$0")/memtool}
D=$(mktemp -d)
BIRD=$PREFIX/sbin/bird
C="$PREFIX/sbin/birdc -s $D/a.ctl"
A="ip netns exec fwd-a"
P="ip netns exec fwd-p"

cleanup() {
	for ns in fwd-a fwd-p; do
		ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
		ip netns del "$ns" 2>/dev/null
	done
	[ "${KEEP_LOG:-}" = 1 ] || rm -rf "$D"
}
trap cleanup EXIT
trap 'exit 143' TERM INT

crashes() { dmesg | grep -cE 'bird\[[0-9]+\]: segfault|traps: bird\['; }

ip netns add fwd-a; ip netns add fwd-p
ip -n fwd-a link set lo up; ip -n fwd-p link set lo up
ip -n fwd-a link add eth0 type veth peer name eth0 netns fwd-p
ip -n fwd-a addr add 198.51.100.1/24 dev eth0
ip -n fwd-a addr add 2001:db8:f001::1/48 dev eth0 nodad
ip -n fwd-p addr add 198.51.100.2/24 dev eth0
ip -n fwd-p addr add 2001:db8:f001::2/48 dev eth0 nodad
# In the ranges, and one outside each as a control
n=64; while [ "$n" -lt 127 ]; do ip -n fwd-p addr add "198.51.100.$n/24" dev eth0; n=$((n + 1)); done
ip -n fwd-p addr add 198.51.100.200/24 dev eth0
n=100; while [ "$n" -lt 400 ]; do ip -n fwd-p addr add "2001:db8:f001:64::$(printf %x "$n")/48" dev eth0 nodad; n=$((n + 1)); done
ip -n fwd-p addr add 2001:db8:f001:65::1/48 dev eth0 nodad
ip -n fwd-a link set eth0 up; ip -n fwd-p link set eth0 up

ctrl() {
	echo 'protocol bgp ctrl4 { local 198.51.100.1 as 65000; neighbor 198.51.100.2 as 65001; ipv4 { import all; export none; }; }'
	echo 'protocol bgp ctrl6 { local 2001:db8:f001::1 as 65000; neighbor 2001:db8:f001::2 as 65001; ipv6 { import all; export none; }; }'
}
dyn() {
	echo 'protocol bgp dyn4 { local 198.51.100.1 as 65000; neighbor range 198.51.100.64/26 external; dynamic name "dyn4x"; ipv4 { import all; export none; }; }'
	echo 'protocol bgp dyn6 { local 2001:db8:f001::1 as 65000; neighbor range 2001:db8:f001:64::/64 external; dynamic name "dyn6x"; ipv6 { import all; export none; }; }'
}
base() { echo 'router id 192.0.2.1;'; echo 'protocol device { scan time 10; }'; }
{ base; ctrl; dyn; } >"$D/full.conf"
{ base; dyn; } >"$D/noctrl.conf"
{ base; ctrl; } >"$D/nodyn.conf"
"$BIRD" -p -c "$D/full.conf" || { echo "FATAL: config rejected"; exit 2; }

$P "$MEMTOOL" bgpfeed -listen 198.51.100.2 -family 4 -count 200 -as 65001 -next-hop 198.51.100.2 >/dev/null 2>&1 &
$P "$MEMTOOL" bgpfeed -listen 2001:db8:f001::2 -family 6 -count 100 -as 65001 -next-hop 2001:db8:f001::2 >/dev/null 2>&1 &
sleep 1

children() { $C show protocols 2>/dev/null | grep -cE '^dyn[46]x'; }
list() { $C show protocols 2>/dev/null | grep -E '^dyn[46]x' | awk '{print "  " $1, $4, $NF}'; }
conn() { $P "$MEMTOOL" bgpconn "$@"; }
alive() { $C show status 2>/dev/null | grep -q 'Daemon is up'; }

if [ "$HOW" = valgrind ]; then
	V=${VLOG:-$D/v.log}
	rm -f "$V"
	$A valgrind --tool=memcheck --log-file="$V" --num-callers=10 "$BIRD" -f -c "$D/full.conf" -s "$D/a.ctl" </dev/null >/dev/null 2>&1 &
	sleep 30
	bad() { echo "    valgrind so far: bgp_listen=$(grep -cE 'bgp_listen_(free|unregister)' "$V") invalid_in_all=$(grep -cE 'Invalid (read|write)' "$V") alive=$(alive && echo yes || echo no)"; }
	$C show protocols 2>/dev/null | grep -E '^ctrl|^dyn' | awk '{print "  " $1, $4, $NF}'
	bad
	# Each family, each way of connecting, from its own source address
	for fam in 4 6; do
		if [ "$fam" = 4 ]; then R=198.51.100.1; S1=198.51.100.64; S2=198.51.100.65; S3=198.51.100.66; S4=198.51.100.67; S5=198.51.100.68; OUT=198.51.100.200
		else R=2001:db8:f001::1; S1=2001:db8:f001:64::64; S2=2001:db8:f001:64::65; S3=2001:db8:f001:64::66; S4=2001:db8:f001:64::67; S5=2001:db8:f001:64::68; OUT=2001:db8:f001:65::1; fi
		echo "--- IPv$fam: a source outside the range, the control for no child"
		before=$(children)
		conn -remote "$R" -source "$OUT" -mode tcp
		sleep 3; echo "  children before=$before after=$(children)"
		echo "--- IPv$fam: a full session, held 4 s, then closed"
		conn -remote "$R" -source "$S1" -mode open -hold 4s &
		sleep 2.5; echo "  during:"; list
		wait $!
		sleep 3; echo "  3 s after closing:"; list; bad
		echo "--- IPv$fam: the same source again"
		conn -remote "$R" -source "$S1" -mode open -hold 1s
		sleep 2; list | tail -3
		for m in tcp silent garbage badopen; do
			case $m in tcp) S=$S2 ;; silent) S=$S3 ;; garbage) S=$S4 ;; badopen) S=$S5 ;; esac
			echo "--- IPv$fam: $m"
			conn -remote "$R" -source "$S" -mode "$m" -hold 1s
			sleep 3; echo "  children=$(children)"; bad
		done
	done
	echo "--- 30 s more, in case removal is delayed"
	sleep 30; list; bad
	if [ "$ARG" = control ]; then
		echo "--- positive control: a reconfigure removes the ordinary peers"
		$C configure "\"$D/noctrl.conf\"" 2>&1 | tail -1 | cut -c1-60
		sleep 15; bad
	else
		echo "--- a reconfigure removes the dynamic parents, and with them the children"
		$C configure "\"$D/nodyn.conf\"" 2>&1 | tail -1 | cut -c1-60
		sleep 15; echo "  children=$(children)"; bad
	fi
	$C show protocols 2>/dev/null | awk 'NR > 2 {print "  " $1, $4}' | head -12
	echo "--- stop"
	$C down >/dev/null 2>&1
	sleep 8
	grep -E "Invalid (read|write)" -A1 "$V" | grep -E "   at " | sed -E 's/==[0-9]+==//; s/ +at 0x[0-9A-F]+: //' | sort | uniq -c | cut -c1-70
	grep -E "Invalid (read|write)" -A9 "$V" | grep -E "proto_cleanup|bgp_decision|bgp_incoming|bgp_spawn|proto_commit" | sed -E 's/==[0-9]+==//; s/ +by 0x[0-9A-F]+: //' | sort | uniq -c | cut -c1-70
	grep "ERROR SUMMARY" "$V" | sed -E 's/==[0-9]+==//' | cut -c1-70
	exit 0
fi

# Repeated, without valgrind
N=${ARG:-300}
$A "$BIRD" -c "$D/full.conf" -s "$D/a.ctl" -P "$D/a.pid" || { echo "FATAL: BIRD failed to start"; exit 2; }
sleep 8
PID=$(cat "$D/a.pid")
rssk() { awk '$1 == "VmRSS:" {print $2}' "/proc/$PID/status" 2>/dev/null; }
threads() { awk '$1 == "Threads:" {print $2}' "/proc/$PID/status" 2>/dev/null; }
report() { # label, crashes before
	echo "$1: crashes=$(($(crashes) - $2)) same_process=$(kill -0 "$PID" 2>/dev/null && echo yes || echo no) children=$(children) rss_kb=$(rssk) threads=$(threads)"
}
echo "start: rss_kb=$(rssk) threads=$(threads) children=$(children)"
for fam in 4 6; do
	if [ "$fam" = 4 ]; then R=198.51.100.1; S=198.51.100.64; MANY=62
	else R=2001:db8:f001::1; S=2001:db8:f001:64::64; MANY=300; fi
	for m in open tcp silent garbage badopen; do
		b=$(crashes)
		echo "IPv$fam $m, one source, $N times: $(conn -remote "$R" -source "$S" -mode "$m" -count "$N" -gap 20ms)"
		report "  after" "$b"
		if ! kill -0 "$PID" 2>/dev/null; then echo "BIRD is gone"; exit 1; fi
	done
	b=$(crashes)
	echo "IPv$fam open, $MANY sources in the range, $N times: $(conn -remote "$R" -source "$S" -sources "$MANY" -mode open -count "$N" -gap 20ms)"
	report "  after" "$b"
	if ! kill -0 "$PID" 2>/dev/null; then echo "BIRD is gone"; exit 1; fi
done
sleep 10
b=$(crashes)
report "10 s later" "$b"
$C show protocols 2>/dev/null | grep -E '^dyn[46]x' | awk '{print $4, $NF}' | sort | uniq -c | sort -rn | head -6
echo "a reconfigure that removes the parents and children, by an operator:"
b=$(crashes)
$C configure "\"$D/nodyn.conf\"" 2>&1 | tail -1 | cut -c1-60
i=0; while [ "$i" -lt 60 ] && [ "$(children)" != 0 ] && kill -0 "$PID" 2>/dev/null; do sleep 1; i=$((i + 1)); done
report "  after $i s" "$b"
if kill -0 "$PID" 2>/dev/null; then
	b=$(crashes)
	$C down >/dev/null 2>&1
	i=0; while [ "$i" -lt 30 ] && kill -0 "$PID" 2>/dev/null; do sleep 1; i=$((i + 1)); done
	echo "stopped: crashes=$(($(crashes) - b))"
fi
echo RESULT-DONE

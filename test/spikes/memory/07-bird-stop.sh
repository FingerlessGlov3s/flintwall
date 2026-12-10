#!/bin/sh
# Does this BIRD crash when it stops, or when a commit removes a peer, and what does that leave behind?
# Found because BIRD 3.4.0 segfaulted in bgp_listen_free() while stopping.
#
#   sh 07-bird-stop.sh <prefix> [rounds]
#
# Each count comes from the kernel's log. Runs in namespaces, with routes in a table no rule uses.
set -u
PREFIX=$1; ROUNDS=${2:-5}
MEMTOOL=${MEMTOOL:-$(dirname "$0")/memtool}
D=$(mktemp -d)
BIRD=$PREFIX/sbin/bird
C="$PREFIX/sbin/birdc -s $D/a.ctl"
A="ip netns exec fws-a"
F="ip netns exec fws-f"

crashes() { dmesg | grep -cE 'bird\[[0-9]+\]: segfault|traps: bird\['; }

cleanup() {
	for ns in fws-a fws-f; do
		ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
		ip netns del "$ns" 2>/dev/null
	done
	rm -rf "$D"
}
trap cleanup EXIT
trap 'exit 143' TERM INT

ip netns add fws-a; ip netns add fws-f
ip -n fws-a link set lo up; ip -n fws-f link set lo up
ip -n fws-a link add eth0 type veth peer name eth0 netns fws-f
ip -n fws-a addr add 198.51.100.1/29 dev eth0
ip -n fws-a addr add 2001:db8:1::1/64 dev eth0 nodad
ip -n fws-f addr add 198.51.100.2/29 dev eth0
ip -n fws-f addr add 198.51.100.3/29 dev eth0
ip -n fws-f addr add 2001:db8:1::2/64 dev eth0 nodad
ip -n fws-a link set eth0 up
ip -n fws-f link set eth0 up

$F "$MEMTOOL" bgpfeed -listen 198.51.100.2 -family 4 -count 2000 -as 65001 -next-hop 198.51.100.2 >/dev/null 2>&1 &
$F "$MEMTOOL" bgpfeed -listen 2001:db8:1::2 -family 6 -count 500 -as 65001 -next-hop 2001:db8:1::2 >/dev/null 2>&1 &
$F "$MEMTOOL" bgpfeed -listen 198.51.100.3 -family 4 -count 2000 -as 65003 -next-hop 198.51.100.3 -salt 2 >/dev/null 2>&1 &
sleep 1

base() {
	cat <<EOF
router id 192.0.2.1;
protocol device { scan time 10; }
protocol kernel k4 { ipv4 { import none; export all; }; kernel table 100; }
protocol kernel k6 { ipv6 { import none; export all; }; kernel table 100; }
protocol bgp p4 { local 198.51.100.1 as 65000; neighbor 198.51.100.2 as 65001; ipv4 { import all; export none; }; }
protocol bgp p6 { local 2001:db8:1::1 as 65000; neighbor 2001:db8:1::2 as 65001; ipv6 { import all; export none; }; }
EOF
}
base >"$D/one.conf"
{ base; echo 'protocol bgp x4 { local 198.51.100.1 as 65000; neighbor 198.51.100.3 as 65003; ipv4 { import all; export none; }; }'; } >"$D/two.conf"

start() { # conf
	$A "$BIRD" -c "$1" -s "$D/a.ctl" -P "$D/a.pid" || { echo "FATAL: BIRD failed to start"; exit 2; }
	sleep 1
	PID=$(cat "$D/a.pid")
	i=0
	while [ "$i" -lt 30 ]; do
		$C show protocols p4 2>/dev/null | grep -q Established && $C show protocols p6 2>/dev/null | grep -q Established && break
		sleep 1
		i=$((i + 1))
	done
	# A check that the sessions came up, or a clean stop would mean nothing
	$C show protocols p4 2>/dev/null | grep -q Established || echo "WARNING: p4 never came up"
}
waitgone() {
	i=0
	while kill -0 "$PID" 2>/dev/null && [ "$i" -lt 30 ]; do sleep 1; i=$((i + 1)); done
	sleep 1
}

"$BIRD" --version 2>&1

for how in ${HOWS:-down term flap-then-down flap-then-term reconfig-then-down}; do
	[ "$how" = none ] && continue
	before=$(crashes); left=0
	r=0
	while [ "$r" -lt "$ROUNDS" ]; do
		start "$D/one.conf"
		sleep 2
		case $how in
		reconfig-*)
			$C configure "\"$D/one.conf\"" >/dev/null 2>&1
			sleep 3
			;;
		flap-*)
			# A peer turned off and on, which a commit or an operator can do
			$C disable p4 >/dev/null 2>&1; $C disable p6 >/dev/null 2>&1
			sleep 2
			$C enable p4 >/dev/null 2>&1; $C enable p6 >/dev/null 2>&1
			sleep 3
			kill -0 "$PID" 2>/dev/null || echo "died during the flap, before the stop"
			;;
		esac
		case $how in
		*down) $C down >/dev/null 2>&1 ;;
		*) kill "$PID" ;;
		esac
		waitgone
		n=$($A ip -4 route show table 100 | wc -l)
		[ "$n" -gt 0 ] && left=$((left + 1))
		$A ip -4 route flush table 100 2>/dev/null
		$A ip -6 route flush table 100 2>/dev/null
		r=$((r + 1))
	done
	echo "stop by $how: $(($(crashes) - before)) crashes in $ROUNDS stops, $left stops left routes in the kernel"
done

# A commit removing a peer: the protocol is freed while the daemon keeps running. This is the case
# that would matter most, so the daemon has to be the same process at the end.
before=$(crashes)
start "$D/two.conf"
r=0; died=no
while [ "$r" -lt "$ROUNDS" ]; do
	$C configure "\"$D/one.conf\"" >/dev/null 2>&1
	sleep 3
	kill -0 "$PID" 2>/dev/null || { died="yes, in round $r"; break; }
	$C configure "\"$D/two.conf\"" >/dev/null 2>&1
	sleep 3
	kill -0 "$PID" 2>/dev/null || { died="yes, in round $r"; break; }
	r=$((r + 1))
done
during=$(($(crashes) - before))
[ "$died" = no ] && { $C down >/dev/null 2>&1; waitgone; }
echo "removing and adding a peer by reconfigure, $ROUNDS rounds: $during crashes while running, died: $died, $(($(crashes) - before - during)) when stopped after"
echo RESULT-DONE

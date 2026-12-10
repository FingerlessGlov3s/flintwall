#!/bin/sh
# Does this build of BIRD work once routes arrive? A broken build can start and parse its config
# perfectly well, and then die on the first route. So the image build runs this on what it built.
#
#   sh bird-import-test.sh <prefix, holding sbin/bird and sbin/birdc> [IPv4 routes] [IPv6 routes]
#
# Everything is in namespaces, and the routes go in a kernel table no rule uses.
#
#   memtool bgpfeed --- bird under test --- second bird of the same build
#                            |
#                       kernel table 100
#
# It checks each family in the table, in the kernel and on the far peer, then does what walks the
# rest of the route code: every route printed, a reconfigure, a peer flap, a clean stop. Exit 0 only
# if BIRD is still the same process at the end, and stopped cleanly. Needs ip, memtool and awk.
set -u
PREFIX=$1; N4=${2:-5000}; N6=${3:-2000}
MEMTOOL=${MEMTOOL:-$(dirname "$0")/memtool}
D=$(mktemp -d)
FAILED=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILED=1; }

A="ip netns exec fwi-a"
F="ip netns exec fwi-f"
B="ip netns exec fwi-b"
BIRD=$PREFIX/sbin/bird
CA="$PREFIX/sbin/birdc -s $D/a.ctl"
CB="$PREFIX/sbin/birdc -s $D/b.ctl"

cleanup() {
	for p in "$D"/*.pid; do [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null; done
	for ns in fwi-a fwi-f fwi-b; do
		ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
		ip netns del "$ns" 2>/dev/null
	done
	rm -rf "$D"
}
trap cleanup EXIT
trap 'exit 143' TERM INT

for ns in fwi-a fwi-f fwi-b; do
	ip netns add "$ns"
	ip -n "$ns" link set lo up
done
ip -n fwi-a link add eth0 type veth peer name eth0 netns fwi-f
ip -n fwi-a link add eth1 type veth peer name eth0 netns fwi-b
ip -n fwi-a addr add 198.51.100.1/30 dev eth0
ip -n fwi-a addr add 2001:db8:1::1/64 dev eth0 nodad
ip -n fwi-f addr add 198.51.100.2/30 dev eth0
ip -n fwi-f addr add 2001:db8:1::2/64 dev eth0 nodad
ip -n fwi-a addr add 198.51.100.5/30 dev eth1
ip -n fwi-a addr add 2001:db8:2::1/64 dev eth1 nodad
ip -n fwi-b addr add 198.51.100.6/30 dev eth0
ip -n fwi-b addr add 2001:db8:2::2/64 dev eth0 nodad
ip -n fwi-a link set eth0 up
ip -n fwi-a link set eth1 up
ip -n fwi-f link set eth0 up
ip -n fwi-b link set eth0 up

cat >"$D/a.conf" <<EOF
router id 192.0.2.1;
protocol device { scan time 10; }
protocol kernel k4 { ipv4 { import none; export all; }; kernel table 100; }
protocol kernel k6 { ipv6 { import none; export all; }; kernel table 100; }
protocol bgp f4 { local 198.51.100.1 as 65000; neighbor 198.51.100.2 as 65001; ipv4 { import all; export none; import table on; import keep filtered on; export table on; }; }
protocol bgp f6 { local 2001:db8:1::1 as 65000; neighbor 2001:db8:1::2 as 65001; ipv6 { import all; export none; import table on; import keep filtered on; export table on; }; }
protocol bgp b4 { local 198.51.100.5 as 65000; neighbor 198.51.100.6 as 65002; ipv4 { import none; export all; import table on; import keep filtered on; export table on; }; }
protocol bgp b6 { local 2001:db8:2::1 as 65000; neighbor 2001:db8:2::2 as 65002; ipv6 { import none; export all; import table on; import keep filtered on; export table on; }; }
EOF
cat >"$D/b.conf" <<EOF
router id 192.0.2.3;
protocol device { scan time 10; }
protocol bgp a4 { local 198.51.100.6 as 65002; neighbor 198.51.100.5 as 65000; ipv4 { import all; export none; }; }
protocol bgp a6 { local 2001:db8:2::2 as 65002; neighbor 2001:db8:2::1 as 65000; ipv6 { import all; export none; }; }
EOF

"$BIRD" -p -c "$D/a.conf" || { echo "FATAL: config rejected"; exit 2; }
"$BIRD" --version 2>&1

$F "$MEMTOOL" bgpfeed -listen 198.51.100.2 -family 4 -count "$N4" -as 65001 -next-hop 198.51.100.2 -samples "$D/s4" >"$D/f4.log" 2>&1 &
echo $! >"$D/f4.pid"
$F "$MEMTOOL" bgpfeed -listen 2001:db8:1::2 -family 6 -count "$N6" -as 65001 -next-hop 2001:db8:1::2 -samples "$D/s6" >"$D/f6.log" 2>&1 &
echo $! >"$D/f6.pid"
sleep 1
$A "$BIRD" -c "$D/a.conf" -s "$D/a.ctl" -P "$D/a.pid" || { echo "FATAL: BIRD failed to start"; exit 2; }
$B "$BIRD" -c "$D/b.conf" -s "$D/b.ctl" -P "$D/b.pid" || { echo "FATAL: second BIRD failed to start"; exit 2; }
sleep 1
PID=$(cat "$D/a.pid")
alive() { kill -0 "$PID" 2>/dev/null; }

count() { # ctl-command table
	$1 show route table "$2" count 2>/dev/null | awk '/routes for/ {print $1; exit}'
}
waitfor() { # seconds, then a command that must succeed
	s=$1; shift
	i=0
	while [ "$i" -lt "$s" ]; do
		alive || return 1
		"$@" && return 0
		sleep 1
		i=$((i + 1))
	done
	return 1
}
imported() {
	[ "$(count "$CA" master4)" = "$N4" ] && [ "$(count "$CA" master6)" = "$N6" ] &&
		[ "$($A ip -4 route show table 100 | wc -l)" = "$N4" ] && [ "$($A ip -6 route show table 100 | wc -l)" = "$N6" ] &&
		[ "$(count "$CB" master4)" = "$N4" ] && [ "$(count "$CB" master6)" = "$N6" ]
}

if waitfor 90 imported; then
	pass "IPv4: $N4 in BIRD, in the kernel and on the far peer"
	pass "IPv6: $N6 in BIRD, in the kernel and on the far peer"
else
	fail "routes didn't arrive. BIRD alive: $(alive && echo yes || echo no). IPv4 $(count "$CA" master4) of $N4, IPv6 $(count "$CA" master6) of $N6"
	dmesg | tail -2
	exit 1
fi

# Named prefixes from the feeder's own list, so a count can't pass on the wrong routes
for p in $(cat "$D/s4" "$D/s6"); do
	fam=-4; case $p in *:*) fam=-6 ;; esac
	[ -n "$($A ip "$fam" route show table 100 "$p")" ] || fail "sent prefix $p isn't in the kernel"
done
# And this one was never sent
[ -z "$($A ip -4 route show table 100 192.0.2.0/24)" ] && pass "an unsent prefix is absent" || fail "an unsent prefix is present"

# Print every route with its attributes, on both families
l4=$($CA show route table master4 all 2>/dev/null | grep -cE '(BGP.as_path|bgp_path):')
l6=$($CA show route table master6 all 2>/dev/null | grep -cE '(BGP.as_path|bgp_path):')
[ "$l4" = "$N4" ] && [ "$l6" = "$N6" ] && pass "every route prints, with its AS path" || fail "printed $l4 and $l6 routes"

# A reconfigure that changes something, as a commit does
sed -i 's/scan time 10/scan time 11/' "$D/a.conf"
out=$($CA configure "\"$D/a.conf\"" 2>&1)
case $out in
*Reconfigured*|*"Reconfiguration in progress"*) pass "reconfigured" ;;
*) fail "reconfigure said: $out" ;;
esac
waitfor 30 imported && pass "routes kept across a reconfigure" || fail "routes lost after a reconfigure"

# Everything withdrawn and sent again
$CA disable f4 >/dev/null; $CA disable f6 >/dev/null
gone() { [ "$($A ip -4 route show table 100 | wc -l)" = 0 ] && [ "$($A ip -6 route show table 100 | wc -l)" = 0 ]; }
waitfor 60 gone && pass "a peer's routes withdrawn from the kernel, both families" || fail "routes stayed after the peer went"
$CA enable f4 >/dev/null; $CA enable f6 >/dev/null
waitfor 90 imported && pass "routes back after the peer returned" || fail "routes didn't come back"

if alive; then
	pass "BIRD is the same process at the end"
else
	fail "BIRD died during the test"
	dmesg | tail -2
fi

# A clean stop. BIRD's exit code isn't available here, as it daemonized, so the kernel's log is read
$CA down >/dev/null 2>&1
waitfor 30 sh -c "! kill -0 $PID 2>/dev/null"
# waitfor gives up when BIRD isn't alive, and that's what's wanted here
if kill -0 "$PID" 2>/dev/null; then fail "BIRD didn't stop"; else pass "BIRD stopped"; fi
left4=$($A ip -4 route show table 100 | wc -l); left6=$($A ip -6 route show table 100 | wc -l)
[ "$left4" = 0 ] && [ "$left6" = 0 ] && pass "it took its routes out of the kernel" || fail "it left $left4 IPv4 and $left6 IPv6 routes in the kernel"
if dmesg | grep -E "bird\[$PID\]|bird\($PID\)" | grep -qE 'segfault|trap'; then
	fail "the kernel logged a crash for this BIRD"
	dmesg | grep -E "bird\[$PID\]" | tail -1
else
	pass "no crash logged for it"
fi

if [ "$FAILED" = 0 ]; then echo "RESULT: all passed"; else echo "RESULT: FAILED"; fi
exit "$FAILED"
